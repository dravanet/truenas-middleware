import asyncio
import base64

import grpc
import pytest

from middlewared.tcsi.auth import (
    AuthScope,
    AuthenticationError,
    METADATA_KEY_ID,
    METADATA_NONCE,
    METADATA_SIGNATURE,
    METADATA_TIMESTAMP,
    NonceCache,
    SignatureAuth,
    SignatureAuthInterceptor,
    canonical_payload,
    canonical_request,
    current_auth_scope,
    derive_key_id,
    request_digest,
)
from middlewared.tcsi.config import parse_config
from middlewared.tcsi.proto import csi_pb2

import tcsi_ml_dsa_vectors as vectors
from tcsi_test_support import (
    derived_key_id as seed_key_id,
    public_key,
    sign as sign_payload,
)


SEEDS = {
    'global': bytes([0]) * 32,
    'default': bytes([1]) * 32,
    'other': bytes([2]) * 32,
    'vector': bytes(range(32)),
}


def keyed_config(global_key='global', config_keys=None, window=15):
    raw = {
        'schemaVersion': 1,
        'server': {'signatureWindow': window},
        'keys': {
            'global': {
                'alg': 'ml-dsa-44',
                'publickey': public_key(SEEDS[global_key]),
            },
        },
        'configurations': {},
    }
    for name, key in (config_keys or {'default': None}).items():
        config = {
            'dataset': f'tank/{name}',
            'deletePolicy': 'delete',
        }
        if key is not None:
            label = f'{name}-key'
            raw['keys'][label] = {
                'alg': 'ml-dsa-44',
                'publickey': public_key(SEEDS[key]),
            }
            config['keys'] = [label]
        raw['configurations'][name] = config
    return parse_config(raw)


def signed_metadata(private_key, method, request, *,
                    timestamp=1700000000, nonce=b'\x01' * 16,
                    key_type='ml-dsa-44', key_id=None):
    payload = canonical_payload(
        method,
        str(timestamp),
        nonce,
        request_digest(request),
        key_id=key_id,
    )
    signature = sign_payload(private_key, payload, key_type)
    metadata = [
        (METADATA_TIMESTAMP, str(timestamp)),
        (METADATA_NONCE, base64.b64encode(nonce).decode('ascii')),
    ]
    if key_id is not None:
        metadata.append((METADATA_KEY_ID, key_id))
    metadata.append(
        (METADATA_SIGNATURE, base64.b64encode(signature).decode('ascii')),
    )
    return tuple(metadata)


def auth_for(config, now=1700000000, nonce_cache=None):
    return SignatureAuth(
        config,
        nonce_cache=nonce_cache,
        clock=lambda: now,
    )


def create_volume_request(config_name=None):
    parameters = {}
    if config_name is not None:
        parameters['truenas-csi.dravanet.net/config'] = config_name
    return csi_pb2.CreateVolumeRequest(
        name='pvc-1',
        parameters=parameters,
    )


def test_verify_create_volume_uses_configuration_key():
    config = keyed_config(
        config_keys={'default': 'default', 'other': None},
    )
    auth = auth_for(config)

    default_request = create_volume_request()
    metadata = signed_metadata(
        SEEDS['default'],
        '/csi.v1.Controller/CreateVolume',
        default_request,
    )
    scope = auth.verify(
        '/csi.v1.Controller/CreateVolume',
        default_request,
        metadata,
    )
    assert scope == AuthScope(configuration='default')

    global_request = create_volume_request('other')
    metadata = signed_metadata(
        SEEDS['global'],
        '/csi.v1.Controller/CreateVolume',
        global_request,
        nonce=b'\x02' * 16,
    )
    scope = auth.verify(
        '/csi.v1.Controller/CreateVolume',
        global_request,
        metadata,
    )
    assert scope == AuthScope(configuration='other')


def test_verify_rejects_global_key_for_overridden_configuration():
    config = keyed_config(
        config_keys={'default': 'default', 'other': None},
    )
    auth = auth_for(config)
    request = create_volume_request()
    metadata = signed_metadata(
        SEEDS['global'],
        '/csi.v1.Controller/CreateVolume',
        request,
    )

    with pytest.raises(AuthenticationError):
        auth.verify(
            '/csi.v1.Controller/CreateVolume', request, metadata,
        )


def test_verify_unknown_configuration_uses_global_key_and_scope():
    config = keyed_config(config_keys={'default': 'default'})
    auth = auth_for(config)
    request = create_volume_request('missing')
    metadata = signed_metadata(
        SEEDS['global'],
        '/csi.v1.Controller/CreateVolume',
        request,
    )

    assert auth.verify(
        '/csi.v1.Controller/CreateVolume', request, metadata,
    ) == AuthScope(configuration='missing')


@pytest.mark.parametrize('method,message,scope,key', [
    (
        '/csi.v1.Controller/DeleteVolume',
        csi_pb2.DeleteVolumeRequest(volume_id='tank/default/x'),
        'default',
        'default',
    ),
    (
        '/csi.v1.Controller/ValidateVolumeCapabilities',
        csi_pb2.ValidateVolumeCapabilitiesRequest(
            volume_id='tank/default/x',
        ),
        'default',
        'default',
    ),
    (
        '/csi.v1.Controller/ControllerExpandVolume',
        csi_pb2.ControllerExpandVolumeRequest(
            volume_id='tank/default/x',
        ),
        'default',
        'default',
    ),
    (
        '/csi.v1.Controller/CreateSnapshot',
        csi_pb2.CreateSnapshotRequest(
            source_volume_id='tank/default/x', name='snap-1',
        ),
        'default',
        'default',
    ),
    (
        '/csi.v1.Controller/DeleteSnapshot',
        csi_pb2.DeleteSnapshotRequest(
            snapshot_id='tank/default/x@snap',
        ),
        'default',
        'default',
    ),
    (
        '/csi.v1.Controller/DeleteVolume',
        csi_pb2.DeleteVolumeRequest(volume_id='tank/outside/x'),
        '',
        'global',
    ),
    (
        '/csi.v1.Controller/DeleteVolume',
        csi_pb2.DeleteVolumeRequest(volume_id='bad@id'),
        '',
        'global',
    ),
    (
        '/csi.v1.Controller/DeleteSnapshot',
        csi_pb2.DeleteSnapshotRequest(snapshot_id='bad-id'),
        '',
        'global',
    ),
    (
        '/csi.v1.Controller/ListVolumes',
        csi_pb2.ListVolumesRequest(),
        '',
        'global',
    ),
    (
        '/csi.v1.Controller/ListVolumes',
        csi_pb2.ListVolumesRequest(),
        '',
        'default',
    ),
    (
        '/csi.v1.Controller/DeleteVolume',
        csi_pb2.DeleteVolumeRequest(volume_id='bad@id'),
        '',
        'default',
    ),
    (
        '/csi.v1.Controller/GetCapacity',
        csi_pb2.GetCapacityRequest(),
        '',
        'global',
    ),
])
def test_verify_resolves_scope_from_request(method, message, scope, key):
    config = keyed_config(config_keys={'default': 'default'})
    auth = auth_for(config)
    metadata = signed_metadata(SEEDS[key], method, message)

    assert auth.verify(method, message, metadata) == AuthScope(scope)


def test_verify_rejects_wrong_configuration_key():
    config = keyed_config(config_keys={'default': 'default'})
    auth = auth_for(config)
    request = csi_pb2.DeleteVolumeRequest(volume_id='tank/default/x')
    metadata = signed_metadata(
        SEEDS['global'],
        '/csi.v1.Controller/DeleteVolume',
        request,
    )

    with pytest.raises(AuthenticationError):
        auth.verify('/csi.v1.Controller/DeleteVolume', request, metadata)


def test_verify_rejects_modified_request_or_method():
    config = keyed_config()
    auth = auth_for(config)
    original = create_volume_request()
    metadata = signed_metadata(
        SEEDS['global'],
        '/csi.v1.Controller/CreateVolume',
        original,
    )

    modified = csi_pb2.CreateVolumeRequest(
        name='pvc-2',
        parameters=dict(original.parameters),
    )
    with pytest.raises(AuthenticationError):
        auth.verify(
            '/csi.v1.Controller/CreateVolume', modified, metadata,
        )

    with pytest.raises(AuthenticationError):
        auth.verify('/csi.v1.Controller/DeleteVolume', original, metadata)


def test_verify_enforces_timestamp_window():
    config = keyed_config(window=5)
    request = create_volume_request()
    metadata = signed_metadata(
        SEEDS['global'],
        '/csi.v1.Controller/CreateVolume',
        request,
        timestamp=999,
    )

    with pytest.raises(AuthenticationError):
        auth_for(config, now=1005).verify(
            '/csi.v1.Controller/CreateVolume', request, metadata,
        )

    # Future skew remains valid for the configured window.
    auth_for(config, now=996).verify(
        '/csi.v1.Controller/CreateVolume', request, metadata,
    )


def test_verify_rejects_replayed_nonce_and_cache_survives_reload():
    config = keyed_config()
    cache = NonceCache()
    request = create_volume_request()
    metadata = signed_metadata(
        SEEDS['global'],
        '/csi.v1.Controller/CreateVolume',
        request,
    )
    auth_for(config, nonce_cache=cache).verify(
        '/csi.v1.Controller/CreateVolume', request, metadata,
    )

    with pytest.raises(AuthenticationError):
        auth_for(config, nonce_cache=cache).verify(
            '/csi.v1.Controller/CreateVolume', request, metadata,
        )


def test_nonce_cache_expires_entries_after_timestamp_window():
    cache = NonceCache()
    assert cache.remember(b'key', b'nonce', 100, 90) is True
    assert cache.remember(b'key', b'nonce', 100, 100) is False
    assert cache.remember(b'key', b'nonce', 101, 101) is True


@pytest.mark.parametrize('mutate', [
    lambda values: values.clear(),
    lambda values: values.append(
        (METADATA_SIGNATURE, values[-1][1]),
    ),
    lambda values: values.__setitem__(
        -1, (METADATA_SIGNATURE, 'not-base64'),
    ),
    lambda values: values.__setitem__(
        0, (METADATA_TIMESTAMP, '01700000000'),
    ),
])
def test_verify_rejects_malformed_metadata(mutate):
    config = keyed_config()
    auth = auth_for(config)
    request = create_volume_request()
    metadata = list(signed_metadata(
        SEEDS['global'],
        '/csi.v1.Controller/CreateVolume',
        request,
    ))
    mutate(metadata)

    with pytest.raises(AuthenticationError):
        auth.verify(
            '/csi.v1.Controller/CreateVolume', request, tuple(metadata),
        )


def test_authorize_requires_matching_authenticated_scope():
    config = keyed_config()
    auth = auth_for(config)
    default = config.configuration.configuration('default')

    assert asyncio.run(
        auth.authorize(default, AuthScope(configuration='default')),
    )
    assert not asyncio.run(
        auth.authorize(default, AuthScope(configuration='other')),
    )
    assert not asyncio.run(auth.authorize(default, 'default'))
    assert not asyncio.run(auth.authorize(default, None))


class FakeContext:
    def __init__(self, metadata):
        self._metadata = metadata
        self.aborted = None

    def invocation_metadata(self):
        return self._metadata

    async def abort(self, code, details):
        self.aborted = (code, details)
        raise RuntimeError(details)


def test_interceptor_verifies_before_handler_and_sets_scope():
    config = keyed_config()
    auth = auth_for(config)
    interceptor = SignatureAuthInterceptor(auth)
    request = create_volume_request()
    metadata = signed_metadata(
        SEEDS['global'],
        '/csi.v1.Controller/CreateVolume',
        request,
    )

    handler_calls = []

    async def handler_call(request_arg, context):
        handler_calls.append(request_arg)
        return current_auth_scope()

    class Details:
        method = '/csi.v1.Controller/CreateVolume'

    async def continuation(details):
        return grpc.unary_unary_rpc_method_handler(handler_call)

    async def scenario():
        wrapped = await interceptor.intercept_service(
            continuation, Details(),
        )

        bad_context = FakeContext(metadata[1:])
        with pytest.raises(RuntimeError):
            await wrapped.unary_unary(request, bad_context)
        assert bad_context.aborted[0] == grpc.StatusCode.UNAUTHENTICATED
        assert handler_calls == []
        assert current_auth_scope() is None

        good_context = FakeContext(metadata)
        scope = await wrapped.unary_unary(request, good_context)
        assert scope == AuthScope(configuration='default')
        assert good_context.aborted is None
        assert handler_calls == [request]
        assert current_auth_scope() is None

    asyncio.run(scenario())


def known_answer_request():
    return csi_pb2.CreateVolumeRequest(
        name='pvc-1',
        capacity_range=csi_pb2.CapacityRange(
            required_bytes=1 << 30, limit_bytes=2 << 30,
        ),
        volume_capabilities=[
            csi_pb2.VolumeCapability(
                mount=csi_pb2.VolumeCapability.MountVolume(
                    fs_type='ext4',
                    mount_flags=['noatime', 'nodiratime'],
                ),
                access_mode=csi_pb2.VolumeCapability.AccessMode(
                    mode=(
                        csi_pb2.VolumeCapability.AccessMode
                        .MULTI_NODE_SINGLE_WRITER
                    ),
                ),
            ),
            csi_pb2.VolumeCapability(
                block=csi_pb2.VolumeCapability.BlockVolume(),
                access_mode=csi_pb2.VolumeCapability.AccessMode(
                    mode=csi_pb2.VolumeCapability.AccessMode.SINGLE_NODE_WRITER,
                ),
            ),
        ],
        parameters={
            'z': 'last',
            'truenas-csi.dravanet.net/config': 'default',
            'a': 'first',
        },
        volume_content_source=csi_pb2.VolumeContentSource(
            snapshot=csi_pb2.VolumeContentSource.SnapshotSource(
                snapshot_id='tank/csi/source@snap',
            ),
        ),
    )


def test_cross_language_known_answer_vector():
    request = known_answer_request()

    canonical = canonical_request(request)
    expected_canonical = (
        '0000001a6373692e76312e437265617465566f6c756d6552657175657374'
        '0000000500000001000000057076632d31000000020000004000000014'
        '6373692e76312e436170616369747952616e6765000000020000000100'
        '00000a31303733373431383234000000020000000a3231343734383336'
        '34380000000300000002000000ba000000176373692e76312e566f6c75'
        '6d654361706162696c6974790000000200000002000000580000002363'
        '73692e76312e566f6c756d654361706162696c6974792e4d6f756e7456'
        '6f6c756d65000000020000000100000004657874340000000200000002'
        '000000076e6f6174696d650000000a6e6f6469726174696d6500000003'
        '00000033000000226373692e76312e566f6c756d654361706162696c69'
        '74792e4163636573734d6f646500000001000000010000000134000000'
        '8d000000176373692e76312e566f6c756d654361706162696c69747900'
        '000002000000010000002b000000236373692e76312e566f6c756d6543'
        '61706162696c6974792e426c6f636b566f6c756d650000000000000003'
        '00000033000000226373692e76312e566f6c756d654361706162696c69'
        '74792e4163636573734d6f646500000001000000010000000131000000'
        '04000000030000000e00000001610000000566697273740000002e0000'
        '001f747275656e61732d6373692e64726176616e65742e6e65742f636f'
        '6e6669670000000764656661756c740000000d000000017a000000046c'
        '61737400000006000000770000001a6373692e76312e566f6c756d6543'
        '6f6e74656e74536f7572636500000001000000010000004d0000002963'
        '73692e76312e566f6c756d65436f6e74656e74536f757263652e536e61'
        '7073686f74536f7572636500000001000000010000001474616e6b2f63'
        '73692f736f7572636540736e6170'
    )
    assert canonical.hex() == expected_canonical

    digest = request_digest(request)
    assert digest.hex() == (
        '95aba21fbc483d73f8b30b750287cd8391dc6d6be9875a95fd25a0762b9b2471'
    )

    nonce = bytes(range(16))
    payload = canonical_payload(
        '/csi.v1.Controller/CreateVolume',
        '1700000000',
        nonce,
        digest,
    )
    assert payload.hex() == (
        '747275656e61732d6373692d617574682d7631'
        '000000001f2f6373692e76312e436f6e74726f6c6c65722f437265617465'
        '566f6c756d650000000a3137303030303030303000000010000102030405'
        '060708090a0b0c0d0e0f00000020'
        '95aba21fbc483d73f8b30b750287cd8391dc6d6be9875a95fd25a0762b9b2471'
    )

    signature = base64.b64decode(vectors.ML_DSA_44_V1_SIGNATURE)

    config = keyed_config(global_key='vector', config_keys={'default': None})
    auth = auth_for(config, now=1700000000)
    metadata = (
        (METADATA_TIMESTAMP, '1700000000'),
        (METADATA_NONCE, base64.b64encode(nonce).decode('ascii')),
        (METADATA_SIGNATURE, base64.b64encode(signature).decode('ascii')),
    )
    assert auth.verify(
        '/csi.v1.Controller/CreateVolume', request, metadata,
    ) == AuthScope(configuration='default')


def test_derive_key_id_known_answer_vectors():
    assert derive_key_id(
        'ml-dsa-44', base64.b64decode(vectors.ML_DSA_44_PUBLIC_KEY),
    ) == vectors.ML_DSA_44_KEY_ID
    assert derive_key_id(
        'ml-dsa-65', base64.b64decode(vectors.ML_DSA_65_PUBLIC_KEY),
    ) == vectors.ML_DSA_65_KEY_ID
    for key_id in (
        vectors.ML_DSA_44_KEY_ID,
        vectors.ML_DSA_65_KEY_ID,
        vectors.ML_DSA_87_KEY_ID,
    ):
        assert len(key_id) == 43
        assert '=' not in key_id


def test_cross_language_v2_known_answer_vector():
    request = known_answer_request()
    nonce = bytes(range(16))
    payload = canonical_payload(
        '/csi.v1.Controller/CreateVolume',
        '1700000000',
        nonce,
        request_digest(request),
        key_id=vectors.ML_DSA_44_KEY_ID,
    )
    assert payload.hex() == vectors.ML_DSA_44_V2_PAYLOAD

    config = keyed_config(global_key='vector', config_keys={'default': None})
    auth = auth_for(config, now=1700000000)
    metadata = (
        (METADATA_TIMESTAMP, '1700000000'),
        (METADATA_NONCE, base64.b64encode(nonce).decode('ascii')),
        (METADATA_KEY_ID, vectors.ML_DSA_44_KEY_ID),
        (
            METADATA_SIGNATURE,
            vectors.ML_DSA_44_V2_SIGNATURE,
        ),
    )
    assert auth.verify(
        '/csi.v1.Controller/CreateVolume', request, metadata,
    ) == AuthScope(configuration='default')


def ml_dsa_config():
    raw = {
        'schemaVersion': 1,
        'keys': {
            'ml-dsa-44-key': {
                'alg': 'ml-dsa-44',
                'publickey': vectors.ML_DSA_44_PUBLIC_KEY,
            },
            'ml-dsa-65-key': {
                'alg': 'ml-dsa-65',
                'publickey': vectors.ML_DSA_65_PUBLIC_KEY,
            },
        },
        'configurations': {
            'default': {
                'dataset': 'tank/default',
                'deletePolicy': 'delete',
            },
        },
    }
    return parse_config(raw)


@pytest.mark.parametrize('key_id,expected_payload,signature', [
    (
        None,
        vectors.ML_DSA_44_V1_PAYLOAD,
        vectors.ML_DSA_44_V1_SIGNATURE,
    ),
    (
        vectors.ML_DSA_44_KEY_ID,
        vectors.ML_DSA_44_V2_PAYLOAD,
        vectors.ML_DSA_44_V2_SIGNATURE,
    ),
    (
        None,
        vectors.ML_DSA_65_V1_PAYLOAD,
        vectors.ML_DSA_65_V1_SIGNATURE,
    ),
    (
        vectors.ML_DSA_65_KEY_ID,
        vectors.ML_DSA_65_V2_PAYLOAD,
        vectors.ML_DSA_65_V2_SIGNATURE,
    ),
])
def test_verify_ml_dsa_known_answer_vectors(
    key_id, expected_payload, signature,
):
    request = known_answer_request()
    nonce = bytes(range(16))
    payload = canonical_payload(
        '/csi.v1.Controller/CreateVolume',
        '1700000000',
        nonce,
        request_digest(request),
        key_id=key_id,
    )
    assert payload.hex() == expected_payload

    metadata = [
        (METADATA_TIMESTAMP, '1700000000'),
        (METADATA_NONCE, base64.b64encode(nonce).decode('ascii')),
    ]
    if key_id is not None:
        metadata.append((METADATA_KEY_ID, key_id))
    metadata.append((METADATA_SIGNATURE, signature))

    auth = auth_for(ml_dsa_config(), now=1700000000)
    assert auth.verify(
        '/csi.v1.Controller/CreateVolume', request, tuple(metadata),
    ) == AuthScope(configuration='default')


def rotation_config():
    old_key = public_key(SEEDS['global'])
    new_key = public_key(SEEDS['default'])
    return parse_config({
        'schemaVersion': 1,
        'keys': {
            'old': {'alg': 'ml-dsa-44', 'publickey': old_key},
            'new': {'alg': 'ml-dsa-44', 'publickey': new_key},
        },
        'configurations': {
            'default': {
                'dataset': 'tank/default',
                'deletePolicy': 'delete',
                'keys': ['old', 'new'],
            },
            'restricted': {
                'dataset': 'tank/restricted',
                'deletePolicy': 'delete',
                'keys': ['old'],
            },
        },
    })


def test_verify_v2_selects_each_allowed_rotation_key():
    config = rotation_config()
    request = create_volume_request()
    old_key_id = seed_key_id(SEEDS['global'])
    new_key_id = seed_key_id(SEEDS['default'])

    for seed, key_id, nonce in (
        (SEEDS['global'], old_key_id, b'\x11' * 16),
        (SEEDS['default'], new_key_id, b'\x12' * 16),
    ):
        metadata = signed_metadata(
            seed,
            '/csi.v1.Controller/CreateVolume',
            request,
            nonce=nonce,
            key_id=key_id,
        )
        assert auth_for(config).verify(
            '/csi.v1.Controller/CreateVolume', request, metadata,
        ) == AuthScope(configuration='default')


def test_verify_v1_without_key_id_tries_all_eligible_keys():
    config = rotation_config()
    request = create_volume_request()
    metadata = signed_metadata(
        SEEDS['default'],
        '/csi.v1.Controller/CreateVolume',
        request,
        key_id=None,
    )
    assert auth_for(config).verify(
        '/csi.v1.Controller/CreateVolume', request, metadata,
    ) == AuthScope(configuration='default')


def test_verify_key_id_is_scoped_to_configuration_allowlist():
    config = rotation_config()
    request = create_volume_request('restricted')
    old_key_id = seed_key_id(SEEDS['global'])
    new_key_id = seed_key_id(SEEDS['default'])

    allowed = signed_metadata(
        SEEDS['global'],
        '/csi.v1.Controller/CreateVolume',
        request,
        nonce=b'\x21' * 16,
        key_id=old_key_id,
    )
    assert auth_for(config).verify(
        '/csi.v1.Controller/CreateVolume', request, allowed,
    ) == AuthScope(configuration='restricted')

    # The key is configured top-level, but not allowlisted for this config.
    for seed, key_id, nonce in (
        (SEEDS['default'], new_key_id, b'\x22' * 16),
        (SEEDS['global'], new_key_id, b'\x23' * 16),
    ):
        metadata = signed_metadata(
            seed,
            '/csi.v1.Controller/CreateVolume',
            request,
            nonce=nonce,
            key_id=key_id,
        )
        with pytest.raises(AuthenticationError):
            auth_for(config).verify(
                '/csi.v1.Controller/CreateVolume', request, metadata,
            )


def test_verify_key_id_is_bound_into_signed_payload():
    config = rotation_config()
    request = create_volume_request()
    old_key_id = seed_key_id(SEEDS['global'])
    new_key_id = seed_key_id(SEEDS['default'])

    metadata = list(signed_metadata(
        SEEDS['global'],
        '/csi.v1.Controller/CreateVolume',
        request,
        key_id=old_key_id,
    ))
    metadata = [
        (key, new_key_id if key == METADATA_KEY_ID else value)
        for key, value in metadata
    ]
    with pytest.raises(AuthenticationError):
        auth_for(config).verify(
            '/csi.v1.Controller/CreateVolume', request, tuple(metadata),
        )


@pytest.mark.parametrize('key_id', [
    '',
    'not-base64',
    'A' * 42,
    'A' * 44,
    base64.urlsafe_b64encode(bytes(32)).rstrip(b'=').decode('ascii'),
])
def test_verify_rejects_malformed_or_unknown_key_id(key_id):
    config = keyed_config()
    request = create_volume_request()
    metadata = list(signed_metadata(
        SEEDS['global'],
        '/csi.v1.Controller/CreateVolume',
        request,
        key_id=seed_key_id(SEEDS['global']),
    ))
    metadata = [
        (key, key_id if key == METADATA_KEY_ID else value)
        for key, value in metadata
    ]
    with pytest.raises(AuthenticationError):
        auth_for(config).verify(
            '/csi.v1.Controller/CreateVolume', request, tuple(metadata),
        )


def test_verify_rejects_duplicate_key_id_metadata():
    config = keyed_config()
    request = create_volume_request()
    metadata = list(signed_metadata(
        SEEDS['global'],
        '/csi.v1.Controller/CreateVolume',
        request,
        key_id=seed_key_id(SEEDS['global']),
    ))
    metadata.append((METADATA_KEY_ID, seed_key_id(SEEDS['global'])))
    with pytest.raises(AuthenticationError):
        auth_for(config).verify(
            '/csi.v1.Controller/CreateVolume', request, tuple(metadata),
        )
