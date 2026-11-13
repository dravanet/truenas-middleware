import base64
import textwrap

import pytest

from middlewared.tcsi.config import (
    ConfigError,
    DEFAULT_CONFIG_PATH,
    load_config,
    parse_config,
    resolve_config_path,
)
from middlewared.tcsi.keytypes import KEY_TYPES
from middlewared.tcsi.model import (
    DEFAULT_SIGNATURE_WINDOW,
    DEFAULT_LISTEN,
)


TEST_PUBLIC_KEY = base64.b64encode(bytes([1]) * 1312).decode('ascii')
TEST_ML_DSA_65_KEY = base64.b64encode(bytes([7]) * 1952).decode('ascii')


def base_raw():
    return {
        'schemaVersion': 1,
        'keys': {
            'default-key': {
                'alg': 'ml-dsa-44',
                'publickey': TEST_PUBLIC_KEY,
            },
        },
        'configurations': {
            'default': {
                'dataset': 'tank/csi',
                'deletePolicy': 'delete',
            },
        },
    }


def test_defaults():
    config = parse_config(base_raw(), '/tmp/controller.yml')
    assert config.path == '/tmp/controller.yml'
    assert DEFAULT_LISTEN == 'unix:/var/run/middlewared-csi.sock'
    assert config.server.listen == DEFAULT_LISTEN
    assert config.server.signature_window == DEFAULT_SIGNATURE_WINDOW
    volume = config.configuration.configuration('default')
    assert volume.dataset == 'tank/csi'
    assert volume.delete_policy == 'delete'
    assert volume.sparse is False
    assert volume.nfs is None
    assert volume.iscsi is None
    assert volume.keys is None
    key = config.configuration.keys['default-key']
    assert key.name == 'default-key'
    assert key.key_type == 'ml-dsa-44'
    assert base64.b64encode(key.public_key).decode('ascii') == TEST_PUBLIC_KEY
    assert config.configuration.keys_for(volume) == (key,)
    assert config.configuration.configuration_for_dataset(
        'tank/csi/abc'
    ) is volume
    assert config.configuration.configuration_for_dataset('tank/other') is None
    assert config.summary() == {
        'configurations': {
            'default': {
                'dataset': 'tank/csi',
                'deletePolicy': 'delete',
                'sparse': False,
                'nfs': False,
                'iscsi': False,
            },
        },
    }


def test_global_nfs_and_iscsi_inheritance():
    raw = base_raw()
    configuration = raw
    configuration['nfs'] = {
        'server': 'nas.example.com',
        'allowedhosts': ['a'],
        'allowednetworks': ['10.0.0.0/8'],
    }
    configuration['iscsi'] = {
        'portal': 'nas.example.com:3260', 'portalid': 1,
    }
    config = parse_config(raw)
    volume = config.configuration.configuration('default')
    assert volume.nfs.server == 'nas.example.com'
    assert volume.nfs.allowedhosts == ('a',)
    assert volume.iscsi.portalid == 1


def test_configuration_override():
    raw = base_raw()
    raw['nfs'] = {
        'server': 'global.example.com',
    }
    raw['configurations']['default']['nfs'] = {
        'server': 'override.example.com',
        'allowedhosts': [],
    }
    config = parse_config(raw)
    volume = config.configuration.configuration('default')
    assert volume.nfs.server == 'override.example.com'


@pytest.mark.parametrize(
    'key_type,size',
    sorted(
        (key_type, spec.public_key_size)
        for key_type, spec in KEY_TYPES.items()
    ),
)
def test_supported_key_types_and_sizes(key_type, size):
    raw = base_raw()
    raw['keys']['default-key'] = {
        'alg': key_type,
        'publickey': base64.b64encode(bytes(size)).decode('ascii'),
    }
    config = parse_config(raw)
    key = config.configuration.keys['default-key']
    assert key.key_type == key_type
    assert len(key.public_key) == size


def test_configuration_key_allowlist_and_inheritance():
    raw = base_raw()
    raw['keys']['second-key'] = {
        'alg': 'ml-dsa-65',
        'publickey': TEST_ML_DSA_65_KEY,
    }
    raw['configurations']['default']['keys'] = ['second-key']
    raw['configurations']['other'] = {
        'dataset': 'tank/other',
        'deletePolicy': 'retain',
    }

    config = parse_config(raw)
    default = config.configuration.configuration('default')
    other = config.configuration.configuration('other')
    assert default.keys == ('second-key',)
    assert tuple(key.name for key in config.configuration.keys_for(default)) == (
        'second-key',
    )
    assert other.keys is None
    assert tuple(key.name for key in config.configuration.keys_for(other)) == (
        'default-key', 'second-key',
    )


def write_config(tmp_path, text):
    path = tmp_path / 'controller.yml'
    path.write_text(textwrap.dedent(text))
    return str(path)


def test_load_config(tmp_path):
    path = write_config(tmp_path, f"""\
        schemaVersion: 1
        keys:
          default-key:
            alg: ml-dsa-44
            publickey: {TEST_PUBLIC_KEY}
        configurations:
          default:
            dataset: tank/csi
            deletePolicy: retain
        """)
    config = load_config(path)
    assert config.path == path
    assert config.configuration.configuration(
        'default'
    ).delete_policy == 'retain'


def test_env_override(tmp_path, monkeypatch):
    path = write_config(tmp_path, f"""\
        schemaVersion: 1
        keys:
          default-key:
            alg: ml-dsa-44
            publickey: {TEST_PUBLIC_KEY}
        configurations:
          default:
            dataset: tank/csi
            deletePolicy: delete
        """)
    monkeypatch.setenv('TCSI_CONFIG', path)
    assert resolve_config_path() == path
    assert load_config().path == path
    assert resolve_config_path('/other') == '/other'


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match='not found'):
        load_config(str(tmp_path / 'missing.yml'))


def test_relative_path_rejected():
    with pytest.raises(ConfigError, match='absolute'):
        load_config('relative.yml')


def test_empty_file(tmp_path):
    path = write_config(tmp_path, '')
    with pytest.raises(ConfigError, match='empty'):
        load_config(path)


@pytest.mark.parametrize('raw,fragment', [
    ({}, 'schemaVersion is required'),
    ({'schemaVersion': 2}, 'schemaVersion must be 1'),
    (
        {'schemaVersion': 1},
        'keys is required',
    ),
    (
        {'schemaVersion': 1, 'keys': {}},
        'keys must not be empty',
    ),
    (
        {
            'schemaVersion': 1,
            'keys': {
                'default-key': {
                    'alg': 'ml-dsa-44',
                    'publickey': TEST_PUBLIC_KEY,
                },
            },
        },
        'configurations is required',
    ),
    (
        {'schemaVersion': 1, 'configuration': {}},
        'unsupported key.*configuration',
    ),
    ({'schemaVersion': 1, 'apiurl': 'http://nas'}, 'unsupported key'),
])
def test_envelope_validation(raw, fragment):
    with pytest.raises(ConfigError, match=fragment):
        parse_config(raw)


def test_legacy_top_level_nas_map():
    with pytest.raises(ConfigError, match="'nas' is no longer supported"):
        parse_config({
            'schemaVersion': 1,
            'nas': {
                'default': {
                    'configurations': {
                        'default': {
                            'dataset': 'tank/csi',
                            'deletePolicy': 'delete',
                        },
                    },
                },
            },
        })


def test_unknown_server_key():
    raw = base_raw()
    raw['server'] = {'listen': '127.0.0.1:50051', 'apikey': 'x'}
    with pytest.raises(ConfigError, match='server contains unsupported'):
        parse_config(raw)


def test_unknown_configuration_key():
    raw = base_raw()
    raw['apiurl'] = 'http://nas'
    with pytest.raises(
        ConfigError, match='config contains unsupported',
    ):
        parse_config(raw)


def test_unknown_volume_configuration_key():
    raw = base_raw()
    raw['configurations']['default']['foo'] = 'bar'
    with pytest.raises(ConfigError, match='unsupported key'):
        parse_config(raw)


def test_keys_validation():
    raw = base_raw()
    raw['keys'] = []
    with pytest.raises(ConfigError, match=r'^keys must be a mapping'):
        parse_config(raw)

    raw = base_raw()
    raw['keys'] = {'': {'alg': 'ml-dsa-44', 'publickey': TEST_PUBLIC_KEY}}
    with pytest.raises(ConfigError, match='keys names'):
        parse_config(raw)

    raw = base_raw()
    raw['keys']['bad'] = []
    with pytest.raises(ConfigError, match=r'keys\.bad must be a mapping'):
        parse_config(raw)

    raw = base_raw()
    raw['keys']['bad'] = {'alg': 'ml-dsa-44', 'publickey': TEST_PUBLIC_KEY, 'kid': 'x'}
    with pytest.raises(ConfigError, match=r'keys\.bad contains unsupported'):
        parse_config(raw)

    raw = base_raw()
    del raw['keys']['default-key']['alg']
    with pytest.raises(ConfigError, match=r'keys\.default-key\.alg is required'):
        parse_config(raw)

    raw = base_raw()
    raw['keys']['default-key']['alg'] = 'rsa'
    with pytest.raises(ConfigError, match=r'keys\.default-key\.alg must be one of'):
        parse_config(raw)

    raw = base_raw()
    raw['keys']['default-key']['alg'] = 'ed25519'
    with pytest.raises(ConfigError, match=r'keys\.default-key\.alg must be one of'):
        parse_config(raw)

    raw = base_raw()
    del raw['keys']['default-key']['publickey']
    with pytest.raises(ConfigError, match=r'keys\.default-key\.publickey is required'):
        parse_config(raw)


def test_key_reference_validation():
    for value, fragment in [
        ('default-key', 'must be a non-empty list'),
        ([], 'must be a non-empty list'),
        ([1], 'must be a string'),
        (['missing'], 'references unknown key'),
        (['default-key', 'default-key'], 'repeats key'),
    ]:
        raw = base_raw()
        raw['configurations']['default']['keys'] = value
        with pytest.raises(ConfigError, match=fragment):
            parse_config(raw)


def test_delete_policy_required():
    raw = base_raw()
    del raw['configurations']['default']['deletePolicy']
    with pytest.raises(ConfigError, match='deletePolicy is required'):
        parse_config(raw)


def test_delete_policy_invalid():
    raw = base_raw()
    raw['configurations']['default']['deletePolicy'] = 'keep'
    with pytest.raises(ConfigError, match='deletePolicy must be one of'):
        parse_config(raw)


def test_dataset_required_and_safe():
    raw = base_raw()
    configuration = raw['configurations']['default']
    del configuration['dataset']
    with pytest.raises(ConfigError, match='dataset is required'):
        parse_config(raw)

    raw = base_raw()
    raw['configurations']['default']['dataset'] = '/tank/csi'
    with pytest.raises(ConfigError, match='not a safe ZFS dataset path'):
        parse_config(raw)


def test_duplicate_dataset_roots():
    raw = base_raw()
    raw['configurations']['other'] = {
        'dataset': 'tank/csi',
        'deletePolicy': 'delete',
    }
    with pytest.raises(ConfigError, match='duplicates'):
        parse_config(raw)


def test_empty_configurations():
    raw = base_raw()
    raw['configurations'] = {}
    with pytest.raises(ConfigError, match='must not be empty'):
        parse_config(raw)


@pytest.mark.parametrize('listen', [
    '50051',
    '127.0.0.1:',
    '127.0.0.1:notaport',
    '127.0.0.1:70000',
    '::1:50051',
    '[::1]',
    'unix:',
    'unix:relative/socket',
    'unix://relative/socket',
    'unix:/var/run/bad socket',
    'unix:/var/run/directory/',
    'unix:/var/run/' + 'x' * 120,
])
def test_invalid_listen(listen):
    raw = base_raw()
    raw['server'] = {'listen': listen}
    with pytest.raises(ConfigError, match='server.listen'):
        parse_config(raw)


@pytest.mark.parametrize('listen,expected', [
    ('0.0.0.0:50051', '0.0.0.0:50051'),
    ('[::]:50051', '[::]:50051'),
    ('127.0.0.1:0', '127.0.0.1:0'),
    (
        'unix:/var/run/truenas-csi.sock',
        'unix:/var/run/truenas-csi.sock',
    ),
    (
        'unix:///var/run/truenas-csi.sock',
        'unix:/var/run/truenas-csi.sock',
    ),
    (
        '/var/run/truenas-csi.sock',
        'unix:/var/run/truenas-csi.sock',
    ),
])
def test_valid_listen_variants(listen, expected):
    raw = base_raw()
    raw['server'] = {'listen': listen}
    assert parse_config(raw).server.listen == expected


def test_server_block_is_optional():
    raw = base_raw()
    assert parse_config(raw).server.listen == DEFAULT_LISTEN

    raw['server'] = {}
    assert parse_config(raw).server.listen == DEFAULT_LISTEN

    raw['server'] = None
    assert parse_config(raw).server.listen == DEFAULT_LISTEN


def test_server_enabled_is_unsupported():
    raw = base_raw()
    raw['server'] = {'enabled': False}
    with pytest.raises(ConfigError, match='server contains unsupported'):
        parse_config(raw)


@pytest.mark.parametrize('portalid', [0, -1, '1', True])
def test_invalid_portalid(portalid):
    raw = base_raw()
    raw['iscsi'] = {
        'portal': 'nas:3260',
        'portalid': portalid,
    }
    with pytest.raises(ConfigError, match='portalid'):
        parse_config(raw)


def test_invalid_volblocksize():
    raw = base_raw()
    raw['iscsi'] = {
        'portal': 'nas:3260',
        'portalid': 1,
        'volblocksize': '3K',
    }
    with pytest.raises(ConfigError, match='volblocksize must be one of'):
        parse_config(raw)


def test_nfs_server_validation():
    raw = base_raw()
    raw['nfs'] = {'server': 'nas/path'}
    with pytest.raises(ConfigError, match='host name or address'):
        parse_config(raw)


def test_duplicate_yaml_keys(tmp_path):
    path = write_config(tmp_path, """\
        schemaVersion: 1
        configurations:
          default:
            dataset: tank/csi
            deletePolicy: delete
            deletePolicy: retain
        """)
    with pytest.raises(ConfigError, match='duplicate key'):
        load_config(path)


def test_summary_does_not_expose_keys():
    raw = base_raw()
    raw['keys']['second'] = {
        'alg': 'ml-dsa-65',
        'publickey': TEST_ML_DSA_65_KEY,
    }
    config = parse_config(raw)
    summary = repr(config.summary())
    assert TEST_PUBLIC_KEY not in summary
    assert TEST_ML_DSA_65_KEY not in summary
    assert 'second' not in summary


def test_signature_window():
    raw = base_raw()
    raw['server'] = {'signatureWindow': 5}
    assert parse_config(raw).server.signature_window == 5

    raw = base_raw()
    raw['server'] = {'signatureWindow': 3600}
    assert parse_config(raw).server.signature_window == 3600


@pytest.mark.parametrize('value', [0, -1, '15', True, 1.5, None])
def test_invalid_signature_window(value):
    raw = base_raw()
    raw['server'] = {'signatureWindow': value}
    with pytest.raises(ConfigError, match=r'server\.signatureWindow'):
        parse_config(raw)


@pytest.mark.parametrize('value', [
    '', 'with space', 'non-ascii-\u00e9', None, 123,
    'not-base64',
    'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',  # missing padding
    'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',  # 33 bytes
])
def test_invalid_public_key(value):
    raw = base_raw()
    raw['keys']['default-key']['publickey'] = value
    with pytest.raises(
        ConfigError, match=r'keys\.default-key\.publickey',
    ):
        parse_config(raw)


@pytest.mark.parametrize('key_type,size', [
    ('ml-dsa-44', 1312),
    ('ml-dsa-65', 1952),
    ('ml-dsa-87', 2592),
])
def test_invalid_public_key_size_for_type(key_type, size):
    raw = base_raw()
    raw['keys']['default-key'] = {
        'alg': key_type,
        'publickey': base64.b64encode(bytes(size + 1)).decode('ascii'),
    }
    with pytest.raises(
        ConfigError, match=rf'{size}-byte {key_type} key',
    ):
        parse_config(raw)


def test_legacy_keys_are_rejected():
    raw = base_raw()
    raw['publickey'] = TEST_PUBLIC_KEY
    with pytest.raises(ConfigError, match='unsupported'):
        parse_config(raw)

    raw = base_raw()
    raw['configurations']['default']['publickey'] = TEST_PUBLIC_KEY
    with pytest.raises(ConfigError, match='unsupported'):
        parse_config(raw)


def test_legacy_api_key_is_rejected():
    raw = base_raw()
    raw['apikey'] = 'global-key'
    with pytest.raises(ConfigError, match='unsupported'):
        parse_config(raw)
