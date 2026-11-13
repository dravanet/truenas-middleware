"""Request authentication for the embedded TCSI gRPC server."""

import base64
import binascii
import contextvars
import hashlib
import re
import struct
import time
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Optional, Union

import grpc
from cryptography.exceptions import InvalidSignature
from google.protobuf.descriptor import FieldDescriptor

from .keytypes import KEY_TYPES
from .model import CONFIG_SELECTOR, DEFAULT_CONFIGURATION


AUTH_VERSION_V1 = b'truenas-csi-auth-v1\x00'
AUTH_VERSION_V2 = b'truenas-csi-auth-v2\x00'
KEY_ID_DOMAIN = b'truenas-csi-key-v1\x00'
KEY_ID_BYTES = 32
KEY_ID_SIZE = 43

METADATA_TIMESTAMP = 'x-csi-timestamp'
METADATA_NONCE = 'x-csi-nonce'
METADATA_SIGNATURE = 'x-csi-signature'
METADATA_KEY_ID = 'x-csi-key-id'
AUTH_METADATA_KEYS = (
    METADATA_TIMESTAMP,
    METADATA_NONCE,
    METADATA_SIGNATURE,
    METADATA_KEY_ID,
)

NONCE_SIZE = 16

_TIMESTAMP_RE = re.compile(r'^(0|[1-9][0-9]{0,11})$')

MetadataValue = Union[str, bytes]
Metadata = Iterable[tuple[MetadataValue, MetadataValue]]


class AuthenticationError(Exception):
    """A gRPC request could not be authenticated."""


@dataclass(frozen=True)
class AuthScope:
    """Configuration scope resolved by the server for an authenticated request."""

    configuration: str


_current_auth_scope: contextvars.ContextVar[Optional[AuthScope]] = (
    contextvars.ContextVar('csi_authenticated_scope', default=None)
)

def current_auth_scope():
    """Return the authenticated scope of the current gRPC handler."""
    return _current_auth_scope.get()


def _length_prefixed(value):
    return struct.pack('>I', len(value)) + value


def canonical_payload(
    method,
    timestamp,
    nonce,
    digest,
    key_id=None,
):
    """Build the byte string covered by the request signature."""
    if key_id is None:
        return b''.join((
            AUTH_VERSION_V1,
            _length_prefixed(method.encode('utf-8')),
            _length_prefixed(timestamp.encode('ascii')),
            _length_prefixed(nonce),
            _length_prefixed(digest),
        ))
    return b''.join((
        AUTH_VERSION_V2,
        _length_prefixed(key_id.encode('ascii')),
        _length_prefixed(method.encode('utf-8')),
        _length_prefixed(timestamp.encode('ascii')),
        _length_prefixed(nonce),
        _length_prefixed(digest),
    ))


def _uint32(value):
    return struct.pack('>I', value)


def _canonical_value(field, value):
    field_type = field.type
    if field_type in (FieldDescriptor.TYPE_MESSAGE, FieldDescriptor.TYPE_GROUP):
        return _canonical_message(value)
    if field_type == FieldDescriptor.TYPE_STRING:
        return value.encode('utf-8')
    if field_type == FieldDescriptor.TYPE_BYTES:
        return bytes(value)
    if field_type == FieldDescriptor.TYPE_BOOL:
        return b'\x01' if value else b'\x00'
    if field_type in (
        FieldDescriptor.TYPE_DOUBLE, FieldDescriptor.TYPE_FLOAT,
    ):
        return struct.pack(
            '>d' if field_type == FieldDescriptor.TYPE_DOUBLE else '>f',
            float(value),
        )
    if field_type in (
        FieldDescriptor.TYPE_INT32,
        FieldDescriptor.TYPE_INT64,
        FieldDescriptor.TYPE_UINT32,
        FieldDescriptor.TYPE_UINT64,
        FieldDescriptor.TYPE_SINT32,
        FieldDescriptor.TYPE_SINT64,
        FieldDescriptor.TYPE_FIXED32,
        FieldDescriptor.TYPE_FIXED64,
        FieldDescriptor.TYPE_SFIXED32,
        FieldDescriptor.TYPE_SFIXED64,
        FieldDescriptor.TYPE_ENUM,
    ):
        return str(int(value)).encode('ascii')
    raise TypeError(f'unsupported protobuf field type: {field_type}')


def _is_map_field(field):
    return (
        field.type == FieldDescriptor.TYPE_MESSAGE
        and field.message_type.GetOptions().map_entry
    )


def _canonical_message(message):
    """Encode a protobuf message independent of implementation field order."""
    fields = sorted(message.ListFields(), key=lambda item: item[0].number)
    output = bytearray(_length_prefixed(
        message.DESCRIPTOR.full_name.encode('utf-8'),
    ))
    output += _uint32(len(fields))

    for field, value in fields:
        output += _uint32(field.number)
        if _is_map_field(field):
            key_field = field.message_type.fields_by_name['key']
            value_field = field.message_type.fields_by_name['value']
            entries = sorted(
                value.items(),
                key=lambda item: _canonical_value(key_field, item[0]),
            )
            output += _uint32(len(entries))
            for key, entry_value in entries:
                entry = bytearray(_length_prefixed(
                    _canonical_value(key_field, key),
                ))
                entry += _length_prefixed(
                    _canonical_value(value_field, entry_value),
                )
                output += _length_prefixed(bytes(entry))
        elif field.is_repeated:
            output += _uint32(len(value))
            for item in value:
                output += _length_prefixed(_canonical_value(field, item))
        else:
            output += _length_prefixed(_canonical_value(field, value))

    return bytes(output)


def canonical_request(request):
    """Return the canonical byte representation hashed into signatures."""
    return _canonical_message(request)


def request_digest(request):
    """Hash the canonical representation of a protobuf request."""
    return hashlib.sha256(canonical_request(request)).digest()


def _metadata_values(metadata, key):
    values = []
    for entry in metadata or ():
        if hasattr(entry, 'key'):
            entry_key, entry_value = entry.key, entry.value
        else:
            entry_key, entry_value = entry

        if isinstance(entry_key, bytes):
            try:
                entry_key = entry_key.decode('ascii')
            except UnicodeDecodeError:
                continue
        if entry_key != key:
            continue
        if isinstance(entry_value, bytes):
            try:
                entry_value = entry_value.decode('ascii')
            except UnicodeDecodeError:
                raise AuthenticationError(f'invalid {key} metadata')
        if not isinstance(entry_value, str):
            raise AuthenticationError(f'invalid {key} metadata')
        values.append(entry_value)
    return values


def _single_metadata(metadata, key):
    values = _metadata_values(metadata, key)
    if len(values) != 1:
        raise AuthenticationError(f'missing {key} metadata')
    return values[0]


def _optional_single_metadata(metadata, key):
    values = _metadata_values(metadata, key)
    if len(values) > 1:
        raise AuthenticationError(f'duplicate {key} metadata')
    return values[0] if values else None


def _parse_timestamp(value):
    if not _TIMESTAMP_RE.fullmatch(value):
        raise AuthenticationError('invalid timestamp')
    return int(value)


def _parse_base64(value, label, expected_size=None):
    try:
        raw = base64.b64decode(value.encode('ascii'), validate=True)
    except (UnicodeEncodeError, binascii.Error):
        raise AuthenticationError(f'invalid {label}')

    if expected_size is not None and len(raw) != expected_size:
        raise AuthenticationError(f'invalid {label}')
    if base64.b64encode(raw).decode('ascii') != value:
        raise AuthenticationError(f'invalid {label}')
    return raw


def derive_key_id(key_type, raw_public_key):
    if key_type not in KEY_TYPES:
        raise ValueError(f'unsupported CSI key type: {key_type}')
    digest = hashlib.sha256(
        KEY_ID_DOMAIN
        + key_type.encode('ascii')
        + b'\x00'
        + raw_public_key
    ).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b'=').decode('ascii')


def _parse_key_id(value):
    try:
        raw = base64.b64decode(
            (value + '=').encode('ascii'),
            altchars=b'-_',
            validate=True,
        )
    except (UnicodeEncodeError, binascii.Error):
        raise AuthenticationError('invalid key id')
    if (
        len(raw) != KEY_ID_BYTES
        or base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii')
        != value
    ):
        raise AuthenticationError('invalid key id')
    return value


def _dataset_from_volume_id(volume_id):
    if not volume_id or '@' in volume_id:
        return None
    return volume_id


def _dataset_from_snapshot_id(snapshot_id):
    if not snapshot_id:
        return None

    dataset, at, name = snapshot_id.rpartition('@')
    if not dataset or not at or not name or '@' in dataset:
        return None
    return dataset


class NonceCache:
    """Remember verified request nonces until their timestamp expires.

    The cache is owned by the CSI server and used only from its event-loop
    thread. ``remember()`` performs a synchronous, await-free check-and-insert,
    so concurrent coroutines cannot interleave inside it.
    """

    def __init__(self):
        self._entries: dict[tuple[bytes, bytes], int] = {}

    def remember(
        self,
        public_key,
        nonce,
        expires_at,
        now,
    ):
        expired = [
            key for key, expiry in self._entries.items()
            if expiry < now
        ]
        for key in expired:
            del self._entries[key]

        key = (public_key, nonce)
        if key in self._entries:
            return False
        self._entries[key] = expires_at
        return True


class _Key:
    """Verification key with its derived wire key ID."""

    def __init__(self, key_type, raw_public_key):
        spec = KEY_TYPES.get(key_type)
        if spec is None:
            raise ValueError(f'unsupported CSI key type: {key_type}')
        self.key_type = key_type
        self.raw_public_key = raw_public_key
        self.key_id = derive_key_id(key_type, raw_public_key)
        self.signature_size = spec.signature_size
        self._public_key = spec.public_key_class.from_public_bytes(
            raw_public_key,
        )

    def verify(self, signature, payload):
        if len(signature) != self.signature_size:
            raise InvalidSignature

        self._public_key.verify(signature, payload)


def _unique_keys(keys):
    result = []
    seen = set()
    for key in keys:
        if key.key_id in seen:
            continue
        seen.add(key.key_id)
        result.append(key)
    return tuple(result)


class SignatureAuth:
    """Verify request signatures and resolve the request configuration."""

    def __init__(
        self,
        config,
        nonce_cache=None,
        clock=None,
    ):
        self._configuration = config.configuration
        self._window = config.server.signature_window
        self._nonce_cache = nonce_cache or NonceCache()
        self._clock = clock or time.time

        if not self._configuration.keys:
            raise ValueError('at least one CSI public key is required')

        key_objects = {}

        def key_object(key_config):
            identity = (key_config.key_type, key_config.public_key)
            public_key = key_objects.get(identity)
            if public_key is None:
                public_key = _Key(
                    key_config.key_type,
                    key_config.public_key,
                )
                key_objects[identity] = public_key
            return public_key

        self._keys = {
            name: _unique_keys(
                key_object(key_config)
                for key_config in self._configuration.keys_for(
                    configuration,
                )
            )
            for name, configuration in (
                self._configuration.configurations.items()
            )
        }
        self._fallback_keys = _unique_keys(
            key_object(key_config)
            for key_config in self._configuration.keys.values()
        )

    def _scope_for_dataset(self, dataset):
        if dataset is None:
            return ''
        configuration = self._configuration.configuration_for_dataset(
            dataset,
        )
        if configuration is None:
            return ''
        if not dataset.startswith(f'{configuration.dataset}/'):
            return ''
        return configuration.name

    def resolve_scope(self, method, request):
        """Resolve the configuration named by a CSI request."""
        if method == '/csi.v1.Controller/CreateVolume':
            name = (
                getattr(request, 'parameters', {}).get(CONFIG_SELECTOR)
                or DEFAULT_CONFIGURATION
            )
            return name
        if method in (
            '/csi.v1.Controller/DeleteVolume',
            '/csi.v1.Controller/ValidateVolumeCapabilities',
            '/csi.v1.Controller/ControllerExpandVolume',
        ):
            return self._scope_for_dataset(
                _dataset_from_volume_id(
                    getattr(request, 'volume_id', ''),
                ),
            )
        if method == '/csi.v1.Controller/CreateSnapshot':
            return self._scope_for_dataset(
                _dataset_from_volume_id(
                    getattr(request, 'source_volume_id', ''),
                ),
            )
        if method == '/csi.v1.Controller/DeleteSnapshot':
            return self._scope_for_dataset(
                _dataset_from_snapshot_id(
                    getattr(request, 'snapshot_id', ''),
                ),
            )
        return ''

    def _keys_for_scope(self, scope):
        keys = self._keys.get(scope) if scope else None
        if keys is not None:
            return keys
        return self._fallback_keys

    def verify(
        self,
        method,
        request,
        metadata,
        *,
        now=None,
    ):
        """Verify request metadata and return its resolved configuration."""
        timestamp_text = _single_metadata(metadata, METADATA_TIMESTAMP)
        nonce_text = _single_metadata(metadata, METADATA_NONCE)
        signature_text = _single_metadata(metadata, METADATA_SIGNATURE)
        key_id_text = _optional_single_metadata(metadata, METADATA_KEY_ID)

        timestamp = _parse_timestamp(timestamp_text)
        current_time = int(self._clock()) if now is None else now
        if abs(current_time - timestamp) > self._window:
            raise AuthenticationError('timestamp outside allowed window')

        nonce = _parse_base64(nonce_text, 'nonce', NONCE_SIZE)
        signature = _parse_base64(signature_text, 'signature')
        key_id = (
            _parse_key_id(key_id_text)
            if key_id_text is not None
            else None
        )
        scope = self.resolve_scope(method, request)
        payload = canonical_payload(
            method,
            timestamp_text,
            nonce,
            request_digest(request),
            key_id=key_id,
        )

        candidates = self._keys_for_scope(scope)
        if key_id is not None:
            candidates = tuple(
                candidate for candidate in candidates
                if candidate.key_id == key_id
            )

        public_key = None
        for candidate in candidates:
            try:
                candidate.verify(signature, payload)
            except InvalidSignature:
                continue
            public_key = candidate
            break
        if public_key is None:
            raise AuthenticationError('invalid signature')

        if not self._nonce_cache.remember(
            public_key.raw_public_key,
            nonce,
            timestamp + self._window,
            current_time,
        ):
            raise AuthenticationError('replayed nonce')

        return AuthScope(configuration=scope)

    async def authorize(
        self,
        configuration,
        auth_scope,
    ):
        """Require the signature scope to match the resolved configuration."""
        return (
            isinstance(auth_scope, AuthScope)
            and auth_scope.configuration == configuration.name
        )


def _unauthenticated_handler():
    async def abort(request, context):
        await context.abort(
            grpc.StatusCode.UNAUTHENTICATED, 'Invalid request signature',
        )

    return grpc.unary_unary_rpc_method_handler(abort)


class SignatureAuthInterceptor(grpc.aio.ServerInterceptor):
    """Verify a request signature before invoking any gRPC handler."""

    def __init__(self, auth):
        self._auth = auth

    async def intercept_service(
        self,
        continuation,
        handler_call_details,
    ):
        handler = await continuation(handler_call_details)
        if handler is None:
            return None
        if handler.unary_unary is None:
            return _unauthenticated_handler()

        method = handler_call_details.method

        async def verify_and_handle(
            request,
            context,
        ):
            try:
                scope = self._auth.verify(
                    method,
                    request,
                    context.invocation_metadata(),
                )
            except AuthenticationError:
                await context.abort(
                    grpc.StatusCode.UNAUTHENTICATED,
                    'Invalid request signature',
                )

            token = _current_auth_scope.set(scope)
            try:
                return await handler.unary_unary(request, context)
            finally:
                _current_auth_scope.reset(token)

        return grpc.unary_unary_rpc_method_handler(
            verify_and_handle,
            request_deserializer=handler.request_deserializer,
            response_serializer=handler.response_serializer,
        )
