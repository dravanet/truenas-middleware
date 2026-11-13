"""Strict loader for /data/tcsi/controller.yml."""

import base64
import binascii
import os

import yaml

from .ids import is_safe_dataset_path
from .keytypes import KEY_TYPES
from .model import (
    ControllerConfig,
    DEFAULT_SIGNATURE_WINDOW,
    ISCSIConfig,
    KeyConfig,
    LocalConfiguration,
    NFSConfig,
    ServerConfig,
    VolumeConfig,
    DEFAULT_LISTEN,
)


DEFAULT_CONFIG_PATH = '/data/tcsi/controller.yml'

SCHEMA_VERSION = 1

VOLBLOCKSIZES = frozenset({
    '512', '1K', '2K', '4K', '8K', '16K', '32K', '64K', '128K',
})

DELETE_POLICIES = frozenset({'delete', 'retain'})

MAX_UNIX_SOCKET_PATH = 103


class ConfigError(Exception):
    pass


class ConfigNotFound(ConfigError):
    pass


class _UniqueKeyLoader(yaml.SafeLoader):
    pass


def _construct_mapping(
    loader,
    node,
    deep=False,
):
    if not isinstance(node, yaml.MappingNode):
        raise yaml.constructor.ConstructorError(
            None, None, 'expected a mapping node', node.start_mark,
        )

    loader.flatten_mapping(node)
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            hash(key)
        except TypeError:
            raise yaml.constructor.ConstructorError(
                'while constructing a mapping', node.start_mark,
                f'found unhashable key {key!r}', key_node.start_mark,
            )
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                'while constructing a mapping', node.start_mark,
                f'found duplicate key {key!r}', key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_mapping,
)


def _mapping(value, path):
    if not isinstance(value, dict):
        raise ConfigError(f'{path} must be a mapping')
    return value


def _check_keys(
    value,
    allowed,
    path,
):
    unknown = sorted(str(key) for key in value if key not in allowed)
    if unknown:
        raise ConfigError(
            f'{path} contains unsupported key(s): {", ".join(unknown)}'
        )


def _string(value, path, allow_empty=False):
    if not isinstance(value, str):
        raise ConfigError(f'{path} must be a string')
    if not allow_empty and not value:
        raise ConfigError(f'{path} must not be empty')
    return value


def _public_key(value, path, key_type):
    value = _string(value, path)
    try:
        raw = base64.b64decode(value.encode('ascii'), validate=True)
    except (UnicodeEncodeError, binascii.Error):
        raise ConfigError(f'{path} must be a base64-encoded public key')
    if base64.b64encode(raw).decode('ascii') != value:
        raise ConfigError(f'{path} must use canonical padded base64 encoding')

    expected_size = KEY_TYPES[key_type].public_key_size
    if len(raw) != expected_size:
        raise ConfigError(
            f'{path} must decode to a {expected_size}-byte {key_type} key'
        )
    return raw


def _parse_keys(raw):
    raw = _mapping(raw, 'keys')
    if not raw:
        raise ConfigError('keys must not be empty')

    keys = {}
    for name, key_raw in raw.items():
        if not isinstance(name, str) or not name:
            raise ConfigError('keys names must be non-empty strings')
        path = f'keys.{name}'
        key_raw = _mapping(key_raw, path)
        _check_keys(key_raw, {'alg', 'publickey'}, path)

        if 'alg' not in key_raw:
            raise ConfigError(f'{path}.alg is required')
        key_type = _string(key_raw['alg'], f'{path}.alg')
        if key_type not in KEY_TYPES:
            raise ConfigError(
                f'{path}.alg must be one of '
                f'{", ".join(sorted(KEY_TYPES))}'
            )

        if 'publickey' not in key_raw:
            raise ConfigError(f'{path}.publickey is required')
        public_key = _public_key(
            key_raw['publickey'], f'{path}.publickey', key_type,
        )

        keys[name] = KeyConfig(
            name=name,
            key_type=key_type,
            public_key=public_key,
        )
    return keys


def _key_references(value, path, keys):
    if not isinstance(value, list) or not value:
        raise ConfigError(f'{path} must be a non-empty list of key names')

    result = []
    seen = set()
    for index, item in enumerate(value):
        item_path = f'{path}[{index}]'
        name = _string(item, item_path)
        if name not in keys:
            raise ConfigError(f'{item_path} references unknown key {name!r}')
        if name in seen:
            raise ConfigError(f'{item_path} repeats key {name!r}')
        seen.add(name)
        result.append(name)
    return tuple(result)


def _boolean(value, path):
    if not isinstance(value, bool):
        raise ConfigError(f'{path} must be a boolean')
    return value


def _integer(
    value,
    path,
    minimum=None,
    maximum=None,
):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f'{path} must be an integer')
    if minimum is not None and value < minimum:
        raise ConfigError(f'{path} must be at least {minimum}')
    if maximum is not None and value > maximum:
        raise ConfigError(f'{path} must be at most {maximum}')
    return value


def _string_list(value, path):
    if value is None:
        return ()
    if not isinstance(value, list):
        raise ConfigError(f'{path} must be a list of strings')
    result = []
    for index, item in enumerate(value):
        result.append(_string(item, f'{path}[{index}]'))
    return tuple(result)


def _host_port(value, path, allow_zero=False):
    value = _string(value, path)
    if any(char.isspace() for char in value):
        raise ConfigError(f'{path} must be a host:port value without whitespace')

    if value.startswith('['):
        end = value.find(']')
        if end == -1 or end + 1 >= len(value) or value[end + 1] != ':':
            raise ConfigError(f'{path} must be a host:port value')
        host = value[1:end]
        port_text = value[end + 2:]
        if ']' in host or not host:
            raise ConfigError(f'{path} must be a host:port value')
    else:
        host, separator, port_text = value.rpartition(':')
        if not separator or not host or ':' in host or ']' in host:
            raise ConfigError(f'{path} must be a host:port value')

    if not port_text.isdigit():
        raise ConfigError(f'{path} port must be an integer')
    port = int(port_text)
    minimum = 0 if allow_zero else 1
    if not minimum <= port <= 65535:
        raise ConfigError(f'{path} port must be between {minimum} and 65535')

    return value


def _unix_socket_path(value):
    if value.startswith('unix://'):
        return value[len('unix://'):]
    if value.startswith('unix:'):
        return value[len('unix:'):]
    if value.startswith('/'):
        return value
    return None


def _parse_listen(
    value,
    path,
    allow_zero=False,
):
    value = _string(value, path)
    socket_path = _unix_socket_path(value)

    if socket_path is not None:
        if not socket_path.startswith('/'):
            raise ConfigError(f'{path} Unix socket path must be absolute')
        if socket_path.endswith('/'):
            raise ConfigError(
                f'{path} Unix socket path must not be a directory'
            )
        if any(char.isspace() or char == '\x00' for char in socket_path):
            raise ConfigError(
                f'{path} Unix socket path must not contain whitespace or NUL'
            )
        if len(os.fsencode(socket_path)) > MAX_UNIX_SOCKET_PATH:
            raise ConfigError(f'{path} Unix socket path is too long')

        return f'unix:{socket_path}'

    return _host_port(value, path, allow_zero=allow_zero)


def _parse_server(raw):
    if raw is None:
        return ServerConfig()

    raw = _mapping(raw, 'server')
    _check_keys(raw, {'listen', 'signatureWindow'}, 'server')

    listen = DEFAULT_LISTEN
    if 'listen' in raw:
        listen = _parse_listen(
            raw['listen'], 'server.listen', allow_zero=True,
        )

    signature_window = DEFAULT_SIGNATURE_WINDOW
    if 'signatureWindow' in raw:
        signature_window = _integer(
            raw['signatureWindow'],
            'server.signatureWindow',
            minimum=1,
        )

    return ServerConfig(
        listen=listen,
        signature_window=signature_window,
    )


def _parse_nfs(raw, path):
    raw = _mapping(raw, path)
    _check_keys(raw, {'server', 'allowedhosts', 'allowednetworks'}, path)

    if 'server' not in raw:
        raise ConfigError(f'{path}.server is required')
    server = _string(raw['server'], f'{path}.server')
    if any(char.isspace() for char in server) or '/' in server:
        raise ConfigError(f'{path}.server must be a host name or address')

    hosts = _string_list(raw.get('allowedhosts'), f'{path}.allowedhosts')
    networks = _string_list(raw.get('allowednetworks'), f'{path}.allowednetworks')

    return NFSConfig(
        server=server,
        allowedhosts=hosts,
        allowednetworks=networks,
    )


def _parse_iscsi(raw, path):
    raw = _mapping(raw, path)
    _check_keys(
        raw,
        {'portal', 'portalid', 'volblocksize', 'disableReportBlockSize'},
        path,
    )

    if 'portal' not in raw:
        raise ConfigError(f'{path}.portal is required')
    portal = _host_port(raw['portal'], f'{path}.portal')

    if 'portalid' not in raw:
        raise ConfigError(f'{path}.portalid is required')
    portalid = _integer(raw['portalid'], f'{path}.portalid', minimum=1)

    volblocksize = None
    if raw.get('volblocksize') is not None:
        volblocksize = _string(raw['volblocksize'], f'{path}.volblocksize')
        if volblocksize not in VOLBLOCKSIZES:
            raise ConfigError(
                f'{path}.volblocksize must be one of '
                f'{", ".join(sorted(VOLBLOCKSIZES))}'
            )

    disable_report_block_size = False
    if 'disableReportBlockSize' in raw:
        disable_report_block_size = _boolean(
            raw['disableReportBlockSize'],
            f'{path}.disableReportBlockSize',
        )

    return ISCSIConfig(
        portal=portal,
        portalid=portalid,
        volblocksize=volblocksize,
        disable_report_block_size=disable_report_block_size,
    )


def _parse_volume_config(
    raw,
    name,
    path,
    global_nfs,
    global_iscsi,
    keys,
):
    raw = _mapping(raw, path)
    _check_keys(
        raw,
        {'dataset', 'deletePolicy', 'sparse', 'nfs', 'iscsi', 'keys'},
        path,
    )

    if 'dataset' not in raw:
        raise ConfigError(f'{path}.dataset is required')
    dataset = _string(raw['dataset'], f'{path}.dataset')
    if not is_safe_dataset_path(dataset):
        raise ConfigError(f'{path}.dataset is not a safe ZFS dataset path')

    if 'deletePolicy' not in raw:
        raise ConfigError(f'{path}.deletePolicy is required')
    delete_policy = _string(raw['deletePolicy'], f'{path}.deletePolicy')
    if delete_policy not in DELETE_POLICIES:
        raise ConfigError(
            f'{path}.deletePolicy must be one of '
            f'{", ".join(sorted(DELETE_POLICIES))}'
        )

    sparse = False
    if 'sparse' in raw:
        sparse = _boolean(raw['sparse'], f'{path}.sparse')

    key_names = None
    if 'keys' in raw:
        key_names = _key_references(
            raw['keys'], f'{path}.keys', keys,
        )

    nfs = global_nfs
    if raw.get('nfs') is not None:
        nfs = _parse_nfs(raw['nfs'], f'{path}.nfs')

    iscsi = global_iscsi
    if raw.get('iscsi') is not None:
        iscsi = _parse_iscsi(raw['iscsi'], f'{path}.iscsi')

    return VolumeConfig(
        name=name,
        dataset=dataset,
        delete_policy=delete_policy,
        sparse=sparse,
        nfs=nfs,
        iscsi=iscsi,
        keys=key_names,
    )


def _parse_local_configuration(raw):
    if 'keys' not in raw:
        raise ConfigError('keys is required')
    keys = _parse_keys(raw['keys'])

    global_nfs = None
    if raw.get('nfs') is not None:
        global_nfs = _parse_nfs(raw['nfs'], 'nfs')

    global_iscsi = None
    if raw.get('iscsi') is not None:
        global_iscsi = _parse_iscsi(raw['iscsi'], 'iscsi')

    if 'configurations' not in raw:
        raise ConfigError('configurations is required')
    configurations_raw = _mapping(raw['configurations'], 'configurations')
    if not configurations_raw:
        raise ConfigError('configurations must not be empty')

    configurations = {}
    datasets = {}
    for config_name, config_raw in configurations_raw.items():
        if not isinstance(config_name, str) or not config_name:
            raise ConfigError(
                'configurations keys must be non-empty strings'
            )
        config = _parse_volume_config(
            config_raw,
            config_name,
            f'configurations.{config_name}',
            global_nfs,
            global_iscsi,
            keys,
        )
        if config.dataset in datasets:
            raise ConfigError(
                f'configurations.{config_name}.dataset duplicates '
                f'{datasets[config.dataset]}'
            )
        datasets[config.dataset] = config_name
        configurations[config_name] = config

    return LocalConfiguration(
        nfs=global_nfs,
        iscsi=global_iscsi,
        keys=keys,
        configurations=configurations,
    )


def parse_config(
    raw,
    path=DEFAULT_CONFIG_PATH,
):
    raw = _mapping(raw, 'config')
    if 'nas' in raw:
        raise ConfigError(
            "'nas' is no longer supported; move its contents to the top level"
        )
    _check_keys(
        raw,
        {
            'schemaVersion',
            'server',
            'keys',
            'nfs',
            'iscsi',
            'configurations',
        },
        'config',
    )

    if 'schemaVersion' not in raw:
        raise ConfigError('schemaVersion is required and must be 1')
    schema_version = _integer(raw['schemaVersion'], 'schemaVersion')
    if schema_version != SCHEMA_VERSION:
        raise ConfigError(
            f'schemaVersion must be {SCHEMA_VERSION}, got {schema_version}'
        )

    server = _parse_server(raw.get('server'))

    return ControllerConfig(
        path=path,
        server=server,
        configuration=_parse_local_configuration(raw),
    )


def resolve_config_path(
    path=None,
):
    config_path = (
        path
        or os.environ.get('TCSI_CONFIG')
        or DEFAULT_CONFIG_PATH
    )
    return os.fspath(config_path)


def load_config(
    path=None,
):
    config_path = resolve_config_path(path)

    if not os.path.isabs(config_path):
        raise ConfigError(f'config path must be absolute: {config_path}')

    try:
        with open(config_path, 'rb') as config_file:
            data = config_file.read()
    except FileNotFoundError:
        raise ConfigNotFound(f'config file not found: {config_path}')
    except OSError as error:
        raise ConfigError(f'cannot read config file {config_path}: {error}')

    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError as error:
        raise ConfigError(f'config file is not valid UTF-8: {error}')

    try:
        raw = yaml.load(text, Loader=_UniqueKeyLoader)
    except yaml.YAMLError as error:
        raise ConfigError(f'invalid YAML: {error}')

    if raw is None:
        raise ConfigError('config file is empty')

    return parse_config(raw, config_path)
