"""Identifier, path and volume-context helpers.

Dataset names are intentionally identical to the Go truenas-csi controller so
that existing PersistentVolumes keep working.  Volume and snapshot ids are
plain ZFS names here; the Go controller adds and strips the NAS routing
prefix, so this controller never has to know about it.
"""

import base64
import hashlib
import json
import re

from .errors import InvalidArgument, InvalidSnapshotID, InvalidVolumeID


ZBASE32_ALPHABET = 'ybndrfg8ejkmcpqxot1uwisza345h769'

_UNSAFE_DATASET_RE = re.compile(r'[\x00-\x20\x7f@#]')
_MANAGED_SNAPSHOT_RE = re.compile(rf'^[{ZBASE32_ALPHABET}]{{32}}$')


def zbase32_encode(data: bytes) -> str:
    """Encode bytes using z-base-32, MSB-first, as tv42/zbase32 does."""
    out = []
    value = 0
    bits = 0
    for byte in data:
        value = (value << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(ZBASE32_ALPHABET[(value >> bits) & 0x1f])
    if bits:
        out.append(ZBASE32_ALPHABET[(value << (5 - bits)) & 0x1f])
    return ''.join(out)


def dataset_from_req_name(name: str) -> str:
    return zbase32_encode(hashlib.sha1(name.encode('utf-8')).digest())


def dataset_target_name(dataset: str) -> str:
    return dataset.rsplit('/', 1)[-1]


def split_volume_id(volume_id_value: str) -> str:
    """Return the dataset from a volume id.

    The Go controller owns the ``<nas>:`` routing prefix.  This controller
    only ever sees the dataset part.
    """
    if not volume_id_value:
        raise InvalidArgument('No VolumeId specified')

    if not is_safe_dataset_path(volume_id_value):
        raise InvalidVolumeID(f'Invalid VolumeId received: {volume_id_value}')

    return volume_id_value


def snapshot_id(dataset: str, name: str) -> str:
    return f'{dataset}@{name}'


def split_snapshot_id(snapshot_id_value: str):
    """Return ``(dataset, snapshot name)`` for a snapshot id."""
    if not snapshot_id_value:
        raise InvalidArgument('No SnapshotId specified')

    dataset, at, name = snapshot_id_value.rpartition('@')
    if (
        not dataset or not at or not name
        or not is_safe_dataset_path(dataset)
    ):
        raise InvalidSnapshotID(
            f'Invalid SnapshotId received: {snapshot_id_value}'
        )

    return dataset, name


def is_managed_snapshot_name(name: str) -> bool:
    """Whether ``name`` has the exact generated CSI snapshot format."""
    return bool(isinstance(name, str) and _MANAGED_SNAPSHOT_RE.fullmatch(name))


def is_safe_dataset_path(dataset: str) -> bool:
    if not isinstance(dataset, str) or not dataset:
        return False
    if dataset.startswith('/') or dataset.endswith('/'):
        return False
    if '//' in dataset:
        return False
    if _UNSAFE_DATASET_RE.search(dataset):
        return False

    for component in dataset.split('/'):
        if component in ('', '.', '..'):
            return False
        if len(component) > 255:
            return False

    return True


def dataset_is_under_root(dataset: str, root: str) -> bool:
    return dataset.startswith(f'{root}/')


def encode_volume_context(context: dict) -> str:
    payload = json.dumps(context, separators=(',', ':')).encode('utf-8')
    return base64.b64encode(payload).decode('ascii')


def decode_volume_context(encoded: str) -> dict:
    return json.loads(base64.b64decode(encoded.encode('ascii')))
