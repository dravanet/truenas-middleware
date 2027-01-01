import base64

import pytest

from middlewared.tcsi.errors import (
    InvalidArgument,
    InvalidSnapshotID,
    InvalidVolumeID,
)
from middlewared.tcsi.ids import (
    dataset_from_req_name,
    dataset_is_under_root,
    decode_volume_context,
    encode_volume_context,
    is_managed_snapshot_name,
    is_safe_dataset_path,
    snapshot_id,
    split_snapshot_id,
    split_volume_id,
    zbase32_encode,
)


@pytest.mark.parametrize('data,encoded', [
    (b'', ''),
    (b'\x00', 'yy'),
    (b'\xff', '9h'),
    (b'\x00\x01\x02\x03\x04', 'yyyoryar'),
    (b'foobar', 'c3zs6aubqe'),
])
def test_zbase32(data, encoded):
    assert zbase32_encode(data) == encoded


@pytest.mark.parametrize('name,digest', [
    ('', '5eh48516ppfo4c1iz9z3kaya1nz7obaj'),
    ('test', 'iffe93qcsgp4c8ncbb378rxjo6cn9q6u'),
    ('pvc-1234', 'pkyhoci9wszdy97x1forsq6a9jtpbb37'),
])
def test_dataset_from_req_name(name, digest):
    assert dataset_from_req_name(name) == digest


def test_split_volume_id():
    assert split_volume_id('tank/csi/abc') == 'tank/csi/abc'
    assert split_volume_id('tank/csi/a:b') == 'tank/csi/a:b'


@pytest.mark.parametrize('value', [
    '', 'tank/csi/x@snap', 'tank/../csi/x', 'tank/csi//x',
    '/tank/csi/x', 'tank/csi/x ', 'tank/csi/#x',
])
def test_split_volume_id_invalid(value):
    error = InvalidArgument if value == '' else InvalidVolumeID
    with pytest.raises(error):
        split_volume_id(value)


def test_snapshot_id_roundtrip():
    value = snapshot_id('tank/csi/abc', 'a' * 32)
    assert value == f'tank/csi/abc@{"a" * 32}'
    assert split_snapshot_id(value) == ('tank/csi/abc', 'a' * 32)


@pytest.mark.parametrize('value', [
    '', 'no-at', '@name', 'dataset@', 'a@b@c',
    'tank/../csi@snap', 'tank/csi#x@snap', 'tank/csi/x @snap',
])
def test_split_snapshot_id_invalid(value):
    error = InvalidArgument if value == '' else InvalidSnapshotID
    with pytest.raises(error):
        split_snapshot_id(value)


@pytest.mark.parametrize('name,managed', [
    ('ybndrfg8ejkmcpqxot1uwisza345h769', True),
    ('0' * 32, False),
    ('ybndrfg8ejkmcpqxot1uwisza345h76', False),
    ('ybndrfg8ejkmcpqxot1uwisza345h7690', False),
    ('manual', False),
])
def test_is_managed_snapshot_name(name, managed):
    assert is_managed_snapshot_name(name) is managed


@pytest.mark.parametrize('dataset,safe', [
    ('tank/csi', True),
    ('tank/csi/abc', True),
    ('', False),
    ('/tank/csi', False),
    ('tank/csi/', False),
    ('tank//csi', False),
    ('tank/../csi', False),
    ('tank/./csi', False),
    ('tank/csi@snap', False),
    ('tank/csi#x', False),
    ('tank/csi ', False),
    ('tank/\tcsi', False),
    ('x' * 256, False),
])
def test_is_safe_dataset_path(dataset, safe):
    assert is_safe_dataset_path(dataset) is safe


def test_dataset_is_under_root():
    assert dataset_is_under_root('tank/csi/abc', 'tank/csi')
    assert not dataset_is_under_root('tank/csi', 'tank/csi')
    assert not dataset_is_under_root('tank/csi2/abc', 'tank/csi')
    assert not dataset_is_under_root('tank/CSI/abc', 'tank/csi')


def test_volume_context_exact_encoding():
    context = {
        'iscsi': {
            'portal': 'nas:3260',
            'target': 'iqn.2005-10.org.freenas.ctl:abc',
            'inAuth': {'username': 'abc', 'password': 'secret'},
        },
    }
    encoded = encode_volume_context(context)
    assert encoded == base64.b64encode(
        b'{"iscsi":{"portal":"nas:3260",'
        b'"target":"iqn.2005-10.org.freenas.ctl:abc",'
        b'"inAuth":{"username":"abc","password":"secret"}}}'
    ).decode()
    assert decode_volume_context(encoded) == context
    assert decode_volume_context(encode_volume_context(
        {'nfs': {'address': 'nas:/mnt/tank/csi/x'}}
    )) == {'nfs': {'address': 'nas:/mnt/tank/csi/x'}}
