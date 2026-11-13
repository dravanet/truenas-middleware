"""Tests for the direct service adapters.

These tests replace the middleware plugin modules with small fakes so they
can run without the full middleware dependency stack.  They assert the
payloads handed to the local services, which is where schema defaults matter
because the adapters call the service methods directly.
"""

import asyncio
import sys
import types

import pytest

from middlewared.tcsi.backend.dataset import DatasetBackend
from middlewared.tcsi.backend.iscsi import ISCSIBackend
from middlewared.tcsi.backend.nfs import NFSBackend
from middlewared.tcsi.backend.snapshot import SnapshotBackend
from middlewared.tcsi.errors import FailedPrecondition, Unavailable


def run(coro):
    return asyncio.run(coro)


def fake_module(name, **attributes):
    module = types.ModuleType(name)
    for key, value in attributes.items():
        setattr(module, key, value)
    return module


def service(instance):
    return type('Service', (), {'instance': instance})


# ---------------------------------------------------------------------------
# Datasets


class FakeDatasets:
    def __init__(self, row=None):
        self.row = row
        self.created = []
        self.updated = []
        self.deleted = []
        self.filters = None
        self.options = None
        self.delete_error = None

    def query(self, filters, options):
        self.filters = filters
        self.options = options
        if self.row is None:
            from middlewared.service_exception import MatchNotFound
            raise MatchNotFound()
        return self.row

    async def do_create(self, job, data):
        self.created.append((job, dict(data)))
        return {'id': data['name']}

    async def do_update(self, dataset, data):
        self.updated.append((dataset, dict(data)))
        return {'id': dataset}

    async def do_delete(self, dataset, options):
        if self.delete_error is not None:
            raise self.delete_error
        self.deleted.append((dataset, dict(options)))
        return {'id': dataset}


def install_pool(monkeypatch, instance):
    monkeypatch.setitem(
        sys.modules,
        'middlewared.plugins.pool',
        fake_module(
            'middlewared.plugins.pool',
            PoolDatasetService=service(instance),
        ),
    )


def test_dataset_get_requests_properties(monkeypatch):
    datasets = FakeDatasets({
        'id': 'tank/csi/x',
        'type': 'VOLUME',
        'comments': {'value': 'pvc-1', 'rawvalue': 'pvc-1'},
        'volsize': {'parsed': 1024, 'value': '1024'},
        'refquota': {'parsed': 0, 'value': 'none'},
        'origin': {'value': 'tank/csi/source@snap'},
        'used': {'parsed': 512, 'value': '512'},
    })
    install_pool(monkeypatch, datasets)

    info = run(DatasetBackend().get('tank/csi/x'))

    assert datasets.filters == [['id', '=', 'tank/csi/x']]
    assert datasets.options['get'] is True
    assert set(datasets.options['extra']['properties']) == {
        'comments', 'volsize', 'refquota', 'origin', 'used',
    }
    assert info.id == 'tank/csi/x'
    assert info.type == 'VOLUME'
    assert info.comments == 'pvc-1'
    assert info.volsize == 1024
    assert info.refquota == 0
    assert info.origin == 'tank/csi/source@snap'
    assert info.used == 512


def test_dataset_get_missing(monkeypatch):
    install_pool(monkeypatch, FakeDatasets())

    assert run(DatasetBackend().get('tank/csi/missing')) is None


def test_dataset_create_volume_defaults(monkeypatch):
    datasets = FakeDatasets()
    install_pool(monkeypatch, datasets)

    run(DatasetBackend().create(
        name='tank/csi/x',
        kind='VOLUME',
        comments='pvc-1',
        volsize=1 << 30,
        sparse=True,
        volblocksize='16K',
    ))

    job, data = datasets.created[0]
    assert job is None
    assert data['name'] == 'tank/csi/x'
    assert data['type'] == 'VOLUME'
    assert data['comments'] == 'pvc-1'
    assert data['volsize'] == 1 << 30
    assert data['sparse'] is True
    assert data['volblocksize'] == '16K'
    assert data['share_type'] == 'GENERIC'
    assert data['encryption'] is False
    assert data['inherit_encryption'] is True
    assert data['encryption_options'] == {}
    assert 'refquota' not in data


def test_dataset_create_filesystem_defaults(monkeypatch):
    datasets = FakeDatasets()
    install_pool(monkeypatch, datasets)

    run(DatasetBackend().create(
        name='tank/csi/x',
        kind='FILESYSTEM',
        comments='pvc-1',
        refquota=1 << 30,
        refreservation=1 << 30,
    ))

    _, data = datasets.created[0]
    assert data['refquota'] == 1 << 30
    assert data['refreservation'] == 1 << 30
    assert 'volsize' not in data
    assert 'sparse' not in data
    assert data['share_type'] == 'GENERIC'


def test_dataset_update_and_delete(monkeypatch):
    datasets = FakeDatasets()
    install_pool(monkeypatch, datasets)

    run(DatasetBackend().update('tank/csi/x', {'volsize': 2 << 30}))
    run(DatasetBackend().delete('tank/csi/x'))

    assert datasets.updated == [('tank/csi/x', {'volsize': 2 << 30})]
    assert datasets.deleted == [('tank/csi/x', {'recursive': True, 'force': False})]


def test_dataset_delete_dependent_clones(monkeypatch):
    datasets = FakeDatasets()
    datasets.delete_error = Exception('snapshot has dependent clones')
    install_pool(monkeypatch, datasets)

    with pytest.raises(FailedPrecondition, match='dependent clones'):
        run(DatasetBackend().delete('tank/csi/x'))


# ---------------------------------------------------------------------------
# Snapshots


class FakeSnapshots:
    def __init__(self, row=None):
        self.row = row
        self.created = []
        self.deleted = []
        self.cloned = []
        self.filters = None
        self.options = None
        self.delete_error = None
        self.clone_error = None
        self.clone_result = True

    def query(self, filters, options):
        self.filters = filters
        self.options = options
        if self.row is None:
            from middlewared.service_exception import MatchNotFound
            raise MatchNotFound()
        return self.row

    def do_create(self, data):
        self.created.append(dict(data))
        return {
            'name': f'{data["dataset"]}@{data["name"]}',
            'properties': {
                'creation': {'parsed': 1700000000},
                'referenced': {'parsed': 123},
            },
        }

    def do_delete(self, snapshot, options):
        if self.delete_error is not None:
            raise self.delete_error
        self.deleted.append((snapshot, dict(options)))

    def clone(self, data):
        if self.clone_error is not None:
            raise self.clone_error
        self.cloned.append(dict(data))
        return self.clone_result


def install_zfs(monkeypatch, instance):
    monkeypatch.setitem(
        sys.modules,
        'middlewared.plugins.zfs',
        fake_module('middlewared.plugins.zfs', ZFSSnapshot=service(instance)),
    )


def test_snapshot_get(monkeypatch):
    snapshots = FakeSnapshots({
        'name': 'tank/csi/x@snap',
        'properties': {
            'creation': {'parsed': 1700000000},
            'referenced': {'parsed': 123},
        },
    })
    install_zfs(monkeypatch, snapshots)

    info = run(SnapshotBackend().get('tank/csi/x', 'snap'))

    assert snapshots.filters == [['id', '=', 'tank/csi/x@snap']]
    assert snapshots.options['get'] is True
    assert info.id == 'tank/csi/x@snap'
    assert info.dataset == 'tank/csi/x'
    assert info.name == 'snap'
    assert info.creation == 1700000000
    assert info.referenced == 123


def test_snapshot_get_missing(monkeypatch):
    install_zfs(monkeypatch, FakeSnapshots())

    assert run(SnapshotBackend().get('tank/csi/x', 'snap')) is None


def test_snapshot_create_payload(monkeypatch):
    snapshots = FakeSnapshots()
    install_zfs(monkeypatch, snapshots)

    info = run(SnapshotBackend().create('tank/csi/x', 'snap'))

    assert snapshots.created == [{
        'dataset': 'tank/csi/x',
        'name': 'snap',
        'recursive': False,
        'vmware_sync': False,
        'properties': {},
    }]
    assert info.creation == 1700000000
    assert info.referenced == 123


def test_snapshot_delete_payload(monkeypatch):
    snapshots = FakeSnapshots()
    install_zfs(monkeypatch, snapshots)

    run(SnapshotBackend().delete('tank/csi/x', 'snap'))

    assert snapshots.deleted == [('tank/csi/x@snap', {'defer': False})]


def test_snapshot_delete_is_idempotent_on_missing(monkeypatch):
    snapshots = FakeSnapshots()
    snapshots.delete_error = Exception('snapshot does not exist')
    install_zfs(monkeypatch, snapshots)

    assert run(SnapshotBackend().delete('tank/csi/x', 'snap')) is False


def test_snapshot_delete_dependent_clones(monkeypatch):
    snapshots = FakeSnapshots()
    snapshots.delete_error = Exception('snapshot has dependent clones')
    install_zfs(monkeypatch, snapshots)

    with pytest.raises(FailedPrecondition, match='dependent clones'):
        run(SnapshotBackend().delete('tank/csi/x', 'snap'))


def test_snapshot_clone_payload(monkeypatch):
    snapshots = FakeSnapshots()
    install_zfs(monkeypatch, snapshots)

    run(SnapshotBackend().clone('tank/csi/x', 'snap', 'tank/csi/y'))

    assert snapshots.cloned == [{
        'snapshot': 'tank/csi/x@snap',
        'dataset_dst': 'tank/csi/y',
    }]


def test_snapshot_clone_failure(monkeypatch):
    snapshots = FakeSnapshots()
    snapshots.clone_result = False
    install_zfs(monkeypatch, snapshots)

    with pytest.raises(Unavailable, match='failed cloning'):
        run(SnapshotBackend().clone('tank/csi/x', 'snap', 'tank/csi/y'))


# ---------------------------------------------------------------------------
# NFS


class FakeShares:
    def __init__(self):
        self.created = []
        self.deleted = []
        self.rows = []

    async def query(self, filters, options):
        return self.rows

    async def do_create(self, data):
        self.created.append(dict(data))
        return {
            'id': 1,
            'comment': data['comment'],
            'paths': list(data['paths']),
        }

    async def do_delete(self, share_id):
        self.deleted.append(share_id)


def install_nfs(monkeypatch, instance):
    monkeypatch.setitem(
        sys.modules,
        'middlewared.plugins.nfs',
        fake_module(
            'middlewared.plugins.nfs',
            SharingNFSService=service(instance),
        ),
    )


def test_nfs_find_and_create(monkeypatch):
    shares = FakeShares()
    shares.rows = [{'id': 7, 'comment': 'pvc-1', 'paths': ['/mnt/tank/csi/x']}]
    install_nfs(monkeypatch, shares)

    backend = NFSBackend()
    found = run(backend.find_by_comment('pvc-1'))
    assert [(share.id, share.comment, share.paths) for share in found] == [
        (7, 'pvc-1', ('/mnt/tank/csi/x',)),
    ]

    created = run(backend.create(
        comment='pvc-2',
        path='/mnt/tank/csi/y',
        hosts=('client',),
        networks=('10.0.0.0/8',),
    ))

    assert shares.created == [{
        'paths': ['/mnt/tank/csi/y'],
        'comment': 'pvc-2',
        'enabled': True,
        'maproot_user': 'root',
        'maproot_group': 'wheel',
        'hosts': ['client'],
        'networks': ['10.0.0.0/8'],
        'alldirs': False,
        'security': [],
    }]
    assert created.id == 1

    run(backend.delete(1))
    assert shares.deleted == [1]


# ---------------------------------------------------------------------------
# iSCSI


class FakeExtents:
    def __init__(self):
        self.created = []
        self.deleted = []
        self.rows = []

    async def query(self, filters, options):
        return self.rows

    async def do_create(self, data):
        self.created.append(dict(data))
        return {
            'id': 1,
            'name': data['name'],
            'disk': data['disk'],
        }

    async def do_delete(self, extent_id, remove, force):
        self.deleted.append((extent_id, remove, force))


class FakeTargets:
    def __init__(self):
        self.created = []
        self.deleted = []
        self.rows = []

    async def query(self, filters, options):
        return self.rows

    async def do_create(self, data):
        self.created.append(dict(data))
        return {
            'id': 1,
            'name': data['name'],
            'groups': data['groups'],
        }

    async def do_delete(self, target_id, force):
        self.deleted.append((target_id, force))


class FakeAuth:
    def __init__(self):
        self.created = []
        self.updated = []
        self.deleted = []
        self.rows = []

    async def query(self, filters, options):
        return self.rows

    async def do_create(self, data):
        self.created.append(dict(data))
        return {'id': 1, 'tag': data['tag'], 'user': data['user'],
                'secret': data['secret']}

    async def do_update(self, auth_id, data):
        self.updated.append((auth_id, dict(data)))
        return {'id': auth_id, 'tag': data['tag'], 'user': 'u',
                'secret': 's' * 16}

    async def do_delete(self, auth_id):
        self.deleted.append(auth_id)


class FakeAssociations:
    def __init__(self):
        self.created = []
        self.rows = []

    async def query(self, filters, options):
        return self.rows

    async def do_create(self, data):
        self.created.append(dict(data))
        return data


def install_iscsi(monkeypatch, *, extents=None, targets=None, auth=None,
                  associations=None):
    monkeypatch.setitem(
        sys.modules,
        'middlewared.plugins.iscsi',
        fake_module(
            'middlewared.plugins.iscsi',
            iSCSITargetExtentService=service(extents or FakeExtents()),
            iSCSITargetService=service(targets or FakeTargets()),
            iSCSITargetAuthCredentialService=service(auth or FakeAuth()),
            iSCSITargetToExtentService=service(associations or FakeAssociations()),
        ),
    )


def test_iscsi_extent_payload(monkeypatch):
    extents = FakeExtents()
    install_iscsi(monkeypatch, extents=extents)

    extent = run(ISCSIBackend().create_extent(
        name='abc',
        dataset='tank/csi/x',
        comment='pvc-1',
        serial='0123456789abcd',
        pblocksize=True,
    ))

    assert extent.id == 1
    assert extents.created == [{
        'name': 'abc',
        'type': 'DISK',
        'disk': 'zvol/tank/csi/x',
        'insecure_tpc': False,
        'comment': 'pvc-1',
        'serial': '0123456789abcd',
        'pblocksize': True,
        'path': None,
        'filesize': 0,
        'blocksize': 512,
        'rpm': 'SSD',
        'enabled': True,
    }]


def test_iscsi_target_payload(monkeypatch):
    targets = FakeTargets()
    install_iscsi(monkeypatch, targets=targets)

    target = run(ISCSIBackend().create_target(
        name='abc', portal_id=1, auth_tag=1,
    ))

    assert target.id == 1
    assert targets.created == [{
        'name': 'abc',
        'mode': 'ISCSI',
        'groups': [{
            'portal': 1,
            'initiator': None,
            'authmethod': 'CHAP',
            'auth': 1,
        }],
    }]


def test_iscsi_auth_create_and_retag(monkeypatch):
    auth = FakeAuth()
    install_iscsi(monkeypatch, auth=auth)

    backend = ISCSIBackend()
    created = run(backend.create_auth(user='abc', secret='s' * 16))
    assert auth.created == [{'tag': -1, 'user': 'abc', 'secret': 's' * 16}]
    assert created.tag == -1

    updated = run(backend.set_auth_tag(created.id, created.id))
    assert auth.updated == [(1, {'tag': 1})]
    assert updated.tag == 1


def test_iscsi_association_and_extent_delete(monkeypatch):
    extents = FakeExtents()
    associations = FakeAssociations()
    install_iscsi(
        monkeypatch, extents=extents, associations=associations,
    )

    backend = ISCSIBackend()
    run(backend.create_association(target_id=1, extent_id=2))
    assert associations.created == [{
        'target': 1, 'extent': 2, 'lunid': 0,
    }]
    assert run(backend.find_association(1, 2)) is False

    run(backend.delete_extent(2))
    assert extents.deleted == [(2, False, False)]


def test_iscsi_find_extent_multiple_rows_is_error(monkeypatch):
    extents = FakeExtents()
    extents.rows = [
        {'id': 1, 'name': 'abc', 'disk': 'zvol/tank/csi/x'},
        {'id': 2, 'name': 'abc', 'disk': 'zvol/tank/csi/y'},
    ]
    install_iscsi(monkeypatch, extents=extents)

    with pytest.raises(Unavailable, match='Unexpected result'):
        run(ISCSIBackend().find_extent('abc'))


def test_iscsi_global_basename(monkeypatch):
    class Global:
        async def config(self):
            return {'basename': 'iqn.2005-10.org.freenas.ctl'}

    monkeypatch.setitem(
        sys.modules,
        'middlewared.plugins.iscsi_.iscsi_global',
        fake_module(
            'middlewared.plugins.iscsi_.iscsi_global',
            ISCSIGlobalService=service(Global()),
        ),
    )

    assert run(ISCSIBackend().global_basename()) == (
        'iqn.2005-10.org.freenas.ctl'
    )


def test_iscsi_global_basename_missing(monkeypatch):
    class Global:
        async def config(self):
            return {'basename': ''}

    monkeypatch.setitem(
        sys.modules,
        'middlewared.plugins.iscsi_.iscsi_global',
        fake_module(
            'middlewared.plugins.iscsi_.iscsi_global',
            ISCSIGlobalService=service(Global()),
        ),
    )

    with pytest.raises(Unavailable, match='not configured'):
        run(ISCSIBackend().global_basename())
