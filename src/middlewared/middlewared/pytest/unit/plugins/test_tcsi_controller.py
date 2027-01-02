import asyncio

import pytest

from middlewared.tcsi import controller as controller_module
from middlewared.tcsi.controller import Controller
from middlewared.tcsi.errors import (
    AlreadyExists,
    FailedPrecondition,
    Internal,
    InvalidArgument,
    InvalidVolumeID,
    NotFound,
    OutOfRange,
    Unauthenticated,
    Unavailable,
    UnsafeVolumeID,
)
from middlewared.tcsi.ids import (
    dataset_from_req_name,
    decode_volume_context,
    snapshot_id,
)
from middlewared.tcsi.locks import VolumeLocks
from middlewared.tcsi.model import (
    CONFIG_SELECTOR,
    AccessMode,
    CapacityRange,
    ControllerExpandVolumeRequest,
    CreateSnapshotRequest,
    CreateVolumeRequest,
    DeleteSnapshotRequest,
    DeleteVolumeRequest,
    NFSShare,
    SnapshotInfo,
    ValidateVolumeCapabilitiesRequest,
    VolumeCapability,
    VolumeContentSource,
)

from tcsi_test_support import (
    AllowAllAuth,
    FakeBackend,
    TESTPUBLICKEY0,
    TESTPUBLICKEY1,
    make_config,
)


GIB = 1 << 30

MOUNT_SINGLE = VolumeCapability(
    is_mount=True, access_mode=AccessMode.SINGLE_NODE_WRITER,
)
MOUNT_MULTI = VolumeCapability(
    is_mount=True, access_mode=AccessMode.MULTI_NODE_MULTI_WRITER,
)
BLOCK = VolumeCapability(
    is_block=True, access_mode=AccessMode.SINGLE_NODE_WRITER,
)


def run(coro):
    return asyncio.run(coro)


def build_controller(config=None, backend=None, auth=None):
    backend = backend or FakeBackend()
    controller = Controller(
        config or make_config(),
        backend,
        VolumeLocks(),
        auth or AllowAllAuth(),
    )
    return controller, backend


def create_request(name='pvc-1', capabilities=(MOUNT_SINGLE,), capacity=GIB,
                   parameters=None, volume_content_source=None):
    capacity_range = None
    if capacity is not None:
        capacity_range = CapacityRange(capacity, capacity)
    return CreateVolumeRequest(
        name=name,
        capacity_range=capacity_range,
        volume_capabilities=tuple(capabilities),
        parameters=dict(parameters or {}),
        volume_content_source=volume_content_source,
    )


def expected_dataset(root='tank/csi', name='pvc-1'):
    return f'{root}/{dataset_from_req_name(name)}'


def create_snapshot_request(source_volume_id, name):
    return CreateSnapshotRequest(
        source_volume_id=source_volume_id,
        name=name,
    )


def seed_snapshot(backend, dataset, name, creation=1700000000,
                  referenced=0):
    snapshot = SnapshotInfo(
        id=f'{dataset}@{name}',
        dataset=dataset,
        name=name,
        creation=creation,
        referenced=referenced,
    )
    backend.snapshot.snapshots[(dataset, name)] = snapshot
    return snapshot


def test_create_filesystem_volume(monkeypatch):
    permissions = []
    monkeypatch.setattr(
        controller_module, 'set_world_writable',
        lambda path: permissions.append(path),
    )
    controller, backend = build_controller()

    result = run(controller.create_volume(create_request(
        capabilities=(MOUNT_MULTI,),
    )))

    dataset = expected_dataset()
    assert result.volume_id == dataset
    assert result.capacity_bytes == GIB
    assert backend.dataset.datasets[dataset].type == 'FILESYSTEM'
    assert backend.dataset.datasets[dataset].comments == 'pvc-1'
    assert backend.dataset.created[0]['refquota'] == GIB
    assert backend.dataset.created[0]['refreservation'] == GIB
    assert permissions == [f'/mnt/{dataset}']

    assert backend.nfs.created == [{
        'comment': 'pvc-1',
        'path': f'/mnt/{dataset}',
        'hosts': ('client.example.com',),
        'networks': ('10.0.0.0/8',),
    }]
    assert decode_volume_context(result.volume_context['b64']) == {
        'nfs': {'address': f'nas.example.com:/mnt/{dataset}'},
    }


def test_create_sparse_filesystem_volume(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()

    run(controller.create_volume(create_request(
        capabilities=(MOUNT_MULTI,),
        parameters={CONFIG_SELECTOR: 'sparse'},
    )))

    assert backend.dataset.created[0]['refreservation'] is None


def test_create_block_volume():
    controller, backend = build_controller()

    result = run(controller.create_volume(create_request(
        capabilities=(BLOCK,),
    )))

    dataset = expected_dataset()
    target_name = dataset_from_req_name('pvc-1')
    assert backend.dataset.datasets[dataset].type == 'VOLUME'
    assert backend.dataset.datasets[dataset].volsize == GIB
    assert backend.dataset.created[0]['sparse'] is False
    assert backend.dataset.created[0]['volblocksize'] == '16K'

    extent = backend.iscsi.extents[target_name]
    assert extent.disk == f'zvol/{dataset}'
    assert backend.iscsi.extent_created['comment'] == 'pvc-1'
    assert backend.iscsi.extent_created['pblocksize'] is False
    assert len(backend.iscsi.extent_created['serial']) == 14
    int(backend.iscsi.extent_created['serial'], 16)

    auth = next(iter(backend.iscsi.auths.values()))
    assert auth.tag == auth.id
    assert auth.user == target_name
    assert len(auth.secret) == 16

    target = backend.iscsi.targets[target_name]
    assert target.groups[0].portal == 1
    assert target.groups[0].authmethod == 'CHAP'
    assert target.groups[0].auth == auth.id
    assert (target.id, extent.id) in backend.iscsi.associations

    assert decode_volume_context(result.volume_context['b64']) == {
        'iscsi': {
            'portal': 'nas.example.com:3260',
            'target': f'iqn.2005-10.org.freenas.ctl:{target_name}',
            'inAuth': {
                'username': target_name,
                'password': auth.secret,
            },
        },
    }


def test_create_volume_without_capacity_range(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()

    result = run(controller.create_volume(create_request(
        capabilities=(MOUNT_MULTI,), capacity=None,
    )))

    assert result.capacity_bytes == GIB
    assert backend.dataset.created[0]['refquota'] == GIB


def test_create_volume_with_required_only(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    request = CreateVolumeRequest(
        name='pvc-1',
        capacity_range=CapacityRange(required_bytes=2 * GIB, limit_bytes=0),
        volume_capabilities=(MOUNT_MULTI,),
        parameters={},
    )

    result = run(controller.create_volume(request))

    assert result.capacity_bytes == 2 * GIB
    assert backend.dataset.created[0]['refquota'] == 2 * GIB


def test_create_volume_is_idempotent(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()

    first = run(controller.create_volume(create_request(
        capabilities=(MOUNT_MULTI,),
    )))
    second = run(controller.create_volume(create_request(
        capabilities=(MOUNT_MULTI,),
    )))

    assert first.volume_id == second.volume_id
    assert first.volume_context == second.volume_context
    dataset = expected_dataset()
    assert list(backend.dataset.datasets) == [dataset]
    assert len(backend.nfs.shares) == 1
    assert len(backend.iscsi.targets) == 0


def test_create_volume_changed_capacity(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()

    run(controller.create_volume(create_request()))

    with pytest.raises(AlreadyExists, match='capacity requirements changed'):
        run(controller.create_volume(create_request(capacity=2 * GIB)))


def test_create_volume_hash_collision(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    dataset = expected_dataset()

    async def seed():
        await backend.dataset.create(
            name=dataset,
            kind='FILESYSTEM',
            comments='another request',
            refquota=GIB,
        )

    run(seed())

    with pytest.raises(Unavailable, match='hash collision'):
        run(controller.create_volume(create_request()))


def test_create_volume_invalid_arguments():
    controller, _ = build_controller()

    with pytest.raises(InvalidArgument, match='No name specified'):
        run(controller.create_volume(create_request(name='')))

    with pytest.raises(InvalidArgument, match='No VolumeCapabilities'):
        run(controller.create_volume(create_request(capabilities=())))

    with pytest.raises(InvalidArgument, match='Invalid VolumeCapabilities'):
        run(controller.create_volume(create_request(
            capabilities=(BLOCK, MOUNT_MULTI),
        )))


def test_create_volume_unknown_configuration():
    controller, _ = build_controller()

    with pytest.raises(Unavailable, match='No configuration found'):
        run(controller.create_volume(create_request(
            parameters={CONFIG_SELECTOR: 'other'},
        )))


def test_create_volume_nas_selector_is_ignored(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()

    result = run(controller.create_volume(create_request(
        capabilities=(MOUNT_MULTI,),
        parameters={'truenas-csi.dravanet.net/nas': 'remote:nas'},
    )))

    dataset = expected_dataset()
    assert result.volume_id == dataset
    assert backend.dataset.datasets[dataset].type == 'FILESYSTEM'
    assert backend.nfs.shares[0].comment == 'pvc-1'


def test_create_block_without_iscsi_configuration():
    raw = {
        'schemaVersion': 1,
        'clients': {
            'client1': {
                'keys': [
                    {
                        'alg': 'ml-dsa-44',
                        'publickey': TESTPUBLICKEY0,
                    },
                ],
                'configurations': {
                    'default': {
                        'dataset': 'tank/csi',
                        'deletePolicy': 'delete',
                    },
                },
            },
        },
    }
    from middlewared.tcsi.config import parse_config
    controller, _ = build_controller(config=parse_config(raw))

    with pytest.raises(Unavailable, match='cannot provision iscsi'):
        run(controller.create_volume(create_request(capabilities=(BLOCK,))))


def test_filesystem_multi_node_capability_is_allowed(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()

    run(controller.create_volume(create_request(capabilities=(MOUNT_MULTI,))))

    assert list(backend.dataset.datasets) == [expected_dataset()]


def test_delete_filesystem_volume(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    dataset = expected_dataset()

    run(controller.create_volume(create_request(capabilities=(MOUNT_MULTI,))))
    run(controller.delete_volume(DeleteVolumeRequest(
        volume_id=dataset,
    )))

    assert dataset not in backend.dataset.datasets
    assert backend.nfs.shares == []
    assert backend.dataset.deleted == [(dataset, True)]


def test_delete_block_volume():
    controller, backend = build_controller()
    dataset = expected_dataset()
    run(controller.create_volume(create_request(capabilities=(BLOCK,))))

    run(controller.delete_volume(DeleteVolumeRequest(
        volume_id=dataset,
    )))

    assert dataset not in backend.dataset.datasets
    assert backend.iscsi.extents == {}
    assert backend.iscsi.targets == {}
    assert backend.iscsi.auths == {}
    assert backend.iscsi.associations == set()
    assert ('target', 1) in backend.iscsi.deleted
    assert ('auth', 1) in backend.iscsi.deleted
    assert ('extent', 1) in backend.iscsi.deleted
    assert backend.dataset.deleted == [(dataset, True)]


def test_delete_retain_policy(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    dataset = expected_dataset(root='tank/kept')
    run(controller.create_volume(create_request(
        capabilities=(MOUNT_MULTI,),
        parameters={CONFIG_SELECTOR: 'retained'},
    )))

    run(controller.delete_volume(DeleteVolumeRequest(
        volume_id=dataset,
    )))

    assert dataset in backend.dataset.datasets
    assert backend.nfs.shares == []
    assert backend.dataset.deleted == []
    comments = backend.dataset.datasets[dataset].comments
    assert comments.startswith('pvc-1 [RETAINED=')
    assert comments.endswith(']')


def test_delete_retain_policy_does_not_duplicate_marker(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    dataset = expected_dataset(root='tank/kept')
    run(controller.create_volume(create_request(
        capabilities=(MOUNT_MULTI,),
        parameters={CONFIG_SELECTOR: 'retained'},
    )))
    run(controller.delete_volume(DeleteVolumeRequest(
        volume_id=dataset,
    )))
    run(controller.delete_volume(DeleteVolumeRequest(
        volume_id=dataset,
    )))

    assert backend.dataset.datasets[dataset].comments.count('RETAINED') == 1


def test_delete_malformed_or_unknown_is_idempotent():
    controller, backend = build_controller()

    run(controller.delete_volume(DeleteVolumeRequest(
        volume_id='tank/csi/x@snap',
    )))
    run(controller.delete_volume(DeleteVolumeRequest(
        volume_id='tank/csi/missing',
    )))

    assert backend.dataset.deleted == []


def test_prefixed_volume_id_is_rejected(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    dataset = expected_dataset()
    run(controller.create_volume(create_request(capabilities=(MOUNT_MULTI,))))
    foreign = f'old-nas-name:{dataset}'

    with pytest.raises(UnsafeVolumeID):
        run(controller.validate_volume_capabilities(
            ValidateVolumeCapabilitiesRequest(
                volume_id=foreign,
                volume_capabilities=(MOUNT_MULTI,),
                volume_context={},
                parameters={},
            ),
        ))

    with pytest.raises(UnsafeVolumeID):
        run(controller.controller_expand_volume(
            ControllerExpandVolumeRequest(
                volume_id=foreign,
                capacity_range=CapacityRange(2 * GIB, 2 * GIB),
            ),
        ))

    with pytest.raises(UnsafeVolumeID):
        run(controller.delete_volume(DeleteVolumeRequest(volume_id=foreign)))

    assert dataset in backend.dataset.datasets


def test_delete_unsafe_volume_id():
    controller, backend = build_controller()

    with pytest.raises(UnsafeVolumeID):
        run(controller.delete_volume(DeleteVolumeRequest(
            volume_id='tank/other/abc',
        )))
    with pytest.raises(UnsafeVolumeID):
        run(controller.delete_volume(DeleteVolumeRequest(
            volume_id='tank/csi',
        )))

    assert backend.dataset.deleted == []


def test_validate_volume_capabilities(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, _ = build_controller()
    dataset = expected_dataset()

    run(controller.create_volume(create_request(capabilities=(MOUNT_MULTI,))))

    result = run(controller.validate_volume_capabilities(
        ValidateVolumeCapabilitiesRequest(
            volume_id=dataset,
            volume_capabilities=(MOUNT_SINGLE,),
            volume_context={'k': 'v'},
            parameters={'p': 'q'},
        ),
    ))
    assert result.confirmed is True
    assert result.volume_context == {'k': 'v'}
    assert result.capabilities == [MOUNT_SINGLE]
    assert result.parameters == {'p': 'q'}

    result = run(controller.validate_volume_capabilities(
        ValidateVolumeCapabilitiesRequest(
            volume_id=dataset,
            volume_capabilities=(MOUNT_MULTI,),
            volume_context={},
            parameters={},
        ),
    ))
    assert result.confirmed is True

    result = run(controller.validate_volume_capabilities(
        ValidateVolumeCapabilitiesRequest(
            volume_id=dataset,
            volume_capabilities=(BLOCK,),
            volume_context={},
            parameters={},
        ),
    ))
    assert result.confirmed is False


def test_validate_block_volume_with_mount_capability():
    controller, _ = build_controller()
    dataset = expected_dataset()
    run(controller.create_volume(create_request(capabilities=(BLOCK,))))

    result = run(controller.validate_volume_capabilities(
        ValidateVolumeCapabilitiesRequest(
            volume_id=dataset,
            volume_capabilities=(BLOCK,),
            volume_context={},
            parameters={},
        ),
    ))
    assert result.confirmed is True

    result = run(controller.validate_volume_capabilities(
        ValidateVolumeCapabilitiesRequest(
            volume_id=dataset,
            volume_capabilities=(MOUNT_MULTI,),
            volume_context={},
            parameters={},
        ),
    ))
    assert result.confirmed is False


def test_validate_errors():
    controller, _ = build_controller()

    with pytest.raises(InvalidArgument, match='No VolumeCapabilities'):
        run(controller.validate_volume_capabilities(
            ValidateVolumeCapabilitiesRequest(
                volume_id='tank/csi/x',
                volume_capabilities=(),
                volume_context={},
                parameters={},
            ),
        ))

    with pytest.raises(InvalidVolumeID):
        run(controller.validate_volume_capabilities(
            ValidateVolumeCapabilitiesRequest(
                volume_id='tank/csi/x@snap',
                volume_capabilities=(MOUNT_SINGLE,),
                volume_context={},
                parameters={},
            ),
        ))

    with pytest.raises(UnsafeVolumeID):
        run(controller.validate_volume_capabilities(
            ValidateVolumeCapabilitiesRequest(
                volume_id='tank/other/x',
                volume_capabilities=(MOUNT_SINGLE,),
                volume_context={},
                parameters={},
            ),
        ))

    with pytest.raises(NotFound, match='Volume does not exist'):
        run(controller.validate_volume_capabilities(
            ValidateVolumeCapabilitiesRequest(
                volume_id='tank/csi/missing',
                volume_capabilities=(MOUNT_SINGLE,),
                volume_context={},
                parameters={},
            ),
        ))


def test_expand_block_volume():
    controller, backend = build_controller()
    dataset = expected_dataset()
    run(controller.create_volume(create_request(capabilities=(BLOCK,))))

    result = run(controller.controller_expand_volume(
        ControllerExpandVolumeRequest(
            volume_id=dataset,
            capacity_range=CapacityRange(2 * GIB, 2 * GIB),
        ),
    ))

    assert result.capacity_bytes == 2 * GIB
    assert result.node_expansion_required is True
    assert backend.dataset.updated == [(dataset, {'volsize': 2 * GIB})]
    assert backend.dataset.datasets[dataset].volsize == 2 * GIB


def test_expand_filesystem_volume(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    dataset = expected_dataset()
    run(controller.create_volume(create_request(capabilities=(MOUNT_MULTI,))))

    result = run(controller.controller_expand_volume(
        ControllerExpandVolumeRequest(
            volume_id=dataset,
            capacity_range=CapacityRange(2 * GIB, 2 * GIB),
        ),
    ))

    assert result.capacity_bytes == 2 * GIB
    assert result.node_expansion_required is False
    assert backend.dataset.updated == [(
        dataset, {'refquota': 2 * GIB, 'refreservation': 2 * GIB},
    )]


def test_expand_sparse_filesystem_volume(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    dataset = expected_dataset(root='tank/sparse')
    run(controller.create_volume(create_request(
        capabilities=(MOUNT_MULTI,),
        parameters={CONFIG_SELECTOR: 'sparse'},
    )))

    run(controller.controller_expand_volume(
        ControllerExpandVolumeRequest(
            volume_id=dataset,
            capacity_range=CapacityRange(2 * GIB, 2 * GIB),
        ),
    ))

    assert backend.dataset.updated == [(dataset, {'refquota': 2 * GIB})]


def test_expand_errors():
    controller, _ = build_controller()

    with pytest.raises(InvalidArgument, match='No VolumeId'):
        run(controller.controller_expand_volume(
            ControllerExpandVolumeRequest(
                volume_id='',
                capacity_range=CapacityRange(GIB, GIB),
            ),
        ))

    with pytest.raises(InvalidArgument, match='No CapacityRange'):
        run(controller.controller_expand_volume(
            ControllerExpandVolumeRequest(
                volume_id='tank/csi/x',
                capacity_range=None,
            ),
        ))

    with pytest.raises(NotFound, match='Volume does not exist'):
        run(controller.controller_expand_volume(
            ControllerExpandVolumeRequest(
                volume_id='tank/csi/missing',
                capacity_range=CapacityRange(GIB, GIB),
            ),
        ))


def test_create_snapshot(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    source = run(controller.create_volume(create_request(
        name='source', capabilities=(MOUNT_MULTI,),
    )))
    dataset = expected_dataset(name='source')
    name = dataset_from_req_name('snap-1')

    result = run(controller.create_snapshot(create_snapshot_request(
        source.volume_id, 'snap-1',
    )))

    assert result.snapshot_id == snapshot_id(dataset, name)
    assert result.source_volume_id == source.volume_id
    assert result.size_bytes == GIB
    assert result.creation_time == backend.snapshot.creation_time
    assert result.ready_to_use is True
    assert backend.snapshot.created == [(dataset, name)]
    assert (dataset, name) in backend.snapshot.snapshots


def test_create_snapshot_uses_plain_ids(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, _ = build_controller()
    source = run(controller.create_volume(create_request(
        name='source',
        capabilities=(MOUNT_MULTI,),
        parameters={'truenas-csi.dravanet.net/nas': 'remote-nas'},
    )))
    dataset = expected_dataset(name='source')
    name = dataset_from_req_name('snap-1')

    result = run(controller.create_snapshot(create_snapshot_request(
        source.volume_id, 'snap-1',
    )))

    assert result.snapshot_id == snapshot_id(dataset, name)
    assert result.source_volume_id == source.volume_id == dataset


def test_create_snapshot_is_idempotent(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    source = run(controller.create_volume(create_request(
        name='source', capabilities=(MOUNT_MULTI,),
    )))

    first = run(controller.create_snapshot(create_snapshot_request(
        source.volume_id, 'snap-1',
    )))
    second = run(controller.create_snapshot(create_snapshot_request(
        source.volume_id, 'snap-1',
    )))

    assert first == second
    assert len(backend.snapshot.created) == 1


def test_create_snapshot_errors():
    controller, _ = build_controller()

    with pytest.raises(InvalidArgument, match='No SourceVolumeId'):
        run(controller.create_snapshot(create_snapshot_request('', 'snap-1')))

    with pytest.raises(InvalidArgument, match='No name'):
        run(controller.create_snapshot(create_snapshot_request(
            'tank/csi/x', '',
        )))

    with pytest.raises(NotFound, match='Volume does not exist'):
        run(controller.create_snapshot(create_snapshot_request(
            'tank/csi/missing', 'snap-1',
        )))

    with pytest.raises(UnsafeVolumeID):
        run(controller.create_snapshot(create_snapshot_request(
            'tank/other/x', 'snap-1',
        )))


def test_delete_snapshot(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    source = run(controller.create_volume(create_request(
        name='source', capabilities=(MOUNT_MULTI,),
    )))
    snapshot = run(controller.create_snapshot(create_snapshot_request(
        source.volume_id, 'snap-1',
    )))

    run(controller.delete_snapshot(DeleteSnapshotRequest(
        snapshot_id=snapshot.snapshot_id,
    )))

    dataset = expected_dataset(name='source')
    name = dataset_from_req_name('snap-1')
    assert backend.snapshot.deleted == [(dataset, name)]
    assert (dataset, name) not in backend.snapshot.snapshots
    run(controller.delete_snapshot(DeleteSnapshotRequest(
        snapshot_id=snapshot.snapshot_id,
    )))


def test_delete_snapshot_malformed_and_manual_are_ignored():
    controller, backend = build_controller()
    dataset = expected_dataset(name='source')

    seed_snapshot(backend, dataset, 'manual')
    run(controller.delete_snapshot(DeleteSnapshotRequest(
        snapshot_id='broken',
    )))
    run(controller.delete_snapshot(DeleteSnapshotRequest(
        snapshot_id=f'{dataset}@manual',
    )))

    assert backend.snapshot.deleted == []
    assert (dataset, 'manual') in backend.snapshot.snapshots


def test_delete_snapshot_unsafe_is_rejected():
    controller, backend = build_controller()
    name = dataset_from_req_name('snap-1')

    with pytest.raises(UnsafeVolumeID):
        run(controller.delete_snapshot(DeleteSnapshotRequest(
            snapshot_id=snapshot_id('tank/other/x', name),
        )))

    assert backend.snapshot.deleted == []


def test_delete_snapshot_with_dependent_clone(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    source = run(controller.create_volume(create_request(
        name='source', capabilities=(MOUNT_MULTI,),
    )))
    snapshot = run(controller.create_snapshot(create_snapshot_request(
        source.volume_id, 'snap-1',
    )))
    backend.snapshot.delete_error = FailedPrecondition(
        'snapshot has dependent clones',
    )

    with pytest.raises(FailedPrecondition, match='dependent clones'):
        run(controller.delete_snapshot(DeleteSnapshotRequest(
            snapshot_id=snapshot.snapshot_id,
        )))


def test_create_volume_from_snapshot(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    source = run(controller.create_volume(create_request(
        name='source', capabilities=(BLOCK,),
    )))
    snapshot = run(controller.create_snapshot(create_snapshot_request(
        source.volume_id, 'snap-1',
    )))
    target_dataset = expected_dataset(name='restored')

    result = run(controller.create_volume(create_request(
        name='restored',
        capabilities=(BLOCK,),
        capacity=2 * GIB,
        volume_content_source=VolumeContentSource(
            kind='snapshot', id=snapshot.snapshot_id,
        ),
    )))

    assert result.volume_id == target_dataset
    assert result.capacity_bytes == 2 * GIB
    source_dataset = expected_dataset(name='source')
    assert backend.snapshot.cloned == [(
        source_dataset, dataset_from_req_name('snap-1'), target_dataset,
    )]
    info = backend.dataset.datasets[target_dataset]
    assert info.type == 'VOLUME'
    assert info.comments == 'restored'
    assert info.volsize == 2 * GIB
    assert info.origin == f'{source_dataset}@{dataset_from_req_name("snap-1")}'
    assert dataset_from_req_name('restored') in backend.iscsi.extents

    again = run(controller.create_volume(create_request(
        name='restored',
        capabilities=(BLOCK,),
        capacity=2 * GIB,
        volume_content_source=VolumeContentSource(
            kind='snapshot', id=snapshot.snapshot_id,
        ),
    )))
    assert again.volume_id == result.volume_id
    assert len(backend.snapshot.cloned) == 1


def test_create_filesystem_volume_from_snapshot(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    source = run(controller.create_volume(create_request(
        name='source', capabilities=(MOUNT_MULTI,),
    )))
    snapshot = run(controller.create_snapshot(create_snapshot_request(
        source.volume_id, 'snap-1',
    )))
    target_dataset = expected_dataset(name='restored')

    result = run(controller.create_volume(create_request(
        name='restored',
        capabilities=(MOUNT_MULTI,),
        volume_content_source=VolumeContentSource(
            kind='snapshot', id=snapshot.snapshot_id,
        ),
    )))

    assert result.volume_id == target_dataset
    info = backend.dataset.datasets[target_dataset]
    assert info.type == 'FILESYSTEM'
    assert info.comments == 'restored'
    assert info.refquota == GIB
    assert info.origin == (
        f'{expected_dataset(name="source")}@'
        f'{dataset_from_req_name("snap-1")}'
    )
    assert [share.comment for share in backend.nfs.shares] == [
        'source', 'restored',
    ]


def test_create_volume_from_manual_snapshot_is_rejected(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    source = run(controller.create_volume(create_request(
        name='source', capabilities=(MOUNT_MULTI,),
    )))
    dataset = expected_dataset(name='source')
    seed_snapshot(backend, dataset, 'manual')

    with pytest.raises(InvalidArgument, match='not managed'):
        run(controller.create_volume(create_request(
            name='restored',
            capabilities=(MOUNT_MULTI,),
            volume_content_source=VolumeContentSource(
                kind='snapshot',
                id=f'{dataset}@manual',
            ),
        )))

    assert backend.snapshot.cloned == []


def test_create_volume_from_snapshot_without_capacity(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, _ = build_controller()
    source = run(controller.create_volume(create_request(
        name='source', capabilities=(MOUNT_MULTI,),
    )))
    snapshot = run(controller.create_snapshot(create_snapshot_request(
        source.volume_id, 'snap-1',
    )))

    result = run(controller.create_volume(create_request(
        name='restored',
        capabilities=(MOUNT_MULTI,),
        capacity=None,
        volume_content_source=VolumeContentSource(
            kind='snapshot', id=snapshot.snapshot_id,
        ),
    )))

    assert result.capacity_bytes == GIB


def test_create_volume_from_snapshot_rejects_small_capacity(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    source = run(controller.create_volume(create_request(
        name='source', capabilities=(MOUNT_MULTI,),
    )))
    snapshot = run(controller.create_snapshot(create_snapshot_request(
        source.volume_id, 'snap-1',
    )))

    with pytest.raises(OutOfRange):
        run(controller.create_volume(create_request(
            name='restored',
            capabilities=(MOUNT_MULTI,),
            capacity=GIB // 2,
            volume_content_source=VolumeContentSource(
                kind='snapshot', id=snapshot.snapshot_id,
            ),
        )))

    assert backend.snapshot.cloned == []


def test_create_volume_from_volume_source_is_rejected():
    controller, backend = build_controller()

    with pytest.raises(InvalidArgument, match='another volume'):
        run(controller.create_volume(create_request(
            volume_content_source=VolumeContentSource(
                kind='volume', id='tank/csi/x',
            ),
        )))

    assert backend.dataset.created == []


def test_create_volume_from_snapshot_rejects_cross_configuration(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    from middlewared.tcsi.config import parse_config
    config = parse_config({
        'schemaVersion': 1,
        'clients': {
            'client1': {
                'keys': [
                    {
                        'alg': 'ml-dsa-44',
                        'publickey': TESTPUBLICKEY0,
                    },
                ],
                'nfs': {'server': 'nas.example.com'},
                'configurations': {
                    'default': {
                        'dataset': 'tank/csi',
                        'deletePolicy': 'delete',
                    },
                    'other': {
                        'dataset': 'tank/other',
                        'deletePolicy': 'delete',
                    },
                },
            },
        },
    })
    controller, backend = build_controller(config=config)
    source = run(controller.create_volume(create_request(
        name='source', capabilities=(MOUNT_MULTI,),
    )))
    snapshot = run(controller.create_snapshot(create_snapshot_request(
        source.volume_id, 'snap-1',
    )))

    with pytest.raises(InvalidArgument, match='same configuration'):
        run(controller.create_volume(create_request(
            name='restored',
            capabilities=(MOUNT_MULTI,),
            parameters={CONFIG_SELECTOR: 'other'},
            volume_content_source=VolumeContentSource(
                kind='snapshot', id=snapshot.snapshot_id,
            ),
        )))

    assert backend.snapshot.cloned == []


def test_delete_source_volume_with_dependent_clone(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    source = run(controller.create_volume(create_request(
        name='source', capabilities=(MOUNT_MULTI,),
    )))
    snapshot = run(controller.create_snapshot(create_snapshot_request(
        source.volume_id, 'snap-1',
    )))
    run(controller.create_volume(create_request(
        name='restored',
        capabilities=(MOUNT_MULTI,),
        volume_content_source=VolumeContentSource(
            kind='snapshot', id=snapshot.snapshot_id,
        ),
    )))
    backend.dataset.delete_error = FailedPrecondition(
        'dataset has dependent clones',
    )

    with pytest.raises(FailedPrecondition, match='dependent clones'):
        run(controller.delete_volume(DeleteVolumeRequest(
            volume_id=source.volume_id,
        )))


def _configured_auth_controller():
    from middlewared.tcsi.auth import SignatureAuth
    from middlewared.tcsi.config import parse_config

    config = parse_config({
        'schemaVersion': 1,
        'clients': {
            'client1': {
                'keys': [
                    {
                        'alg': 'ml-dsa-44',
                        'publickey': TESTPUBLICKEY0,
                    },
                ],
                'nfs': {'server': 'nas.example.com'},
                'iscsi': {'portal': 'nas.example.com:3260', 'portalid': 1},
                'configurations': {
                    'default': {
                        'dataset': 'tank/csi',
                        'deletePolicy': 'delete',
                    },
                    'sparse': {
                        'dataset': 'tank/sparse',
                        'deletePolicy': 'delete',
                    },
                },
            },
        },
    })
    return build_controller(config=config, auth=SignatureAuth(config))


def test_operations_require_matching_authenticated_scope():
    from middlewared.tcsi.auth import AuthScope

    controller, backend = _configured_auth_controller()
    wrong_scope = AuthScope(client='other-client')

    with pytest.raises(Unauthenticated, match='not authorized'):
        run(controller.create_volume(
            create_request(capabilities=(BLOCK,)),
            auth_scope=wrong_scope,
        ))
    with pytest.raises(Unauthenticated, match='not authorized'):
        run(controller.delete_volume(
            DeleteVolumeRequest(volume_id='tank/csi/x'),
            auth_scope=wrong_scope,
        ))
    with pytest.raises(Unauthenticated, match='not authorized'):
        run(controller.validate_volume_capabilities(
            ValidateVolumeCapabilitiesRequest(
                volume_id='tank/csi/x',
                volume_capabilities=(MOUNT_SINGLE,),
                volume_context={},
                parameters={},
            ),
            auth_scope=wrong_scope,
        ))
    with pytest.raises(Unauthenticated, match='not authorized'):
        run(controller.controller_expand_volume(
            ControllerExpandVolumeRequest(
                volume_id='tank/csi/x',
                capacity_range=CapacityRange(GIB, GIB),
            ),
            auth_scope=wrong_scope,
        ))
    with pytest.raises(Unauthenticated, match='not authorized'):
        run(controller.create_snapshot(
            create_snapshot_request('tank/csi/x', 'snap-1'),
            auth_scope=wrong_scope,
        ))
    with pytest.raises(Unauthenticated, match='not authorized'):
        run(controller.delete_snapshot(
            DeleteSnapshotRequest(snapshot_id=snapshot_id(
                'tank/csi/x', dataset_from_req_name('snap-1'),
            )),
            auth_scope=wrong_scope,
        ))
    with pytest.raises(Unauthenticated, match='not authorized'):
        run(controller.create_volume(
            create_request(capabilities=(BLOCK,)),
            auth_scope=None,
        ))

    assert backend.dataset.created == []
    assert backend.dataset.updated == []
    assert backend.dataset.deleted == []
    assert backend.snapshot.snapshots == {}

    result = run(controller.create_volume(
        create_request(name='default-volume', capabilities=(BLOCK,)),
        auth_scope=AuthScope(client='client1'),
    ))
    assert result.volume_id.startswith('tank/csi/')

    result = run(controller.create_volume(
        create_request(
            name='sparse-volume',
            capabilities=(BLOCK,),
            parameters={CONFIG_SELECTOR: 'sparse'},
        ),
        auth_scope=AuthScope(client='client1'),
    ))
    assert result.volume_id.startswith('tank/sparse/')

    assert run(controller.create_volume(
        create_request(
            name='same-client-other-config',
            capabilities=(BLOCK,),
            parameters={CONFIG_SELECTOR: 'sparse'},
        ),
        auth_scope=AuthScope(client='client1'),
    )).volume_id.startswith('tank/sparse/')


def test_create_volume_from_snapshot_same_configuration_and_scope():
    from middlewared.tcsi.auth import AuthScope

    controller, backend = _configured_auth_controller()
    sparse_scope = AuthScope(client='client1')

    source = run(controller.create_volume(
        create_request(
            name='source',
            capabilities=(BLOCK,),
            parameters={CONFIG_SELECTOR: 'sparse'},
        ),
        auth_scope=sparse_scope,
    ))
    snapshot = run(controller.create_snapshot(
        create_snapshot_request(source.volume_id, 'snap-1'),
        auth_scope=sparse_scope,
    ))

    created_before = len(backend.dataset.created)
    with pytest.raises(InvalidArgument, match='same configuration'):
        run(controller.create_volume(
            create_request(
                name='restored-default',
                capabilities=(BLOCK,),
                volume_content_source=VolumeContentSource(
                    kind='snapshot', id=snapshot.snapshot_id,
                ),
            ),
            auth_scope=AuthScope(client='client1'),
        ))
    assert len(backend.dataset.created) == created_before

    restored = run(controller.create_volume(
        create_request(
            name='restored-sparse',
            capabilities=(BLOCK,),
            parameters={CONFIG_SELECTOR: 'sparse'},
            volume_content_source=VolumeContentSource(
                kind='snapshot', id=snapshot.snapshot_id,
            ),
        ),
        auth_scope=sparse_scope,
    ))
    assert restored.volume_id.startswith('tank/sparse/')


def test_nfs_comment_collision_does_not_delete_foreign_share(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    foreign = NFSShare(id=99, comment='pvc-1', paths=('/mnt/tank/important',))
    backend.nfs.shares.append(foreign)

    result = run(controller.create_volume(create_request(
        capabilities=(MOUNT_MULTI,),
    )))
    dataset = result.volume_id
    assert dataset in backend.dataset.datasets
    assert foreign in backend.nfs.shares
    assert len(backend.nfs.shares) == 2

    run(controller.delete_volume(DeleteVolumeRequest(volume_id=dataset)))
    assert foreign in backend.nfs.shares
    assert dataset not in backend.dataset.datasets


def test_nfs_duplicate_shares_for_dataset_are_rejected(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    controller, backend = build_controller()
    dataset = expected_dataset()
    backend.nfs.shares.extend([
        NFSShare(id=91, comment='pvc-1', paths=(f'/mnt/{dataset}',)),
        NFSShare(id=92, comment='pvc-1', paths=(f'/mnt/{dataset}',)),
    ])

    with pytest.raises(Unavailable, match='multiple NFS shares'):
        run(controller.create_volume(create_request(capabilities=(MOUNT_MULTI,))))
    assert dataset in backend.dataset.datasets
    assert backend.dataset.deleted == []

    with pytest.raises(Unavailable, match='multiple NFS shares'):
        run(controller.delete_volume(DeleteVolumeRequest(volume_id=dataset)))
    assert backend.nfs.shares
    assert dataset in backend.dataset.datasets


def test_iscsi_leaf_name_collision_across_configurations():
    config = make_config(configurations={
        'default': {
            'dataset': 'tank/csi', 'deletePolicy': 'delete', 'sparse': False,
        },
        'other': {
            'dataset': 'tank/other', 'deletePolicy': 'delete', 'sparse': False,
        },
    })
    controller, backend = build_controller(config=config)

    first = run(controller.create_volume(create_request(capabilities=(BLOCK,))))
    dataset_a = first.volume_id
    target_name = dataset_from_req_name('pvc-1')
    assert backend.iscsi.extents[target_name].disk == f'zvol/{dataset_a}'
    assert target_name in backend.iscsi.targets
    auth = next(iter(backend.iscsi.auths.values()))

    with pytest.raises(Internal) as excinfo:
        run(controller.create_volume(create_request(
            capabilities=(BLOCK,),
            parameters={CONFIG_SELECTOR: 'other'},
        )))
    assert 'zvol/tank/csi' not in str(excinfo.value)
    dataset_b = f'tank/other/{target_name}'
    assert dataset_b in backend.dataset.datasets
    assert backend.dataset.deleted == []

    # Deleting the colliding dataset must not touch another root's iSCSI
    # objects.
    with pytest.raises(Internal):
        run(controller.delete_volume(DeleteVolumeRequest(volume_id=dataset_b)))
    assert dataset_b in backend.dataset.datasets
    assert backend.iscsi.extents[target_name].disk == f'zvol/{dataset_a}'
    assert target_name in backend.iscsi.targets
    assert auth.id in backend.iscsi.auths
    assert backend.dataset.deleted == []

    run(controller.delete_volume(DeleteVolumeRequest(volume_id=dataset_a)))
    assert dataset_a not in backend.dataset.datasets
    assert backend.iscsi.extents == {}
    assert backend.iscsi.targets == {}
    assert backend.iscsi.auths == {}


def test_clients_with_same_configuration_name_are_isolated(monkeypatch):
    monkeypatch.setattr(controller_module, 'set_world_writable', lambda path: None)
    from middlewared.tcsi.auth import AuthScope, SignatureAuth
    from middlewared.tcsi.config import parse_config

    config = parse_config({
        'schemaVersion': 1,
        'clients': {
            'client1': {
                'keys': [
                    {
                        'alg': 'ml-dsa-44',
                        'publickey': TESTPUBLICKEY0,
                    },
                ],
                'nfs': {'server': 'nas.example.com'},
                'configurations': {
                    'default': {
                        'dataset': 'tank/client1',
                        'deletePolicy': 'delete',
                    },
                },
            },
            'client2': {
                'keys': [
                    {
                        'alg': 'ml-dsa-44',
                        'publickey': TESTPUBLICKEY1,
                    },
                ],
                'nfs': {'server': 'nas.example.com'},
                'configurations': {
                    'default': {
                        'dataset': 'tank/client2',
                        'deletePolicy': 'delete',
                    },
                },
            },
        },
    })
    controller, backend = build_controller(
        config=config, auth=SignatureAuth(config),
    )
    scope1 = AuthScope(client='client1')
    scope2 = AuthScope(client='client2')

    first = run(controller.create_volume(
        create_request(capabilities=(MOUNT_MULTI,)),
        auth_scope=scope1,
    ))
    second = run(controller.create_volume(
        create_request(capabilities=(MOUNT_MULTI,)),
        auth_scope=scope2,
    ))
    assert first.volume_id.startswith('tank/client1/')
    assert second.volume_id.startswith('tank/client2/')

    with pytest.raises(Unauthenticated, match='not authorized'):
        run(controller.delete_volume(
            DeleteVolumeRequest(volume_id=first.volume_id),
            auth_scope=scope2,
        ))

    snapshot = run(controller.create_snapshot(
        create_snapshot_request(first.volume_id, 'snap-1'),
        auth_scope=scope1,
    ))
    with pytest.raises(InvalidArgument, match='same configuration'):
        run(controller.create_volume(
            create_request(
                name='restored-default',
                capabilities=(MOUNT_MULTI,),
                volume_content_source=VolumeContentSource(
                    kind='snapshot', id=snapshot.snapshot_id,
                ),
            ),
            auth_scope=scope2,
        ))
    assert first.volume_id in backend.dataset.datasets
