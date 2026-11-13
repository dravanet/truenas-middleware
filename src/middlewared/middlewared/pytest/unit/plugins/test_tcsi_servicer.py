import asyncio

import grpc
import pytest

from middlewared.tcsi.errors import InvalidArgument
from middlewared.tcsi.model import (
    CapacityRange,
    ExpandResult,
    SnapshotResult,
    ValidationResult,
    VolumeResult,
)
from middlewared.tcsi.proto import csi_pb2, csi_pb2_grpc
from middlewared.tcsi.servicer import TCSIServicer

from tcsi_test_support import FakeBackend, make_config


class Aborted(Exception):
    def __init__(self, code, details):
        super().__init__(details)
        self.code = code
        self.details = details


class FakeContext:
    def __init__(self, metadata=None):
        self.code = None
        self.details = None
        self.metadata = (
            (('authorization', 'Bearer test-key'),)
            if metadata is None else metadata
        )

    def invocation_metadata(self):
        return self.metadata

    async def abort(self, code, details):
        raise Aborted(code, details)

    def set_code(self, code):
        self.code = code

    def set_details(self, details):
        self.details = details


class FakeController:
    def __init__(self):
        self.request = None
        self.error = None
        self.auth_scope = None
        self.result = VolumeResult(
            capacity_bytes=1024,
            volume_id='tank/csi/x',
            volume_context={'b64': 'encoded'},
        )
        self.snapshot_result = SnapshotResult(
            size_bytes=1024,
            snapshot_id='tank/csi/x@snapshot',
            source_volume_id='tank/csi/x',
            creation_time=1700000000,
        )

    async def create_volume(self, request, auth_scope=None):
        self.request = request
        self.auth_scope = auth_scope
        if self.error:
            raise self.error
        return self.result

    async def delete_volume(self, request, auth_scope=None):
        self.request = request
        self.auth_scope = auth_scope
        if self.error:
            raise self.error

    async def validate_volume_capabilities(self, request, auth_scope=None):
        self.request = request
        self.auth_scope = auth_scope
        return ValidationResult(
            confirmed=True,
            volume_context={'k': 'v'},
            capabilities=list(request.volume_capabilities),
            parameters={'p': 'q'},
        )

    async def controller_expand_volume(self, request, auth_scope=None):
        self.request = request
        self.auth_scope = auth_scope
        return ExpandResult(
            capacity_bytes=2048,
            node_expansion_required=True,
        )

    async def create_snapshot(self, request, auth_scope=None):
        self.request = request
        self.auth_scope = auth_scope
        if self.error:
            raise self.error
        return self.snapshot_result

    async def delete_snapshot(self, request, auth_scope=None):
        self.request = request
        self.auth_scope = auth_scope
        if self.error:
            raise self.error


def mount_capability(mode=csi_pb2.VolumeCapability.AccessMode.SINGLE_NODE_WRITER):
    return csi_pb2.VolumeCapability(
        mount=csi_pb2.VolumeCapability.MountVolume(),
        access_mode=csi_pb2.VolumeCapability.AccessMode(mode=mode),
    )


def test_create_volume_translation():
    controller = FakeController()
    servicer = TCSIServicer(controller)

    response = asyncio.run(servicer.CreateVolume(
        csi_pb2.CreateVolumeRequest(
            name='pvc-1',
            capacity_range=csi_pb2.CapacityRange(
                required_bytes=100, limit_bytes=200,
            ),
            volume_capabilities=[mount_capability()],
            parameters={'a': 'b'},
        ),
        FakeContext(),
    ))

    assert response.volume.capacity_bytes == 1024
    assert response.volume.volume_id == 'tank/csi/x'
    assert response.volume.volume_context == {'b64': 'encoded'}

    request = controller.request
    assert controller.auth_scope is None
    assert request.name == 'pvc-1'
    assert request.capacity_range == CapacityRange(100, 200)
    assert request.parameters == {'a': 'b'}
    assert len(request.volume_capabilities) == 1
    capability = request.volume_capabilities[0]
    assert capability.is_mount is True
    assert capability.is_block is False
    assert capability.access_mode == (
        csi_pb2.VolumeCapability.AccessMode.SINGLE_NODE_WRITER
    )


def test_create_volume_content_source_translation():
    controller = FakeController()
    servicer = TCSIServicer(controller)

    asyncio.run(servicer.CreateVolume(
        csi_pb2.CreateVolumeRequest(
            name='pvc-1',
            volume_capabilities=[mount_capability()],
            volume_content_source=csi_pb2.VolumeContentSource(
                snapshot=csi_pb2.VolumeContentSource.SnapshotSource(
                    snapshot_id='tank/csi/x@snap',
                ),
            ),
        ),
        FakeContext(),
    ))

    source = controller.request.volume_content_source
    assert source.kind == 'snapshot'
    assert source.id == 'tank/csi/x@snap'

    asyncio.run(servicer.CreateVolume(
        csi_pb2.CreateVolumeRequest(
            name='pvc-1',
            volume_capabilities=[mount_capability()],
            volume_content_source=csi_pb2.VolumeContentSource(
                volume=csi_pb2.VolumeContentSource.VolumeSource(
                    volume_id='tank/csi/x',
                ),
            ),
        ),
        FakeContext(),
    ))

    source = controller.request.volume_content_source
    assert source.kind == 'volume'
    assert source.id == 'tank/csi/x'


def test_create_volume_without_capacity_range():
    controller = FakeController()
    servicer = TCSIServicer(controller)

    asyncio.run(servicer.CreateVolume(
        csi_pb2.CreateVolumeRequest(
            name='pvc-1',
            volume_capabilities=[csi_pb2.VolumeCapability(
                block=csi_pb2.VolumeCapability.BlockVolume(),
            )],
        ),
        FakeContext(),
    ))

    assert controller.request.capacity_range is None
    capability = controller.request.volume_capabilities[0]
    assert capability.is_block is True
    assert capability.is_mount is False


def test_error_mapping():
    controller = FakeController()
    controller.error = InvalidArgument('bad request')
    servicer = TCSIServicer(controller)

    with pytest.raises(Aborted) as excinfo:
        asyncio.run(servicer.CreateVolume(
            csi_pb2.CreateVolumeRequest(
                name='pvc-1',
                volume_capabilities=[mount_capability()],
            ),
            FakeContext(),
        ))

    assert excinfo.value.code == grpc.StatusCode.INVALID_ARGUMENT
    assert excinfo.value.details == 'bad request'


def test_validate_volume_capabilities_response():
    controller = FakeController()
    servicer = TCSIServicer(controller)
    capability = mount_capability()

    response = asyncio.run(servicer.ValidateVolumeCapabilities(
        csi_pb2.ValidateVolumeCapabilitiesRequest(
            volume_id='tank/csi/x',
            volume_capabilities=[capability],
            volume_context={'k': 'v'},
            parameters={'p': 'q'},
        ),
        FakeContext(),
    ))

    assert response.confirmed.volume_context == {'k': 'v'}
    assert response.confirmed.volume_capabilities == [capability]
    assert response.confirmed.parameters == {'p': 'q'}


def test_expand_volume_response():
    controller = FakeController()
    servicer = TCSIServicer(controller)

    response = asyncio.run(servicer.ControllerExpandVolume(
        csi_pb2.ControllerExpandVolumeRequest(
            volume_id='tank/csi/x',
            capacity_range=csi_pb2.CapacityRange(
                required_bytes=1, limit_bytes=2,
            ),
        ),
        FakeContext(),
    ))

    assert response.capacity_bytes == 2048
    assert response.node_expansion_required is True
    assert controller.request.capacity_range == CapacityRange(1, 2)


def test_create_snapshot_translation():
    controller = FakeController()
    servicer = TCSIServicer(controller)

    response = asyncio.run(servicer.CreateSnapshot(
        csi_pb2.CreateSnapshotRequest(
            source_volume_id='tank/csi/x',
            name='snap-1',
        ),
        FakeContext(),
    ))

    assert controller.request.source_volume_id == 'tank/csi/x'
    assert controller.request.name == 'snap-1'
    assert response.snapshot.size_bytes == 1024
    assert response.snapshot.snapshot_id == 'tank/csi/x@snapshot'
    assert response.snapshot.source_volume_id == 'tank/csi/x'
    assert response.snapshot.creation_time.seconds == 1700000000
    assert response.snapshot.ready_to_use is True


def test_delete_snapshot_translation():
    controller = FakeController()
    servicer = TCSIServicer(controller)

    response = asyncio.run(servicer.DeleteSnapshot(
        csi_pb2.DeleteSnapshotRequest(
            snapshot_id='tank/csi/x@snapshot',
        ),
        FakeContext(),
    ))

    assert controller.request.snapshot_id == 'tank/csi/x@snapshot'
    assert isinstance(response, csi_pb2.DeleteSnapshotResponse)


def test_get_snapshot_is_not_implemented():
    servicer = TCSIServicer(FakeController())
    context = FakeContext()

    with pytest.raises(NotImplementedError):
        servicer.GetSnapshot(
            csi_pb2.GetSnapshotRequest(
                snapshot_id='tank/csi/x@snapshot',
            ),
            context,
        )

    assert context.code == grpc.StatusCode.UNIMPLEMENTED


def _grpc_roundtrip():
    from middlewared.tcsi.auth import (
        SignatureAuth,
        SignatureAuthInterceptor,
    )
    from middlewared.tcsi.controller import Controller
    from middlewared.tcsi import controller as controller_module
    from middlewared.tcsi.locks import VolumeLocks

    from tcsi_test_support import signed_metadata

    backend = FakeBackend()
    config = make_config()
    auth = SignatureAuth(config)
    controller = Controller(config, backend, VolumeLocks(), auth)

    async def run_roundtrip():
        original = controller_module.set_world_writable
        controller_module.set_world_writable = lambda path: None

        server = grpc.aio.server(
            interceptors=[SignatureAuthInterceptor(auth)],
        )
        servicer = TCSIServicer(controller)
        csi_pb2_grpc.add_ControllerServicer_to_server(servicer, server)
        port = server.add_insecure_port('127.0.0.1:0')
        await server.start()

        try:
            async with grpc.aio.insecure_channel(
                f'127.0.0.1:{port}',
            ) as channel:
                controller_stub = csi_pb2_grpc.ControllerStub(channel)

                identity = csi_pb2_grpc.IdentityStub(channel)
                with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                    await identity.GetPluginInfo(
                        csi_pb2.GetPluginInfoRequest(),
                    )
                assert excinfo.value.code() == grpc.StatusCode.UNIMPLEMENTED

                capabilities_request = (
                    csi_pb2.ControllerGetCapabilitiesRequest()
                )
                with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                    await controller_stub.ControllerGetCapabilities(
                        capabilities_request,
                        metadata=signed_metadata(
                            '/csi.v1.Controller/ControllerGetCapabilities',
                            capabilities_request,
                        ),
                    )
                assert excinfo.value.code() == grpc.StatusCode.UNIMPLEMENTED

                create_request = csi_pb2.CreateVolumeRequest(
                    name='pvc-grpc',
                    capacity_range=csi_pb2.CapacityRange(
                        required_bytes=1 << 30,
                        limit_bytes=1 << 30,
                    ),
                    volume_capabilities=[mount_capability()],
                )
                created = await controller_stub.CreateVolume(
                    create_request,
                    metadata=signed_metadata(
                        '/csi.v1.Controller/CreateVolume',
                        create_request,
                    ),
                )
                assert created.volume.volume_id.startswith('tank/csi/')

                create_snapshot_request = csi_pb2.CreateSnapshotRequest(
                    source_volume_id=created.volume.volume_id,
                    name='snap-grpc',
                )
                snapshot = await controller_stub.CreateSnapshot(
                    create_snapshot_request,
                    metadata=signed_metadata(
                        '/csi.v1.Controller/CreateSnapshot',
                        create_snapshot_request,
                    ),
                )
                assert snapshot.snapshot.snapshot_id.startswith(
                    f'{created.volume.volume_id}@'
                )
                assert snapshot.snapshot.source_volume_id == (
                    created.volume.volume_id
                )

                get_snapshot_request = csi_pb2.GetSnapshotRequest(
                    snapshot_id=snapshot.snapshot.snapshot_id,
                )
                with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                    await controller_stub.GetSnapshot(
                        get_snapshot_request,
                        metadata=signed_metadata(
                            '/csi.v1.Controller/GetSnapshot',
                            get_snapshot_request,
                        ),
                    )
                assert excinfo.value.code() == grpc.StatusCode.UNIMPLEMENTED

                list_snapshots_request = csi_pb2.ListSnapshotsRequest()
                with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                    await controller_stub.ListSnapshots(
                        list_snapshots_request,
                        metadata=signed_metadata(
                            '/csi.v1.Controller/ListSnapshots',
                            list_snapshots_request,
                        ),
                    )
                assert excinfo.value.code() == grpc.StatusCode.UNIMPLEMENTED

                delete_snapshot_request = csi_pb2.DeleteSnapshotRequest(
                    snapshot_id=snapshot.snapshot.snapshot_id,
                )
                await controller_stub.DeleteSnapshot(
                    delete_snapshot_request,
                    metadata=signed_metadata(
                        '/csi.v1.Controller/DeleteSnapshot',
                        delete_snapshot_request,
                    ),
                )

                invalid_delete_request = csi_pb2.DeleteVolumeRequest(
                    volume_id='tank/other/x',
                )
                with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                    await controller_stub.DeleteVolume(
                        invalid_delete_request,
                        metadata=signed_metadata(
                            '/csi.v1.Controller/DeleteVolume',
                            invalid_delete_request,
                        ),
                    )
                assert excinfo.value.code() == grpc.StatusCode.INVALID_ARGUMENT

                delete_request = csi_pb2.DeleteVolumeRequest(
                    volume_id=created.volume.volume_id,
                )
                await controller_stub.DeleteVolume(
                    delete_request,
                    metadata=signed_metadata(
                        '/csi.v1.Controller/DeleteVolume',
                        delete_request,
                    ),
                )
        finally:
            controller_module.set_world_writable = original
            await server.stop(None)

    asyncio.run(run_roundtrip())


def test_grpc_roundtrip():
    _grpc_roundtrip()
