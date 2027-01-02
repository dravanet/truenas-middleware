import asyncio
import os
import socket
import stat
import textwrap

import grpc
import pytest

from middlewared.tcsi import controller as controller_module
from middlewared.tcsi import server as server_module
from middlewared.tcsi.ids import dataset_from_req_name
from middlewared.tcsi.model import CONFIG_SELECTOR, NFSShare
from middlewared.tcsi.proto import csi_pb2, csi_pb2_grpc
from middlewared.tcsi.server import TCSIServer


from tcsi_test_support import (
    FakeBackend,
    TEST_SEED1,
    TEST_SEED2,
    TESTPUBLICKEY0,
    TESTPUBLICKEY1,
    TESTPUBLICKEY2,
    signed_metadata,
)


def write_config(tmp_path, listen):
    path = tmp_path / 'controller.yml'
    path.write_text(textwrap.dedent(f"""\
        schemaVersion: 1
        server:
          listen: {listen}
        clients:
          client1:
            keys:
              - alg: ml-dsa-44
                publickey: {TESTPUBLICKEY0}
            configurations:
              default:
                dataset: tank/csi
                deletePolicy: delete
        """))
    return path


def test_unix_socket_lifecycle(tmp_path, monkeypatch):
    socket_path = tmp_path / 'csi.sock'
    config_path = write_config(tmp_path, f'unix:{socket_path}')
    monkeypatch.setenv('TCSI_CONFIG', str(config_path))

    async def scenario():
        server = TCSIServer()
        await server.start()

        status = server.status()
        assert status['state'] == 'running'
        assert status['listen'] == f'unix:{socket_path}'

        info = os.stat(socket_path)
        assert stat.S_ISSOCK(info.st_mode)
        assert stat.S_IMODE(info.st_mode) == 0o660

        async with grpc.aio.insecure_channel(
            f'unix:{socket_path}',
        ) as channel:
            controller = csi_pb2_grpc.ControllerStub(channel)
            request = csi_pb2.CreateVolumeRequest()
            with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                await controller.CreateVolume(
                    request,
                    metadata=signed_metadata(
                        '/csi.v1.Controller/CreateVolume', request,
                    ),
                )
            assert excinfo.value.code() == grpc.StatusCode.INVALID_ARGUMENT

        await server.stop()
        assert server.status()['state'] == 'stopped'
        assert not os.path.exists(socket_path)

    asyncio.run(scenario())


def test_request_signature_required(tmp_path, monkeypatch):
    socket_path = tmp_path / 'csi.sock'
    config_path = write_config(tmp_path, f'unix:{socket_path}')
    monkeypatch.setenv('TCSI_CONFIG', str(config_path))

    async def scenario():
        server = TCSIServer()
        await server.start()

        try:
            async with grpc.aio.insecure_channel(
                f'unix:{socket_path}',
            ) as channel:
                controller = csi_pb2_grpc.ControllerStub(channel)
                request = csi_pb2.CreateVolumeRequest()

                with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                    await controller.CreateVolume(request)
                assert excinfo.value.code() == (
                    grpc.StatusCode.UNAUTHENTICATED
                )

                wrong = signed_metadata(
                    '/csi.v1.Controller/CreateVolume',
                    request,
                    seed=TEST_SEED1,
                )
                with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                    await controller.CreateVolume(
                        request, metadata=wrong,
                    )
                assert excinfo.value.code() == (
                    grpc.StatusCode.UNAUTHENTICATED
                )

                metadata = signed_metadata(
                    '/csi.v1.Controller/CreateVolume', request,
                )
                with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                    await controller.CreateVolume(
                        request, metadata=metadata,
                    )
                assert excinfo.value.code() == (
                    grpc.StatusCode.INVALID_ARGUMENT
                )
        finally:
            await server.stop()

    asyncio.run(scenario())


def test_missing_config_is_disabled(tmp_path, monkeypatch):
    monkeypatch.setenv(
        'TCSI_CONFIG', str(tmp_path / 'missing.yml'),
    )

    async def scenario():
        server = TCSIServer()
        await server.start()

        status = server.status()
        assert status['state'] == 'disabled'
        assert status['error'] is None

        await server.stop()
        assert server.status()['state'] == 'stopped'

    asyncio.run(scenario())


def test_stale_unix_socket_is_replaced(tmp_path, monkeypatch):
    socket_path = tmp_path / 'csi.sock'
    config_path = write_config(tmp_path, f'unix:{socket_path}')
    monkeypatch.setenv('TCSI_CONFIG', str(config_path))

    stale = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        stale.bind(str(socket_path))
    finally:
        stale.close()
    assert os.path.exists(socket_path)

    async def scenario():
        server = TCSIServer()
        await server.start()
        assert server.status()['state'] == 'running'
        assert stat.S_ISSOCK(os.stat(socket_path).st_mode)
        await server.stop()
        assert not os.path.exists(socket_path)

    asyncio.run(scenario())


def test_non_socket_path_is_an_error(tmp_path, monkeypatch):
    socket_path = tmp_path / 'csi.sock'
    socket_path.write_text('regular file')
    config_path = write_config(tmp_path, f'unix:{socket_path}')
    monkeypatch.setenv('TCSI_CONFIG', str(config_path))

    async def scenario():
        server = TCSIServer()
        await server.start()

        status = server.status()
        assert status['state'] == 'error'
        assert 'not a Unix socket' in status['error']
        assert socket_path.read_text() == 'regular file'

    asyncio.run(scenario())


def test_missing_socket_directory_is_an_error(tmp_path, monkeypatch):
    socket_path = tmp_path / 'missing' / 'csi.sock'
    config_path = write_config(tmp_path, f'unix:{socket_path}')
    monkeypatch.setenv('TCSI_CONFIG', str(config_path))

    async def scenario():
        server = TCSIServer()
        await server.start()

        status = server.status()
        assert status['state'] == 'error'
        assert 'directory does not exist' in status['error']

    asyncio.run(scenario())


def test_tcp_listener_still_works(tmp_path, monkeypatch):
    config_path = write_config(tmp_path, '127.0.0.1:0')
    monkeypatch.setenv('TCSI_CONFIG', str(config_path))

    async def scenario():
        server = TCSIServer()
        await server.start()

        assert server.status()['state'] == 'running'
        assert server.status()['listen'] == '127.0.0.1:0'

        await server.stop()
        assert server.status()['state'] == 'stopped'

    asyncio.run(scenario())


def test_reload_moves_unix_socket(tmp_path, monkeypatch):
    first = tmp_path / 'first.sock'
    second = tmp_path / 'second.sock'
    config_path = write_config(tmp_path, f'unix:{first}')
    monkeypatch.setenv('TCSI_CONFIG', str(config_path))

    async def scenario():
        server = TCSIServer()
        await server.start()
        assert os.path.exists(first)

        write_config(tmp_path, f'unix:{second}')
        await server.reload()

        status = server.status()
        assert status['state'] == 'running'
        assert status['listen'] == f'unix:{second}'
        assert not os.path.exists(first)
        assert os.path.exists(second)

        await server.stop()
        assert not os.path.exists(second)

    asyncio.run(scenario())


def write_keyed_config(tmp_path, listen):
    path = tmp_path / 'controller.yml'
    path.write_text(textwrap.dedent(f"""\
        schemaVersion: 1
        server:
          listen: {listen}
          signatureWindow: 5
        clients:
          client1:
            keys:
              - alg: ml-dsa-44
                publickey: {TESTPUBLICKEY1}
            nfs:
              server: nas.example.com
              allowedhosts: []
              allowednetworks: []
            iscsi:
              portal: nas.example.com:3260
              portalid: 1
            configurations:
              default:
                dataset: tank/csi
                deletePolicy: delete
          client2:
            keys:
              - alg: ml-dsa-44
                publickey: {TESTPUBLICKEY2}
            nfs:
              server: nas.example.com
              allowedhosts: []
              allowednetworks: []
            iscsi:
              portal: nas.example.com:3260
              portalid: 1
            configurations:
              other:
                dataset: tank/other
                deletePolicy: delete
        """))
    return path


def test_request_signature_selects_configuration_key(tmp_path, monkeypatch):
    socket_path = tmp_path / 'csi.sock'
    config_path = write_keyed_config(tmp_path, f'unix:{socket_path}')
    monkeypatch.setenv('TCSI_CONFIG', str(config_path))

    async def scenario():
        server = TCSIServer()
        await server.start()

        try:
            async with grpc.aio.insecure_channel(
                f'unix:{socket_path}',
            ) as channel:
                controller = csi_pb2_grpc.ControllerStub(channel)

                delete_request = csi_pb2.DeleteVolumeRequest(
                    volume_id='tank/csi/x',
                )
                for seed in (None, TEST_SEED2):
                    metadata = signed_metadata(
                        '/csi.v1.Controller/DeleteVolume',
                        delete_request,
                        seed=seed,
                    )
                    with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                        await controller.DeleteVolume(
                            delete_request, metadata=metadata,
                        )
                    assert excinfo.value.code() == (
                        grpc.StatusCode.UNAUTHENTICATED
                    )

                create_request = csi_pb2.CreateVolumeRequest()
                with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                    await controller.CreateVolume(
                        create_request,
                        metadata=signed_metadata(
                            '/csi.v1.Controller/CreateVolume',
                            create_request,
                            seed=TEST_SEED1,
                        ),
                    )
                assert excinfo.value.code() == (
                    grpc.StatusCode.INVALID_ARGUMENT
                )
        finally:
            await server.stop()

    asyncio.run(scenario())


def test_replayed_nonce_is_rejected_across_reload(tmp_path, monkeypatch):
    socket_path = tmp_path / 'csi.sock'
    config_path = write_config(tmp_path, f'unix:{socket_path}')
    monkeypatch.setenv('TCSI_CONFIG', str(config_path))

    request = csi_pb2.CreateVolumeRequest()
    metadata = signed_metadata(
        '/csi.v1.Controller/CreateVolume', request,
    )

    async def call_create():
        async with grpc.aio.insecure_channel(
            f'unix:{socket_path}',
        ) as channel:
            return await csi_pb2_grpc.ControllerStub(channel).CreateVolume(
                request, metadata=metadata,
            )

    async def scenario():
        server = TCSIServer()
        await server.start()
        try:
            with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                await call_create()
            assert excinfo.value.code() == grpc.StatusCode.INVALID_ARGUMENT

            await server.reload()

            with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                await call_create()
            assert excinfo.value.code() == (
                grpc.StatusCode.UNAUTHENTICATED
            )
        finally:
            await server.stop()

    asyncio.run(scenario())


def test_removed_rpcs_are_unimplemented(tmp_path, monkeypatch):
    socket_path = tmp_path / 'csi.sock'
    config_path = write_config(tmp_path, f'unix:{socket_path}')
    monkeypatch.setenv('TCSI_CONFIG', str(config_path))

    async def scenario():
        server = TCSIServer()
        await server.start()

        try:
            async with grpc.aio.insecure_channel(
                f'unix:{socket_path}',
            ) as channel:
                identity = csi_pb2_grpc.IdentityStub(channel)
                with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                    await identity.GetPluginInfo(
                        csi_pb2.GetPluginInfoRequest(),
                    )
                assert excinfo.value.code() == (
                    grpc.StatusCode.UNIMPLEMENTED
                )

                controller = csi_pb2_grpc.ControllerStub(channel)
                capabilities_request = (
                    csi_pb2.ControllerGetCapabilitiesRequest()
                )
                with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                    await controller.ControllerGetCapabilities(
                        capabilities_request,
                        metadata=signed_metadata(
                            '/csi.v1.Controller/ControllerGetCapabilities',
                            capabilities_request,
                        ),
                    )
                assert excinfo.value.code() == (
                    grpc.StatusCode.UNIMPLEMENTED
                )
        finally:
            await server.stop()

    asyncio.run(scenario())


def test_signed_cross_configuration_object_isolation(tmp_path, monkeypatch):
    backend = FakeBackend()
    monkeypatch.setattr(server_module, 'Backend', lambda: backend)
    monkeypatch.setattr(
        controller_module, 'set_world_writable', lambda path: None,
    )

    socket_path = tmp_path / 'csi.sock'
    config_path = write_keyed_config(tmp_path, f'unix:{socket_path}')
    monkeypatch.setenv('TCSI_CONFIG', str(config_path))
    foreign = NFSShare(id=99, comment='foreign-pvc', paths=('/mnt/tank/important',))
    backend.nfs.shares.append(foreign)

    mount_multi = csi_pb2.VolumeCapability(
        access_mode=csi_pb2.VolumeCapability.AccessMode(
            mode=csi_pb2.VolumeCapability.AccessMode.MULTI_NODE_MULTI_WRITER,
        ),
        mount=csi_pb2.VolumeCapability.MountVolume(),
    )
    block = csi_pb2.VolumeCapability(
        access_mode=csi_pb2.VolumeCapability.AccessMode(
            mode=csi_pb2.VolumeCapability.AccessMode.SINGLE_NODE_WRITER,
        ),
        block=csi_pb2.VolumeCapability.BlockVolume(),
    )

    async def scenario():
        server = TCSIServer()
        await server.start()

        async with grpc.aio.insecure_channel(
            f'unix:{socket_path}',
        ) as channel:
            stub = csi_pb2_grpc.ControllerStub(channel)

            async def call(method, request, seed):
                return await getattr(stub, method)(
                    request,
                    metadata=signed_metadata(
                        f'/csi.v1.Controller/{method}', request, seed=seed,
                    ),
                )

            # A colliding NFS comment must neither leak nor delete a share
            # exported outside the authorized dataset root.
            created = await call(
                'CreateVolume',
                csi_pb2.CreateVolumeRequest(
                    name='foreign-pvc',
                    parameters={CONFIG_SELECTOR: 'default'},
                    volume_capabilities=[mount_multi],
                ),
                TEST_SEED1,
            )
            dataset = created.volume.volume_id
            assert dataset.startswith('tank/csi/')
            await call(
                'DeleteVolume',
                csi_pb2.DeleteVolumeRequest(volume_id=dataset),
                TEST_SEED1,
            )
            assert foreign in backend.nfs.shares

            # A colliding iSCSI leaf name must not touch another root's objects.
            created = await call(
                'CreateVolume',
                csi_pb2.CreateVolumeRequest(
                    name='shared-pvc',
                    parameters={CONFIG_SELECTOR: 'default'},
                    volume_capabilities=[block],
                ),
                TEST_SEED1,
            )
            dataset_a = created.volume.volume_id
            leaf = dataset_from_req_name('shared-pvc')
            assert backend.iscsi.extents[leaf].disk == f'zvol/{dataset_a}'
            auth = next(iter(backend.iscsi.auths.values()))

            with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                await call(
                    'CreateVolume',
                    csi_pb2.CreateVolumeRequest(
                        name='shared-pvc',
                        parameters={CONFIG_SELECTOR: 'other'},
                        volume_capabilities=[block],
                    ),
                    TEST_SEED2,
                )
            assert excinfo.value.code() == grpc.StatusCode.INTERNAL
            assert 'zvol/tank/csi/' not in excinfo.value.details()

            dataset_b = f'tank/other/{leaf}'
            assert dataset_b in backend.dataset.datasets
            with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                await call(
                    'DeleteVolume',
                    csi_pb2.DeleteVolumeRequest(volume_id=dataset_b),
                    TEST_SEED2,
                )
            assert excinfo.value.code() == grpc.StatusCode.INTERNAL
            assert backend.iscsi.extents[leaf].disk == f'zvol/{dataset_a}'
            assert leaf in backend.iscsi.targets
            assert auth.id in backend.iscsi.auths

            with pytest.raises(grpc.aio.AioRpcError) as excinfo:
                await call(
                    'DeleteVolume',
                    csi_pb2.DeleteVolumeRequest(volume_id=dataset_a),
                    TEST_SEED2,
                )
            assert excinfo.value.code() == grpc.StatusCode.UNAUTHENTICATED
        await server.stop()

    asyncio.run(scenario())
