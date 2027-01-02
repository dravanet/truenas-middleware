"""TCSI controller service.

This is a port of ``../truenas-csi/pkg/controller``.  It keeps the same
dataset naming, volume contexts and iSCSI/NFS object layout so that existing
persistent volumes stay usable with the Go node plugin.  The Go controller
owns the ``<nas>:`` routing prefix on volume and snapshot ids; this service
only sees plain ZFS names.
"""

import asyncio
import base64
import logging
import os
import time
from datetime import datetime, timezone

from .errors import (
    AlreadyExists,
    Internal,
    InvalidArgument,
    InvalidSnapshotID,
    InvalidVolumeID,
    NotFound,
    OutOfRange,
    Unauthenticated,
    Unavailable,
    UnsafeVolumeID,
)
from .ids import (
    dataset_from_req_name,
    dataset_is_under_root,
    dataset_target_name,
    encode_volume_context,
    is_managed_snapshot_name,
    snapshot_id as build_snapshot_id,
    split_snapshot_id,
    split_volume_id,
)
from .model import (
    CONFIG_SELECTOR,
    DEFAULT_CAPACITY,
    DEFAULT_CONFIGURATION,
    MULTI_NODE_ACCESS_MODES,
    CapacityRange,
    ExpandResult,
    SnapshotResult,
    ValidationResult,
    VolumeResult,
)
from .permissions import set_world_writable


logger = logging.getLogger(__name__)

RETAINED_KEY = 'RETAINED'


def _volume_kind(
    capabilities,
):
    """Return ``(volume, filesystem)`` the same way the Go controller does."""
    volume = True
    filesystem = True

    for capability in capabilities:
        if capability.is_block:
            filesystem = False
        elif capability.is_mount:
            if capability.access_mode in MULTI_NODE_ACCESS_MODES:
                volume = False

    return volume, filesystem


def _capacity_bytes(capacity_range):
    return capacity_range.limit_bytes or capacity_range.required_bytes


def _filesystem_quota(
    capacity_range,
):
    refreservation = capacity_range.required_bytes
    refquota = capacity_range.limit_bytes
    if refreservation == 0:
        refreservation = refquota
    elif refquota == 0:
        refquota = refreservation
    return refquota, refreservation


def _dataset_capacity(info):
    if info.type == 'VOLUME':
        return info.volsize or 0
    if info.type == 'FILESYSTEM':
        return info.refquota or info.used or 0
    return 0


def _snapshot_size(
    info,
    snapshot,
):
    return max(_dataset_capacity(info), snapshot.referenced or 0)


def _generate_secret():
    return base64.b64encode(os.urandom(12)).decode('ascii')


def _utc_timestamp():
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace('+00:00', 'Z')
    )


class Controller:
    def __init__(
        self,
        config,
        backend,
        locks,
        auth,
    ):
        self.config = config
        self.backend = backend
        self.locks = locks
        self.auth = auth

    # ------------------------------------------------------------------
    # Configuration/volume id helpers

    async def _authorize(
        self,
        configuration,
        auth_scope,
    ):
        if not await self.auth.authorize(configuration, auth_scope):
            raise Unauthenticated('Request is not authorized for this configuration')

    def _configuration(self, auth_scope, config_name):
        client_name = self.auth.client_for(auth_scope)
        if client_name is None:
            raise Unauthenticated(
                'Request is not authorized for this configuration'
            )
        client = self.config.client(client_name)
        if client is None:
            raise Unauthenticated(
                'Request is not authorized for this configuration'
            )
        configuration = client.configuration(config_name)
        if configuration is None:
            raise Unavailable(
                f'No configuration found with name {config_name!r}'
            )

        return configuration

    def _resolve_volume_id(
        self,
        volume_id_value,
    ):
        dataset = split_volume_id(volume_id_value)

        configuration = self.config.configuration_for_dataset(dataset)
        if configuration is None or not dataset_is_under_root(
            dataset, configuration.dataset
        ):
            raise UnsafeVolumeID(
                f'VolumeId {volume_id_value} is outside the configured '
                'dataset roots'
            )

        return configuration, dataset

    def _resolve_snapshot_id(
        self,
        snapshot_id_value,
    ):
        dataset, name = split_snapshot_id(snapshot_id_value)

        configuration = self.config.configuration_for_dataset(dataset)
        if configuration is None or not dataset_is_under_root(
            dataset, configuration.dataset
        ):
            raise UnsafeVolumeID(
                f'SnapshotId {snapshot_id_value} is outside the configured '
                'dataset roots'
            )

        return configuration, dataset, name

    async def _volume_info(
        self,
        volume_id_value,
        auth_scope,
    ):
        configuration, dataset = self._resolve_volume_id(volume_id_value)
        await self._authorize(configuration, auth_scope)
        info = await self.backend.dataset.get(dataset)
        if info is None:
            raise NotFound('Volume does not exist')
        return configuration, info

    # ------------------------------------------------------------------
    # CreateVolume

    async def create_volume(
        self,
        request,
        auth_scope=None,
    ):
        if not request.name:
            raise InvalidArgument('No name specified')
        if not request.volume_capabilities:
            raise InvalidArgument('No VolumeCapabilities specified')

        config_name = (
            request.parameters.get(CONFIG_SELECTOR) or DEFAULT_CONFIGURATION
        )
        configuration = self._configuration(auth_scope, config_name)
        await self._authorize(configuration, auth_scope)

        volume, filesystem = _volume_kind(request.volume_capabilities)
        if not volume and not filesystem:
            raise InvalidArgument('Invalid VolumeCapabilities requested')

        dataset = (
            f'{configuration.dataset}/'
            f'{dataset_from_req_name(request.name)}'
        )

        if volume:
            if configuration.iscsi is None:
                raise Unavailable(
                    f'cannot provision iscsi share for {request.name!r}'
                )
        elif configuration.nfs is None:
            raise Unavailable(
                f'cannot provision nfs share for {request.name!r}'
            )

        if request.volume_content_source is not None:
            return await self._create_volume_from_snapshot(
                request=request,
                configuration=configuration,
                volume=volume,
                filesystem=filesystem,
                dataset=dataset,
            )

        capacity_range = request.capacity_range or CapacityRange(
            DEFAULT_CAPACITY, DEFAULT_CAPACITY,
        )
        capacity_bytes = _capacity_bytes(capacity_range)

        async with self.locks.acquire(dataset):
            await self._ensure_dataset(
                dataset=dataset,
                request_name=request.name,
                configuration=configuration,
                volume=volume,
                capacity_range=capacity_range,
                capacity_bytes=capacity_bytes,
            )

            if filesystem and not volume:
                await self._set_filesystem_permissions(dataset)

            if volume:
                context = await self._create_iscsi_volume(
                    configuration, request.name, dataset,
                )
            else:
                context = await self._create_nfs_volume(
                    configuration, request.name, dataset,
                )

        return VolumeResult(
            capacity_bytes=capacity_bytes,
            volume_id=dataset,
            volume_context={'b64': encode_volume_context(context)},
        )

    async def _ensure_dataset(
        self,
        *,
        dataset,
        request_name,
        configuration,
        volume,
        capacity_range,
        capacity_bytes,
    ):
        try:
            if volume:
                await self.backend.dataset.create(
                    name=dataset,
                    kind='VOLUME',
                    comments=request_name,
                    volsize=capacity_bytes,
                    sparse=configuration.sparse,
                    volblocksize=configuration.iscsi.volblocksize,
                )
            else:
                refquota, refreservation = _filesystem_quota(capacity_range)
                await self.backend.dataset.create(
                    name=dataset,
                    kind='FILESYSTEM',
                    comments=request_name,
                    refquota=refquota,
                    refreservation=(
                        None if configuration.sparse else refreservation
                    ),
                )
        except Unavailable as create_error:
            # Creation may have failed because the dataset already exists.
            # That is the idempotent path of CreateVolume.
            info = await self.backend.dataset.get(dataset)
            if info is None:
                raise create_error

            if info.comments != request_name:
                raise Unavailable(
                    f'dataset for {request_name!r} exists with different '
                    'comment, perhaps hash collision?'
                )

            if volume:
                if info.volsize is None:
                    raise InvalidArgument('Volume capabilities may have changed')
                changed = capacity_bytes != info.volsize
            else:
                if info.refquota is None:
                    raise InvalidArgument('Volume capabilities may have changed')
                changed = capacity_bytes != info.refquota

            if changed:
                raise AlreadyExists(
                    f'capacity requirements changed for existing volume '
                    f'{request_name!r}'
                )

    async def _create_volume_from_snapshot(
        self,
        *,
        request,
        configuration,
        volume,
        filesystem,
        dataset,
    ):
        source = request.volume_content_source
        if source.kind != 'snapshot':
            raise InvalidArgument(
                'creating a volume from another volume is not supported'
            )

        source_configuration, source_dataset, source_name = (
            self._resolve_snapshot_id(source.id)
        )
        if (
            source_configuration.client != configuration.client
            or source_configuration.name != configuration.name
        ):
            raise InvalidArgument(
                'source snapshot and target volume must belong to the '
                'same configuration'
            )
        if not is_managed_snapshot_name(source_name):
            raise InvalidArgument(
                'source snapshot is not managed by this controller'
            )

        source_pool = source_dataset.split('/', 1)[0]
        target_pool = dataset.split('/', 1)[0]
        if source_pool != target_pool:
            raise InvalidArgument(
                'source snapshot and target volume must be in the same pool'
            )

        async with self.locks.acquire_many((source_dataset, dataset)):
            source_info = await self.backend.dataset.get(source_dataset)
            if source_info is None:
                raise NotFound('Source volume does not exist')

            source_snapshot = await self.backend.snapshot.get(
                source_dataset, source_name,
            )
            if source_snapshot is None:
                raise NotFound('Snapshot does not exist')

            if source_info.type == 'VOLUME' and not volume:
                raise InvalidArgument(
                    'cannot restore a block volume as a filesystem volume'
                )
            if source_info.type == 'FILESYSTEM' and volume:
                raise InvalidArgument(
                    'cannot restore a filesystem volume as a block volume'
                )
            if source_info.type not in ('VOLUME', 'FILESYSTEM'):
                raise InvalidArgument(
                    f'Invalid source volume type: {source_info.type}'
                )

            source_size = _snapshot_size(source_info, source_snapshot)
            if source_size <= 0:
                source_size = DEFAULT_CAPACITY

            capacity_range = request.capacity_range or CapacityRange(
                source_size, source_size,
            )
            capacity_bytes = _capacity_bytes(capacity_range)
            if capacity_bytes <= 0:
                capacity_range = CapacityRange(source_size, source_size)
                capacity_bytes = source_size
            if capacity_bytes < source_size:
                raise OutOfRange(
                    f'requested capacity {capacity_bytes} is smaller than '
                    f'source snapshot size {source_size}'
                )

            info = await self.backend.dataset.get(dataset)
            if info is None:
                try:
                    await self.backend.snapshot.clone(
                        source_dataset, source_name, dataset,
                    )
                except Unavailable:
                    info = await self.backend.dataset.get(dataset)
                    if info is None:
                        raise
                    self._validate_restored_target(
                        info=info,
                        request_name=request.name,
                        source_dataset=source_dataset,
                        source_name=source_name,
                        volume=volume,
                        capacity_bytes=capacity_bytes,
                    )
                else:
                    await self._update_restored_dataset(
                        dataset=dataset,
                        request_name=request.name,
                        configuration=configuration,
                        volume=volume,
                        capacity_range=capacity_range,
                        capacity_bytes=capacity_bytes,
                    )
            else:
                self._validate_restored_target(
                    info=info,
                    request_name=request.name,
                    source_dataset=source_dataset,
                    source_name=source_name,
                    volume=volume,
                    capacity_bytes=capacity_bytes,
                )

            if filesystem and not volume:
                await self._set_filesystem_permissions(dataset)

            if volume:
                context = await self._create_iscsi_volume(
                    configuration, request.name, dataset,
                )
            else:
                context = await self._create_nfs_volume(
                    configuration, request.name, dataset,
                )

        return VolumeResult(
            capacity_bytes=capacity_bytes,
            volume_id=dataset,
            volume_context={'b64': encode_volume_context(context)},
        )

    def _validate_restored_target(
        self,
        *,
        info,
        request_name,
        source_dataset,
        source_name,
        volume,
        capacity_bytes,
    ):
        if info.comments != request_name:
            raise Unavailable(
                f'dataset for {request_name!r} exists with different '
                'comment, perhaps hash collision?'
            )

        expected_origin = f'{source_dataset}@{source_name}'
        if info.origin != expected_origin:
            raise AlreadyExists(
                f'dataset for {request_name!r} exists but was not cloned '
                f'from snapshot {expected_origin!r}'
            )

        if info.type == 'VOLUME':
            if not volume:
                raise AlreadyExists(
                    'existing volume has different capabilities'
                )
            if info.volsize != capacity_bytes:
                raise AlreadyExists(
                    f'capacity requirements changed for existing volume '
                    f'{request_name!r}'
                )
        elif info.type == 'FILESYSTEM':
            if volume:
                raise AlreadyExists(
                    'existing volume has different capabilities'
                )
            if info.refquota != capacity_bytes:
                raise AlreadyExists(
                    f'capacity requirements changed for existing volume '
                    f'{request_name!r}'
                )
        else:
            raise InvalidArgument(
                f'Received invalid response from NAS: {info.type}'
            )

    async def _update_restored_dataset(
        self,
        *,
        dataset,
        request_name,
        configuration,
        volume,
        capacity_range,
        capacity_bytes,
    ):
        update = {'comments': request_name}
        if volume:
            update['volsize'] = capacity_bytes
        else:
            refquota, refreservation = _filesystem_quota(capacity_range)
            update['refquota'] = refquota
            update['refreservation'] = (
                0 if configuration.sparse else refreservation
            )

        await self.backend.dataset.update(dataset, update)

    async def _set_filesystem_permissions(self, dataset):
        path = f'/mnt/{dataset}'
        try:
            await asyncio.to_thread(set_world_writable, path)
        except Exception as error:
            if isinstance(error, Unavailable):
                raise
            raise Unavailable(
                f'failed setting permissions on dataset for {dataset!r}: '
                f'{error}'
            )

    async def _create_iscsi_volume(
        self,
        configuration,
        request_name,
        dataset,
    ):
        iscsi = configuration.iscsi
        target_name = dataset_target_name(dataset)

        extent = await self.backend.iscsi.find_extent(target_name)
        if extent is None:
            extent = await self.backend.iscsi.create_extent(
                name=target_name,
                dataset=dataset,
                comment=request_name,
                serial=os.urandom(7).hex(),
                pblocksize=iscsi.disable_report_block_size,
            )
        else:
            if extent.disk != f'zvol/{dataset}':
                raise Internal(
                    f'iSCSI extent {target_name!r} already refers to '
                    'another dataset'
                )

        target = await self.backend.iscsi.find_target(target_name)
        if target is None:
            username = secret = ''
            auth = await self.backend.iscsi.find_auth_by_user(target_name)
            if auth is None:
                username = target_name
                secret = _generate_secret()
                auth = await self.backend.iscsi.create_auth(
                    user=username, secret=secret,
                )
            else:
                username = auth.user
                secret = auth.secret

            if auth.tag == -1:
                auth = await self.backend.iscsi.set_auth_tag(auth.id, auth.id)

            target = await self.backend.iscsi.create_target(
                name=target_name,
                portal_id=iscsi.portalid,
                auth_tag=auth.id,
            )
        else:
            auth = await self.backend.iscsi.auth_for_target(target)
            if auth is not None:
                username = auth.user
                secret = auth.secret
            else:
                username = secret = ''

        if not await self.backend.iscsi.find_association(
            target.id, extent.id,
        ):
            await self.backend.iscsi.create_association(
                target_id=target.id, extent_id=extent.id, lunid=0,
            )

        basename = await self.backend.iscsi.global_basename()
        context = {
            'iscsi': {
                'portal': iscsi.portal,
                'target': f'{basename}:{target_name}',
            },
        }
        if username:
            context['iscsi']['inAuth'] = {
                'username': username,
                'password': secret,
            }

        return context

    async def _nfs_shares_for_dataset(self, comment, dataset):
        """Find NFS shares with ``comment`` that export exactly ``dataset``.

        Comments are client-supplied and not unique, so a comment match alone
        does not establish that a share belongs to this dataset.
        """
        path = f'/mnt/{dataset}'
        shares = [
            share
            for share in await self.backend.nfs.find_by_comment(comment)
            if share.paths == (path,)
        ]
        if len(shares) > 1:
            raise Unavailable(
                'Unexpected data returned from NAS, multiple NFS shares '
                'export the same dataset'
            )
        return shares[0] if shares else None

    async def _create_nfs_volume(
        self,
        configuration,
        request_name,
        dataset,
    ):
        path = f'/mnt/{dataset}'
        share = await self._nfs_shares_for_dataset(request_name, dataset)

        if share is None:
            await self.backend.nfs.create(
                comment=request_name,
                path=path,
                hosts=configuration.nfs.allowedhosts,
                networks=configuration.nfs.allowednetworks,
            )

        return {
            'nfs': {
                'address': f'{configuration.nfs.server}:{path}',
            },
        }

    # ------------------------------------------------------------------
    # DeleteVolume

    async def delete_volume(
        self,
        request,
        auth_scope=None,
    ):
        if not request.volume_id:
            raise InvalidArgument('No VolumeId specified')

        try:
            dataset = split_volume_id(request.volume_id)
        except InvalidVolumeID:
            # The CSI spec requires idempotent deletes.  Malformed ids are
            # treated as already deleted.
            return

        configuration = self.config.configuration_for_dataset(
            dataset
        )
        if configuration is None or not dataset_is_under_root(
            dataset, configuration.dataset
        ):
            raise UnsafeVolumeID(
                f'VolumeId {request.volume_id} is outside the configured '
                'dataset roots'
            )
        await self._authorize(configuration, auth_scope)

        async with self.locks.acquire(dataset):
            info = await self.backend.dataset.get(dataset)
            if info is None:
                return

            if info.type == 'FILESYSTEM':
                await self._delete_nfs_volume(info)
            elif info.type == 'VOLUME':
                await self._delete_iscsi_volume(info)
            else:
                raise InvalidArgument(
                    f'Received invalid response from NAS: {info.type}'
                )

            await self._remove_dataset(info, configuration)

    async def _delete_nfs_volume(self, info):
        share = await self._nfs_shares_for_dataset(info.comments, info.id)
        if share is not None:
            await self.backend.nfs.delete(share.id)

    async def _delete_iscsi_volume(self, info):
        target_name = dataset_target_name(info.id)

        extent = await self.backend.iscsi.find_extent(target_name)
        if extent is not None:
            if extent.disk != f'zvol/{info.id}':
                raise Internal(
                    f'iSCSI extent {target_name!r} already refers to '
                    'another dataset'
                )
            await self.backend.iscsi.delete_extent(extent.id)

        target = await self.backend.iscsi.find_target(target_name)
        if target is not None:
            if await self.backend.iscsi.find_association(target.id):
                raise Internal(
                    f'iSCSI target {target_name!r} still has LUNs defined'
                )
            auth = await self.backend.iscsi.auth_for_target(target)
            await self.backend.iscsi.delete_target(target.id)
            if auth is not None:
                await self.backend.iscsi.delete_auth(auth.id)

    async def _remove_dataset(
        self,
        info,
        configuration,
    ):
        if configuration.delete_policy == 'delete':
            await self.backend.dataset.delete(info.id, recursive=True)
        elif configuration.delete_policy == 'retain':
            if RETAINED_KEY in info.comments:
                return

            marker = f'[{RETAINED_KEY}={_utc_timestamp()}]'
            comments = (
                f'{info.comments} {marker}' if info.comments else marker
            )
            await self.backend.dataset.update(info.id, {'comments': comments})
        else:
            raise InvalidArgument(
                f'Invalid delete policy: {configuration.delete_policy}'
            )

    # ------------------------------------------------------------------
    # Snapshots

    def _snapshot_result(
        self,
        info,
        snapshot,
    ):
        return SnapshotResult(
            size_bytes=_snapshot_size(info, snapshot),
            snapshot_id=build_snapshot_id(
                snapshot.dataset, snapshot.name,
            ),
            source_volume_id=info.id,
            creation_time=snapshot.creation or int(time.time()),
            ready_to_use=True,
        )

    async def create_snapshot(
        self,
        request,
        auth_scope=None,
    ):
        if not request.source_volume_id:
            raise InvalidArgument('No SourceVolumeId specified')
        if not request.name:
            raise InvalidArgument('No name specified')

        configuration, dataset = self._resolve_volume_id(
            request.source_volume_id
        )
        await self._authorize(configuration, auth_scope)
        name = dataset_from_req_name(request.name)

        async with self.locks.acquire(dataset):
            info = await self.backend.dataset.get(dataset)
            if info is None:
                raise NotFound('Volume does not exist')

            snapshot = await self.backend.snapshot.get(dataset, name)
            if snapshot is None:
                try:
                    snapshot = await self.backend.snapshot.create(
                        dataset, name,
                    )
                except Unavailable:
                    snapshot = await self.backend.snapshot.get(dataset, name)
                    if snapshot is None:
                        raise

            return self._snapshot_result(info, snapshot)

    async def delete_snapshot(
        self,
        request,
        auth_scope=None,
    ):
        if not request.snapshot_id:
            return

        try:
            dataset, name = split_snapshot_id(request.snapshot_id)
        except InvalidSnapshotID:
            # CSI deletes are idempotent.  Malformed ids are already gone.
            return

        if not is_managed_snapshot_name(name):
            # Never delete snapshots that were not created by this controller.
            return

        configuration = self.config.configuration_for_dataset(
            dataset
        )
        if configuration is None or not dataset_is_under_root(
            dataset, configuration.dataset
        ):
            raise UnsafeVolumeID(
                f'SnapshotId {request.snapshot_id} is outside the configured '
                'dataset roots'
            )
        await self._authorize(configuration, auth_scope)

        async with self.locks.acquire(dataset):
            snapshot = await self.backend.snapshot.get(dataset, name)
            if snapshot is None:
                return
            await self.backend.snapshot.delete(dataset, name)

    # ------------------------------------------------------------------
    # ValidateVolumeCapabilities

    async def validate_volume_capabilities(
        self,
        request,
        auth_scope=None,
    ):
        if not request.volume_capabilities:
            raise InvalidArgument('No VolumeCapabilities specified')

        _, info = await self._volume_info(request.volume_id, auth_scope)

        for capability in request.volume_capabilities:
            if capability.is_block:
                if info.type != 'VOLUME':
                    return ValidationResult(confirmed=False)
            elif capability.is_mount:
                if (
                    capability.access_mode in MULTI_NODE_ACCESS_MODES
                    and info.type == 'VOLUME'
                ):
                    return ValidationResult(confirmed=False)

        return ValidationResult(
            confirmed=True,
            volume_context=dict(request.volume_context),
            capabilities=list(request.volume_capabilities),
            parameters=dict(request.parameters),
        )

    # ------------------------------------------------------------------
    # ControllerExpandVolume

    async def controller_expand_volume(
        self,
        request,
        auth_scope=None,
    ):
        if not request.volume_id:
            raise InvalidArgument('No VolumeId specified')
        if request.capacity_range is None:
            raise InvalidArgument('No CapacityRange specified')

        configuration, dataset = self._resolve_volume_id(
            request.volume_id
        )
        await self._authorize(configuration, auth_scope)
        capacity_range = request.capacity_range

        async with self.locks.acquire(dataset):
            info = await self.backend.dataset.get(dataset)
            if info is None:
                raise NotFound('Volume does not exist')

            if info.type == 'VOLUME':
                volsize = _capacity_bytes(capacity_range)
                await self.backend.dataset.update(
                    dataset, {'volsize': volsize},
                )
                return ExpandResult(
                    capacity_bytes=volsize,
                    node_expansion_required=True,
                )

            if info.type == 'FILESYSTEM':
                refreservation = capacity_range.required_bytes
                refquota = capacity_range.limit_bytes
                if refreservation == 0:
                    refreservation = refquota
                elif refquota == 0:
                    refquota = refreservation

                update = {'refquota': refquota}
                if not configuration.sparse:
                    update['refreservation'] = refreservation

                await self.backend.dataset.update(dataset, update)
                return ExpandResult(
                    capacity_bytes=refquota,
                    node_expansion_required=False,
                )

            raise InvalidArgument(
                f'Received invalid response from NAS: {info.type}'
            )
