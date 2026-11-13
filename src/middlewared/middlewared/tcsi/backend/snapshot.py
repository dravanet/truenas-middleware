"""ZFS snapshot adapter used by the TCSI controller."""

import asyncio
import logging

from ..errors import FailedPrecondition, Unavailable
from ..model import SnapshotInfo
from .dataset import _is_dependent_clone_error, _parsed


logger = logging.getLogger(__name__)


def _is_missing_snapshot_error(error):
    text = str(error).lower()
    return (
        'does not exist' in text
        or 'no such' in text
        or 'not found' in text
    )


def _snapshot_info(data):
    name = data.get('name') or data.get('id') or ''
    dataset, _, snapshot_name = name.rpartition('@')
    properties = data.get('properties') or {}
    return SnapshotInfo(
        id=name,
        dataset=dataset,
        name=snapshot_name,
        creation=_parsed(properties.get('creation')) or 0,
        referenced=_parsed(properties.get('referenced')) or 0,
    )


class SnapshotBackend:
    async def get(self, dataset, name):
        from middlewared.plugins.zfs import ZFSSnapshot
        from middlewared.service_exception import MatchNotFound

        snapshot = f'{dataset}@{name}'
        try:
            data = await asyncio.to_thread(
                ZFSSnapshot.instance.query,
                [['id', '=', snapshot]],
                {'get': True},
            )
        except MatchNotFound:
            return None
        except Exception as error:
            raise Unavailable(
                f'failed querying snapshot {snapshot!r}: {error}'
            )

        return _snapshot_info(data)

    async def create(self, dataset, name):
        from middlewared.plugins.zfs import ZFSSnapshot

        try:
            data = await asyncio.to_thread(
                ZFSSnapshot.instance.do_create,
                {
                    'dataset': dataset,
                    'name': name,
                    'recursive': False,
                    'vmware_sync': False,
                    'properties': {},
                },
            )
        except Exception as error:
            raise Unavailable(
                f'failed creating snapshot {dataset}@{name}: {error}'
            )

        return _snapshot_info(data)

    async def delete(self, dataset, name):
        from middlewared.plugins.zfs import ZFSSnapshot

        snapshot = f'{dataset}@{name}'
        try:
            await asyncio.to_thread(
                ZFSSnapshot.instance.do_delete,
                snapshot,
                {'defer': False},
            )
        except Exception as error:
            if _is_dependent_clone_error(error):
                raise FailedPrecondition(
                    f'snapshot {snapshot!r} has dependent clones'
                )
            if _is_missing_snapshot_error(error):
                return False
            raise Unavailable(f'failed deleting snapshot {snapshot!r}: {error}')

        return True

    async def clone(self, dataset, name, dataset_dst):
        from middlewared.plugins.zfs import ZFSSnapshot

        snapshot = f'{dataset}@{name}'
        try:
            result = await asyncio.to_thread(
                ZFSSnapshot.instance.clone,
                {
                    'snapshot': snapshot,
                    'dataset_dst': dataset_dst,
                },
            )
        except Exception as error:
            raise Unavailable(
                f'failed cloning snapshot {snapshot!r} to '
                f'{dataset_dst!r}: {error}'
            )

        if not result:
            raise Unavailable(
                f'failed cloning snapshot {snapshot!r} to {dataset_dst!r}'
            )
        return result
