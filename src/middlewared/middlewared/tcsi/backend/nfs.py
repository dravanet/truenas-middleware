"""Adapter for local NFS shares."""

import logging

from ..errors import Unavailable
from ..model import NFSShare


logger = logging.getLogger(__name__)


def _share_from_data(data):
    paths = data.get('paths')
    if paths is None:
        path = data.get('path')
        paths = [path] if path else []
    return NFSShare(
        id=int(data['id']),
        comment=data.get('comment') or '',
        paths=tuple(paths or ()),
    )


class NFSBackend:
    async def find_by_comment(self, comment):
        from middlewared.plugins.nfs import SharingNFSService

        try:
            shares = await SharingNFSService.instance.query(
                [['comment', '=', comment]], {},
            )
        except Exception as error:
            raise Unavailable(f'failed querying NFS shares: {error}')
        return [_share_from_data(share) for share in shares]

    async def create(self, *, comment, path, hosts, networks):
        from middlewared.plugins.nfs import SharingNFSService

        data = {
            'paths': [path],
            'comment': comment,
            'enabled': True,
            'maproot_user': 'root',
            'maproot_group': 'wheel',
            'hosts': list(hosts),
            'networks': list(networks),
            # Defaults normally supplied by the @accepts schema.
            'alldirs': False,
            'security': [],
        }
        try:
            share = await SharingNFSService.instance.do_create(data)
        except Exception as error:
            raise Unavailable(f'failed creating NFS share: {error}')
        return _share_from_data(share)

    async def delete(self, share_id):
        from middlewared.plugins.nfs import SharingNFSService

        try:
            await SharingNFSService.instance.do_delete(share_id)
        except Exception as error:
            raise Unavailable(f'failed deleting NFS share {share_id}: {error}')
