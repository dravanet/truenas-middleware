"""Adapter for the local iSCSI services."""

import logging

from ..errors import Unavailable
from ..model import ISCSIAuth, ISCSIExtent, ISCSITarget, ISCSITargetGroup


logger = logging.getLogger(__name__)


def _target_from_data(data):
    groups = []
    for group in data.get('groups') or ():
        groups.append(ISCSITargetGroup(
            portal=group.get('portal'),
            authmethod=group.get('authmethod') or 'NONE',
            auth=group.get('auth'),
        ))
    return ISCSITarget(
        id=int(data['id']),
        name=data['name'],
        groups=tuple(groups),
    )


def _extent_from_data(data):
    return ISCSIExtent(
        id=int(data['id']),
        name=data['name'],
        disk=data.get('disk') or '',
    )


def _auth_from_data(data):
    return ISCSIAuth(
        id=int(data['id']),
        tag=int(data['tag']),
        user=data['user'],
        secret=data['secret'],
    )


class ISCSIBackend:
    """Direct calls to the iSCSI plugin services.

    The same objects are managed by the Go controller through the REST API;
    this adapter only replaces the transport.
    """

    async def global_basename(self):
        from middlewared.plugins.iscsi_.iscsi_global import ISCSIGlobalService

        try:
            config = await ISCSIGlobalService.instance.config()
        except Exception as error:
            raise Unavailable(f'failed reading iSCSI global configuration: {error}')

        basename = config.get('basename')
        if not basename:
            raise Unavailable('iSCSI global basename is not configured')
        return basename

    async def find_extent(self, name):
        from middlewared.plugins.iscsi import iSCSITargetExtentService

        try:
            rows = await iSCSITargetExtentService.instance.query(
                [['name', '=', name]], {},
            )
        except Exception as error:
            raise Unavailable(f'failed querying iSCSI extents: {error}')

        if len(rows) > 1:
            raise Unavailable(f'Unexpected result from NAS: {rows}')
        if not rows:
            return None
        if rows[0].get('name') != name:
            raise Unavailable(f'Unexpected result from NAS: {rows}')
        return _extent_from_data(rows[0])

    async def create_extent(self, *, name, dataset, comment, serial, pblocksize):
        from middlewared.plugins.iscsi import iSCSITargetExtentService

        data = {
            'name': name,
            'type': 'DISK',
            'disk': f'zvol/{dataset}',
            'insecure_tpc': False,
            'comment': comment,
            'serial': serial,
            'pblocksize': bool(pblocksize),
            # Defaults normally supplied by the @accepts schema.
            'path': None,
            'filesize': 0,
            'blocksize': 512,
            'rpm': 'SSD',
            'enabled': True,
        }
        try:
            extent = await iSCSITargetExtentService.instance.do_create(data)
        except Exception as error:
            raise Unavailable(f'failed creating iSCSI extent {name!r}: {error}')
        return _extent_from_data(extent)

    async def delete_extent(self, extent_id):
        from middlewared.plugins.iscsi import iSCSITargetExtentService

        try:
            await iSCSITargetExtentService.instance.do_delete(
                extent_id, remove=False, force=False,
            )
        except Exception as error:
            raise Unavailable(f'failed deleting iSCSI extent {extent_id}: {error}')

    async def find_target(self, name):
        from middlewared.plugins.iscsi import iSCSITargetService

        try:
            rows = await iSCSITargetService.instance.query(
                [['name', '=', name]], {},
            )
        except Exception as error:
            raise Unavailable(f'failed querying iSCSI targets: {error}')

        if len(rows) > 1:
            raise Unavailable(f'Unexpected result from NAS: {rows}')
        if not rows:
            return None
        if rows[0].get('name') != name:
            raise Unavailable(f'Unexpected result from NAS: {rows}')
        return _target_from_data(rows[0])

    async def create_target(self, *, name, portal_id, auth_tag):
        from middlewared.plugins.iscsi import iSCSITargetService

        data = {
            'name': name,
            'mode': 'ISCSI',
            'groups': [{
                'portal': portal_id,
                'initiator': None,
                'authmethod': 'CHAP',
                'auth': auth_tag,
            }],
        }
        try:
            target = await iSCSITargetService.instance.do_create(data)
        except Exception as error:
            raise Unavailable(f'failed creating iSCSI target {name!r}: {error}')
        return _target_from_data(target)

    async def delete_target(self, target_id):
        from middlewared.plugins.iscsi import iSCSITargetService

        try:
            await iSCSITargetService.instance.do_delete(target_id, force=False)
        except Exception as error:
            raise Unavailable(f'failed deleting iSCSI target {target_id}: {error}')

    async def find_auth_by_tag(self, tag):
        from middlewared.plugins.iscsi import iSCSITargetAuthCredentialService

        try:
            rows = await iSCSITargetAuthCredentialService.instance.query(
                [['tag', '=', tag]], {},
            )
        except Exception as error:
            raise Unavailable(f'failed querying iSCSI auth records: {error}')

        if len(rows) > 1:
            raise Unavailable(f'Unexpected result: too many auth found: {rows}')
        if not rows:
            return None
        if int(rows[0]['tag']) != tag:
            raise Unavailable(f'Unexpected result: invalid auth received: {rows}')
        return _auth_from_data(rows[0])

    async def find_auth_by_user(self, user):
        from middlewared.plugins.iscsi import iSCSITargetAuthCredentialService

        try:
            rows = await iSCSITargetAuthCredentialService.instance.query(
                [['user', '=', user]], {},
            )
        except Exception as error:
            raise Unavailable(f'failed querying iSCSI auth records: {error}')

        if len(rows) > 1:
            raise Unavailable(f'Unexpected result: too many auth found: {rows}')
        if not rows:
            return None
        if rows[0].get('user') != user:
            raise Unavailable(f'Unexpected result: invalid auth received: {rows}')
        return _auth_from_data(rows[0])

    async def create_auth(self, *, user, secret):
        from middlewared.plugins.iscsi import iSCSITargetAuthCredentialService

        try:
            auth = await iSCSITargetAuthCredentialService.instance.do_create({
                'tag': -1,
                'user': user,
                'secret': secret,
            })
        except Exception as error:
            raise Unavailable(f'failed creating iSCSI auth for {user!r}: {error}')
        return _auth_from_data(auth)

    async def set_auth_tag(self, auth_id, tag):
        from middlewared.plugins.iscsi import iSCSITargetAuthCredentialService

        try:
            auth = await iSCSITargetAuthCredentialService.instance.do_update(
                auth_id, {'tag': tag},
            )
        except Exception as error:
            raise Unavailable(f'failed updating iSCSI auth {auth_id}: {error}')
        return _auth_from_data(auth)

    async def delete_auth(self, auth_id):
        from middlewared.plugins.iscsi import iSCSITargetAuthCredentialService

        try:
            await iSCSITargetAuthCredentialService.instance.do_delete(auth_id)
        except Exception as error:
            raise Unavailable(f'failed deleting iSCSI auth {auth_id}: {error}')

    async def auth_for_target(self, target):
        if len(target.groups) > 1:
            raise Unavailable(f'Unexpected result: too many groups assigned: {target}')
        if not target.groups or target.groups[0].auth is None:
            return None
        return await self.find_auth_by_tag(int(target.groups[0].auth))

    async def find_association(self, target_id, extent_id=None):
        from middlewared.plugins.iscsi import iSCSITargetToExtentService

        filters = [['target', '=', target_id]]
        if extent_id is not None:
            filters.append(['extent', '=', extent_id])

        try:
            rows = await iSCSITargetToExtentService.instance.query(
                filters, {},
            )
        except Exception as error:
            raise Unavailable(f'failed querying iSCSI associations: {error}')
        return bool(rows)

    async def create_association(self, *, target_id, extent_id, lunid=0):
        from middlewared.plugins.iscsi import iSCSITargetToExtentService

        try:
            return await iSCSITargetToExtentService.instance.do_create({
                'target': target_id,
                'extent': extent_id,
                'lunid': lunid,
            })
        except Exception as error:
            raise Unavailable(
                f'failed creating association ({target_id}, {extent_id}): {error}'
            )
