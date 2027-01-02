"""Shared fakes for the CSI controller unit tests."""

import base64
import dataclasses
import os
import time

from middlewared.tcsi.auth import (
    METADATA_KEY_ID,
    METADATA_NONCE,
    METADATA_SIGNATURE,
    METADATA_TIMESTAMP,
    canonical_payload,
    derive_key_id,
    request_digest,
)
from middlewared.tcsi.config import parse_config
from middlewared.tcsi.errors import Unavailable
from middlewared.tcsi.keytypes import KEY_TYPES
from middlewared.tcsi.model import (
    DatasetInfo,
    ISCSIAuth,
    ISCSIExtent,
    ISCSITarget,
    ISCSITargetGroup,
    NFSShare,
    SnapshotInfo,
)


class AllowAllAuth:
    def client_for(self, auth_scope):
        return getattr(auth_scope, 'client', None) or 'client1'

    async def authorize(self, configuration, auth_scope):
        return True


TEST_SEED0 = bytes([0]) * 32
TEST_SEED1 = bytes([1]) * 32
TEST_SEED2 = bytes([2]) * 32

_private_keys = {}
_public_keys = {}


def _private_key(seed, key_type):
    spec = KEY_TYPES.get(key_type)
    if spec is None:
        raise ValueError(f'unsupported test key type: {key_type}')
    seed = bytes(seed)
    if len(seed) != 32:
        raise ValueError('test key seed must be 32 bytes')
    identity = (key_type, seed)
    key = _private_keys.get(identity)
    if key is None:
        key = spec.private_key_class.from_seed_bytes(seed)
        _private_keys[identity] = key
    return key


def raw_public_key(seed, key_type='ml-dsa-44'):
    seed = bytes(seed)
    identity = (key_type, seed)
    cached = _public_keys.get(identity)
    if cached is None:
        cached = _private_key(seed, key_type).public_key().public_bytes_raw()
        _public_keys[identity] = cached
    return cached


def public_key(seed, key_type='ml-dsa-44'):
    return base64.b64encode(
        raw_public_key(seed, key_type),
    ).decode('ascii')


def derived_key_id(seed, key_type='ml-dsa-44'):
    return derive_key_id(key_type, raw_public_key(seed, key_type))


def sign(seed, payload, key_type='ml-dsa-44'):
    return _private_key(seed, key_type).sign(payload)


TESTPUBLICKEY0 = public_key(TEST_SEED0)
TESTPUBLICKEY1 = public_key(TEST_SEED1)
TESTPUBLICKEY2 = public_key(TEST_SEED2)


def signed_metadata(method, request, seed=TEST_SEED0,
                    timestamp=None, nonce=None, key_id=None,
                    key_type='ml-dsa-44'):
    if seed is None:
        seed = TEST_SEED0
    if timestamp is None:
        timestamp = int(time.time())
    if nonce is None:
        nonce = os.urandom(16)
    if key_id is None:
        key_id = derived_key_id(seed, key_type)
    payload = canonical_payload(
        method,
        str(timestamp),
        nonce,
        request_digest(request),
        key_id=key_id,
    )
    signature = sign(seed, payload, key_type)
    metadata = [
        (METADATA_TIMESTAMP, str(timestamp)),
        (METADATA_NONCE, base64.b64encode(nonce).decode('ascii')),
    ]
    if key_id is not None:
        metadata.append((METADATA_KEY_ID, key_id))
    metadata.append(
        (METADATA_SIGNATURE, base64.b64encode(signature).decode('ascii')),
    )
    return tuple(metadata)


def make_config(**overrides):
    client = {
        'keys': [
            {
                'alg': 'ml-dsa-44',
                'publickey': TESTPUBLICKEY0,
            },
        ],
        'nfs': {
            'server': 'nas.example.com',
            'allowedhosts': ['client.example.com'],
            'allowednetworks': ['10.0.0.0/8'],
        },
        'iscsi': {
            'portal': 'nas.example.com:3260',
            'portalid': 1,
            'volblocksize': '16K',
        },
        'configurations': {
            'default': {
                'dataset': 'tank/csi',
                'deletePolicy': 'delete',
                'sparse': False,
            },
            'sparse': {
                'dataset': 'tank/sparse',
                'deletePolicy': 'delete',
                'sparse': True,
            },
            'retained': {
                'dataset': 'tank/kept',
                'deletePolicy': 'retain',
            },
        },
    }
    if 'configurations' in overrides:
        client['configurations'] = overrides.pop('configurations')
    raw = {
        'schemaVersion': 1,
        'clients': {
            'client1': client,
        },
    }
    raw.update(overrides)
    return parse_config(raw)


class FakeDatasetBackend:
    def __init__(self):
        self.datasets = {}
        self.created = []
        self.updated = []
        self.deleted = []
        self.delete_error = None

    async def get(self, dataset):
        return self.datasets.get(dataset)

    async def create(self, **kwargs):
        self.created.append(kwargs)
        name = kwargs['name']
        if name in self.datasets:
            raise Unavailable('dataset already exists')

        info = DatasetInfo(
            id=name,
            type=kwargs['kind'],
            comments=kwargs['comments'],
            volsize=kwargs.get('volsize'),
            refquota=kwargs.get('refquota'),
            origin=kwargs.get('origin'),
            used=kwargs.get('used'),
        )
        self.datasets[name] = info
        return info

    async def update(self, dataset, data):
        self.updated.append((dataset, dict(data)))
        current = self.datasets[dataset]
        fields = {}
        for key in ('comments', 'volsize', 'refquota', 'origin', 'used'):
            if key in data:
                fields[key] = data[key]
        self.datasets[dataset] = dataclasses.replace(current, **fields)
        return self.datasets[dataset]

    async def delete(self, dataset, recursive=True):
        if self.delete_error is not None:
            raise self.delete_error
        self.deleted.append((dataset, recursive))
        self.datasets.pop(dataset, None)


class FakeNFSBackend:
    def __init__(self):
        self.shares = []
        self.created = []
        self._next_id = 1

    async def find_by_comment(self, comment):
        return [share for share in self.shares if share.comment == comment]

    async def create(self, *, comment, path, hosts, networks):
        self.created.append({
            'comment': comment,
            'path': path,
            'hosts': tuple(hosts),
            'networks': tuple(networks),
        })
        share = NFSShare(
            id=self._next_id,
            comment=comment,
            paths=(path,),
        )
        self._next_id += 1
        self.shares.append(share)
        return share

    async def delete(self, share_id):
        self.shares = [share for share in self.shares if share.id != share_id]


class FakeISCSIBackend:
    def __init__(self):
        self.extents = {}
        self.targets = {}
        self.auths = {}
        self.associations = set()
        self.extent_created = None
        self.target_created = None
        self.deleted = []
        self._next_extent_id = 1
        self._next_target_id = 1
        self._next_auth_id = 1

    async def global_basename(self):
        return 'iqn.2005-10.org.freenas.ctl'

    async def find_extent(self, name):
        return self.extents.get(name)

    async def create_extent(self, *, name, dataset, comment, serial, pblocksize):
        extent = ISCSIExtent(
            id=self._next_extent_id,
            name=name,
            disk=f'zvol/{dataset}',
        )
        self._next_extent_id += 1
        self.extents[name] = extent
        self.extent_created = {
            'name': name,
            'dataset': dataset,
            'comment': comment,
            'serial': serial,
            'pblocksize': pblocksize,
        }
        return extent

    async def delete_extent(self, extent_id):
        self.deleted.append(('extent', extent_id))
        self.extents = {
            name: extent for name, extent in self.extents.items()
            if extent.id != extent_id
        }
        self.associations = {
            association for association in self.associations
            if association[1] != extent_id
        }

    async def find_target(self, name):
        return self.targets.get(name)

    async def create_target(self, *, name, portal_id, auth_tag):
        target = ISCSITarget(
            id=self._next_target_id,
            name=name,
            groups=(ISCSITargetGroup(
                portal=portal_id,
                authmethod='CHAP',
                auth=auth_tag,
            ),),
        )
        self._next_target_id += 1
        self.targets[name] = target
        self.target_created = {
            'name': name,
            'portal_id': portal_id,
            'auth_tag': auth_tag,
        }
        return target

    async def delete_target(self, target_id):
        self.deleted.append(('target', target_id))
        self.targets = {
            name: target for name, target in self.targets.items()
            if target.id != target_id
        }
        self.associations = {
            association for association in self.associations
            if association[0] != target_id
        }

    async def find_auth_by_tag(self, tag):
        return next(
            (auth for auth in self.auths.values() if auth.tag == tag), None,
        )

    async def find_auth_by_user(self, user):
        return next(
            (auth for auth in self.auths.values() if auth.user == user), None,
        )

    async def create_auth(self, *, user, secret):
        auth = ISCSIAuth(
            id=self._next_auth_id,
            tag=-1,
            user=user,
            secret=secret,
        )
        self._next_auth_id += 1
        self.auths[auth.id] = auth
        return auth

    async def set_auth_tag(self, auth_id, tag):
        auth = dataclasses.replace(self.auths[auth_id], tag=tag)
        self.auths[auth_id] = auth
        return auth

    async def delete_auth(self, auth_id):
        self.deleted.append(('auth', auth_id))
        self.auths.pop(auth_id, None)

    async def auth_for_target(self, target):
        if len(target.groups) > 1:
            raise Unavailable('too many groups')
        if not target.groups or target.groups[0].auth is None:
            return None
        return await self.find_auth_by_tag(int(target.groups[0].auth))

    async def find_association(self, target_id, extent_id=None):
        return any(
            target == target_id
            and (extent_id is None or extent == extent_id)
            for target, extent in self.associations
        )

    async def create_association(self, *, target_id, extent_id, lunid=0):
        self.associations.add((target_id, extent_id))
        return {'target': target_id, 'extent': extent_id, 'lunid': lunid}


class FakeSnapshotBackend:
    def __init__(self, datasets):
        self.datasets = datasets
        self.snapshots = {}
        self.created = []
        self.deleted = []
        self.cloned = []
        self.creation_time = 1700000000
        self.delete_error = None
        self.clone_error = None

    async def get(self, dataset, name):
        return self.snapshots.get((dataset, name))

    async def create(self, dataset, name):
        self.created.append((dataset, name))
        if (dataset, name) in self.snapshots:
            raise Unavailable('snapshot already exists')

        snapshot = SnapshotInfo(
            id=f'{dataset}@{name}',
            dataset=dataset,
            name=name,
            creation=self.creation_time,
        )
        self.snapshots[(dataset, name)] = snapshot
        return snapshot

    async def delete(self, dataset, name):
        self.deleted.append((dataset, name))
        if self.delete_error is not None:
            raise self.delete_error
        self.snapshots.pop((dataset, name), None)
        return True

    async def clone(self, dataset, name, dataset_dst):
        self.cloned.append((dataset, name, dataset_dst))
        if self.clone_error is not None:
            raise self.clone_error

        source = self.datasets.datasets[dataset]
        self.datasets.datasets[dataset_dst] = DatasetInfo(
            id=dataset_dst,
            type=source.type,
            comments=source.comments,
            volsize=source.volsize,
            refquota=source.refquota,
            origin=f'{dataset}@{name}',
            used=source.used,
        )
        return True


class FakeBackend:
    def __init__(self):
        self.dataset = FakeDatasetBackend()
        self.nfs = FakeNFSBackend()
        self.iscsi = FakeISCSIBackend()
        self.snapshot = FakeSnapshotBackend(self.dataset)
