"""Data types shared by the TCSI controller, backends and gRPC layer."""

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Optional


DRIVER_NAME = 'truenas-csi.dravanet.net'
VENDOR_VERSION = '0.0.0'

CONFIG_SELECTOR = 'truenas-csi.dravanet.net/config'

DEFAULT_CONFIGURATION = 'default'
DEFAULT_CAPACITY = 1 << 30
DEFAULT_LISTEN = 'unix:/var/run/middlewared-csi.sock'
DEFAULT_SIGNATURE_WINDOW = 15


class AccessMode(IntEnum):
    UNKNOWN = 0
    SINGLE_NODE_WRITER = 1
    SINGLE_NODE_READER_ONLY = 2
    MULTI_NODE_READER_ONLY = 3
    MULTI_NODE_SINGLE_WRITER = 4
    MULTI_NODE_MULTI_WRITER = 5
    SINGLE_NODE_SINGLE_WRITER = 6
    SINGLE_NODE_MULTI_WRITER = 7


MULTI_NODE_ACCESS_MODES = frozenset({
    AccessMode.MULTI_NODE_READER_ONLY,
    AccessMode.MULTI_NODE_SINGLE_WRITER,
    AccessMode.MULTI_NODE_MULTI_WRITER,
})


@dataclass(frozen=True)
class CapacityRange:
    required_bytes: int = 0
    limit_bytes: int = 0

    def effective_capacity(self):
        return self.limit_bytes or self.required_bytes


@dataclass(frozen=True)
class VolumeCapability:
    is_block: bool = False
    is_mount: bool = False
    access_mode: int = AccessMode.UNKNOWN


@dataclass(frozen=True)
class VolumeContentSource:
    kind: str
    id: str


@dataclass(frozen=True)
class CreateVolumeRequest:
    name: str
    capacity_range: Optional[CapacityRange]
    volume_capabilities: tuple
    parameters: dict
    volume_content_source: Optional[VolumeContentSource] = None


@dataclass(frozen=True)
class DeleteVolumeRequest:
    volume_id: str


@dataclass(frozen=True)
class ValidateVolumeCapabilitiesRequest:
    volume_id: str
    volume_capabilities: tuple
    volume_context: dict
    parameters: dict


@dataclass(frozen=True)
class ControllerExpandVolumeRequest:
    volume_id: str
    capacity_range: Optional[CapacityRange]


@dataclass(frozen=True)
class CreateSnapshotRequest:
    source_volume_id: str
    name: str


@dataclass(frozen=True)
class DeleteSnapshotRequest:
    snapshot_id: str


@dataclass(frozen=True)
class SnapshotResult:
    size_bytes: int
    snapshot_id: str
    source_volume_id: str
    creation_time: int
    ready_to_use: bool = True


@dataclass(frozen=True)
class VolumeResult:
    capacity_bytes: int
    volume_id: str
    volume_context: dict


@dataclass(frozen=True)
class ValidationResult:
    confirmed: bool
    volume_context: Optional[dict] = None
    capabilities: Optional[list] = None
    parameters: Optional[dict] = None


@dataclass(frozen=True)
class ExpandResult:
    capacity_bytes: int
    node_expansion_required: bool


@dataclass(frozen=True)
class NFSConfig:
    server: str
    allowedhosts: tuple = ()
    allowednetworks: tuple = ()


@dataclass(frozen=True)
class ISCSIConfig:
    portal: str
    portalid: int
    volblocksize: Optional[str] = None
    disable_report_block_size: bool = False


@dataclass(frozen=True)
class KeyConfig:
    key_type: str
    public_key: bytes


@dataclass(frozen=True)
class VolumeConfig:
    name: str
    client: str
    dataset: str
    delete_policy: str
    sparse: bool = False
    nfs: Optional[NFSConfig] = None
    iscsi: Optional[ISCSIConfig] = None


@dataclass(frozen=True)
class ClientConfig:
    name: str
    keys: tuple[KeyConfig, ...] = ()
    nfs: Optional[NFSConfig] = None
    iscsi: Optional[ISCSIConfig] = None
    configurations: dict = field(default_factory=dict)

    def configuration(self, name):
        return self.configurations.get(name)

    def configuration_for_dataset(self, dataset):
        matches = [
            cfg for cfg in self.configurations.values()
            if dataset.startswith(f'{cfg.dataset}/')
        ]
        if not matches:
            return None
        return max(matches, key=lambda cfg: len(cfg.dataset))


@dataclass(frozen=True)
class ServerConfig:
    listen: str = DEFAULT_LISTEN
    signature_window: int = DEFAULT_SIGNATURE_WINDOW


@dataclass(frozen=True)
class ControllerConfig:
    path: str
    server: ServerConfig
    clients: dict[str, ClientConfig] = field(default_factory=dict)

    def client(self, name):
        return self.clients.get(name)

    def configuration(self, client_name, name):
        client = self.client(client_name)
        if client is None:
            return None
        return client.configuration(name)

    def configuration_for_dataset(self, dataset):
        matches = [
            cfg
            for client in self.clients.values()
            for cfg in client.configurations.values()
            if dataset.startswith(f'{cfg.dataset}/')
        ]
        if not matches:
            return None
        return max(matches, key=lambda cfg: len(cfg.dataset))

    def summary(self):
        return {
            'clients': {
                client.name: {
                    'configurations': {
                        cfg.name: {
                            'dataset': cfg.dataset,
                            'deletePolicy': cfg.delete_policy,
                            'sparse': cfg.sparse,
                            'nfs': cfg.nfs is not None,
                            'iscsi': cfg.iscsi is not None,
                        }
                        for cfg in client.configurations.values()
                    },
                }
                for client in self.clients.values()
            },
        }


# ---------------------------------------------------------------------------
# Backend records


@dataclass(frozen=True)
class DatasetInfo:
    id: str
    type: str
    comments: str = ''
    volsize: Optional[int] = None
    refquota: Optional[int] = None
    origin: Optional[str] = None
    used: Optional[int] = None


@dataclass(frozen=True)
class SnapshotInfo:
    id: str
    dataset: str
    name: str
    creation: int = 0
    referenced: int = 0


@dataclass(frozen=True)
class NFSShare:
    id: int
    comment: str
    paths: tuple


@dataclass(frozen=True)
class ISCSIExtent:
    id: int
    name: str
    disk: str


@dataclass(frozen=True)
class ISCSITargetGroup:
    portal: Optional[int]
    authmethod: str
    auth: Optional[int]


@dataclass(frozen=True)
class ISCSITarget:
    id: int
    name: str
    groups: tuple


@dataclass(frozen=True)
class ISCSIAuth:
    id: int
    tag: int
    user: str
    secret: str
