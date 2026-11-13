"""Backend adapters used by the TCSI controller."""

from .dataset import DatasetBackend
from .iscsi import ISCSIBackend
from .nfs import NFSBackend
from .snapshot import SnapshotBackend


class Backend:
    def __init__(self):
        self.dataset = DatasetBackend()
        self.nfs = NFSBackend()
        self.iscsi = ISCSIBackend()
        self.snapshot = SnapshotBackend()
