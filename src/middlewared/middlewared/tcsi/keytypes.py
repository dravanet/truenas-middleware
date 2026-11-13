"""Supported TCSI signing key algorithms and their parameters."""

from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric import mldsa


@dataclass(frozen=True)
class KeyTypeSpec:
    name: str
    public_key_size: int
    signature_size: int
    public_key_class: Any
    private_key_class: Any


KEY_TYPES = {
    'ml-dsa-44': KeyTypeSpec(
        name='ml-dsa-44',
        public_key_size=1312,
        signature_size=2420,
        public_key_class=mldsa.MLDSA44PublicKey,
        private_key_class=mldsa.MLDSA44PrivateKey,
    ),
    'ml-dsa-65': KeyTypeSpec(
        name='ml-dsa-65',
        public_key_size=1952,
        signature_size=3309,
        public_key_class=mldsa.MLDSA65PublicKey,
        private_key_class=mldsa.MLDSA65PrivateKey,
    ),
    'ml-dsa-87': KeyTypeSpec(
        name='ml-dsa-87',
        public_key_size=2592,
        signature_size=4627,
        public_key_class=mldsa.MLDSA87PublicKey,
        private_key_class=mldsa.MLDSA87PrivateKey,
    ),
}
