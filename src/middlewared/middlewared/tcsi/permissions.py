"""Filesystem permissions for NFS-backed volumes.

The Go driver calls ``pool.dataset.permission`` with an empty ACL and mode
``0777``.  This module performs the equivalent directly: strip the NFSv4 ACL
and apply a world-writable POSIX mode to the dataset mountpoint.
"""

import logging
import os

from .errors import Unavailable


logger = logging.getLogger(__name__)


def set_world_writable(path):
    if not os.path.isdir(path):
        raise Unavailable(f'dataset mountpoint does not exist: {path}')

    try:
        from bsd import acl
    except ImportError:
        # Development hosts may not have the FreeBSD bsd module.  The chmod
        # below still provides the requested mode; ACL handling is a no-op.
        logger.warning('bsd module is unavailable; skipping ACL strip for %s', path)
    else:
        acl_obj = acl.ACL(file=path)
        acl_obj.strip()
        acl_obj.apply(path)

    os.chmod(path, 0o777)
