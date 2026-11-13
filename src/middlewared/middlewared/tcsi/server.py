"""gRPC server lifecycle for the embedded TCSI controller."""

import asyncio
import grp
import logging
import os
import stat
import sys

from .backend import Backend
from .config import (
    ConfigError,
    ConfigNotFound,
    load_config,
    resolve_config_path,
)
from .controller import Controller
from .locks import VolumeLocks


logger = logging.getLogger(__name__)

UNIX_SOCKET_GROUP = 'www' if sys.platform.startswith('freebsd') else 'www-data'


def _unix_socket_path(listen):
    if listen and listen.startswith('unix:'):
        return listen[len('unix:'):]
    return None


def _prepare_unix_socket(path):
    parent = os.path.dirname(path)
    if not parent or not os.path.isdir(parent):
        raise RuntimeError(
            f'Unix socket directory does not exist: {parent or path}'
        )

    if not os.path.lexists(path):
        return

    if not stat.S_ISSOCK(os.lstat(path).st_mode):
        raise RuntimeError(f'{path} exists and is not a Unix socket')

    os.unlink(path)


def _set_unix_socket_permissions(path):
    os.chmod(path, 0o660)

    try:
        gid = grp.getgrnam(UNIX_SOCKET_GROUP).gr_gid
    except KeyError:
        logger.warning(
            'Group %r not found; TCSI Unix socket %s is only accessible to '
            'its owner group', UNIX_SOCKET_GROUP, path,
        )
        return

    try:
        os.chown(path, -1, gid)
    except OSError:
        logger.warning(
            'Failed to change the group of TCSI Unix socket %s', path,
            exc_info=True,
        )


def _remove_unix_socket(path):
    try:
        if not os.path.lexists(path):
            return
        if stat.S_ISSOCK(os.lstat(path).st_mode):
            os.unlink(path)
    except OSError:
        logger.warning(
            'Failed to remove TCSI Unix socket %s', path, exc_info=True,
        )


class TCSIServer:
    """Owns the plaintext gRPC listener (TCP or Unix socket).

    A missing configuration leaves the listener disabled; an invalid one
    leaves it in the error state.  Middleware startup continues and
    ``tcsi.reload`` can recover later.
    """

    def __init__(self):
        self._lock = asyncio.Lock()
        self._grpc_server = None
        self._config = None
        self._state = 'stopped'
        self._error = None
        self._listen = None
        self._config_path = resolve_config_path()
        self._nonce_cache = None

    def status(self):
        return {
            'state': self._state,
            'listen': self._listen,
            'error': self._error,
            'configPath': self._config_path,
            'config': self._config.summary() if self._config else None,
        }

    async def start(self):
        async with self._lock:
            await self._apply_locked()

    async def reload(self):
        async with self._lock:
            await self._stop_locked()
            await self._apply_locked()

    async def stop(self):
        async with self._lock:
            await self._stop_locked()
            self._state = 'stopped'

    async def _apply_locked(self):
        self._config = None
        self._error = None
        self._listen = None
        self._config_path = resolve_config_path()

        try:
            config = load_config(self._config_path)
        except ConfigNotFound as error:
            self._state = 'disabled'
            self._error = None
            logger.info('TCSI configuration not found; listener disabled: %s', error)
            return
        except ConfigError as error:
            self._state = 'error'
            self._error = str(error)
            logger.error('TCSI configuration is not usable: %s', error)
            return

        self._config = config

        try:
            self._grpc_server = await self._create_server(config)
        except Exception as error:
            self._state = 'error'
            self._error = str(error)
            logger.error('Failed to start TCSI gRPC listener: %s', error)
            return

        self._listen = config.server.listen
        self._state = 'running'
        logger.info('TCSI controller listening on %s', self._listen)

    async def _create_server(self, config):
        import grpc

        from .auth import (
            NonceCache,
            SignatureAuth,
            SignatureAuthInterceptor,
        )
        from .proto import csi_pb2_grpc
        from .servicer import TCSIServicer

        unix_path = _unix_socket_path(config.server.listen)
        if unix_path is not None:
            _prepare_unix_socket(unix_path)

        if self._nonce_cache is None:
            self._nonce_cache = NonceCache()
        auth = SignatureAuth(config, nonce_cache=self._nonce_cache)
        server = grpc.aio.server(
            interceptors=[SignatureAuthInterceptor(auth)],
        )
        servicer = TCSIServicer(
            controller=Controller(config, Backend(), VolumeLocks(), auth),
        )
        csi_pb2_grpc.add_ControllerServicer_to_server(servicer, server)

        try:
            bound_port = server.add_insecure_port(config.server.listen)
            if not bound_port:
                raise RuntimeError(
                    f'cannot bind CSI listener to {config.server.listen}'
                )

            if unix_path is not None:
                _set_unix_socket_permissions(unix_path)

            await server.start()
        except Exception:
            await server.stop(None)
            if unix_path is not None:
                _remove_unix_socket(unix_path)
            raise

        return server

    async def _stop_locked(self):
        server = self._grpc_server
        listen = self._listen
        self._grpc_server = None
        self._listen = None

        if server is not None:
            try:
                await server.stop(1.0)
            except Exception:
                logger.warning('Failed to stop TCSI gRPC server', exc_info=True)

        unix_path = _unix_socket_path(listen)
        if unix_path is not None:
            _remove_unix_socket(unix_path)
