"""Embedded TCSI controller plugin."""

import logging

from middlewared.service import Service, accepts

from middlewared.tcsi.server import TCSIServer


logger = logging.getLogger(__name__)


class TCSIService(Service):
    instance: 'TCSIService'

    class Config:
        namespace = 'tcsi'

    def __init__(self, middleware):
        super().__init__(middleware)
        self.tcsi_server = TCSIServer()

    @accepts()
    async def status(self):
        """Return the state of the embedded TCSI controller listener."""
        return self.tcsi_server.status()

    @accepts()
    async def reload(self):
        """Reload the TCSI configuration and restart the listener."""
        await self.tcsi_server.reload()
        return self.tcsi_server.status()

    async def terminate(self):
        await self.tcsi_server.stop()


async def setup(middleware):
    service = middleware.get_service('tcsi')
    await service.tcsi_server.start()
