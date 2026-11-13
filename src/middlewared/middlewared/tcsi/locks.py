"""Per-volume locks for mutating controller operations."""

import asyncio
from contextlib import AsyncExitStack, asynccontextmanager


class VolumeLocks:
    """Small refcounted map of asyncio locks keyed by dataset."""

    def __init__(self):
        self._entries = {}

    @asynccontextmanager
    async def acquire(self, key):
        entry = self._entries.get(key)
        if entry is None:
            entry = [asyncio.Lock(), 0]
            self._entries[key] = entry
        entry[1] += 1
        try:
            async with entry[0]:
                yield
        finally:
            entry[1] -= 1
            if entry[1] == 0:
                self._entries.pop(key, None)

    @asynccontextmanager
    async def acquire_many(self, keys):
        """Acquire several locks in a stable order to avoid deadlocks."""
        async with AsyncExitStack() as stack:
            for key in sorted({key for key in keys if key}):
                await stack.enter_async_context(self.acquire(key))
            yield
