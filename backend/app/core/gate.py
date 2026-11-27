"""Limits the connections in use per target address, whatever name it was reached by.

One at a time, unless the address was allowed more (large CDN and cloud networks). An
allowed address that starts to reset or ignore connections goes back to one at a time.
"""

import asyncio
from collections import deque
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from weakref import WeakValueDictionary

import structlog

log = structlog.get_logger()

# Slow down when more than this share of an address's connections were dropped.
DROPPED_SHARE = 0.1
# Fewer attempts say nothing: one drop among the first few is already more than the share.
MIN_ATTEMPTS = 10


class Slots:
    """A semaphore whose limit is looked up each time, so lowering it holds back waiters."""

    def __init__(self, limit: Callable[[], int]) -> None:
        self._limit = limit
        self._used = 0
        self._waiters: deque[asyncio.Future[None]] = deque()

    def locked(self) -> bool:
        return bool(self._waiters) or self._used >= self._limit()

    async def acquire(self) -> None:
        if not self.locked():
            self._used += 1
            return
        waiter: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        self._waiters.append(waiter)
        try:
            await waiter
        except asyncio.CancelledError:
            if waiter.done() and not waiter.cancelled():
                self.release()  # the slot was handed over just before the cancellation
            elif waiter in self._waiters:
                self._waiters.remove(waiter)
            raise

    def release(self) -> None:
        self._used -= 1
        while self._waiters and self._used < self._limit():
            waiter = self._waiters.popleft()
            if not waiter.done():
                self._used += 1
                waiter.set_result(None)


@dataclass
class _Health:
    attempts: int = 0
    dropped: int = 0


class AddressGate:
    """Shared by the TLS probe and the inspection client."""

    def __init__(self) -> None:
        # Slots disappear once nobody holds or waits for them.
        self._slots: WeakValueDictionary[str, Slots] = WeakValueDictionary()
        self._limits: dict[str, int] = {}
        self._health: dict[str, _Health] = {}

    def allow(self, address: str, limit: int) -> None:
        """Starts over: what was seen of the address before no longer counts."""
        self._limits[address] = limit
        self._health.pop(address, None)

    def limit(self, address: str) -> int:
        return self._limits.get(address, 1)

    def record(self, address: str, *, dropped: bool) -> None:
        """One connection attempt; `dropped` means reset, cut off or timed out."""
        if self.limit(address) == 1:
            return
        health = self._health.setdefault(address, _Health())
        health.attempts += 1
        health.dropped += dropped
        if health.attempts >= MIN_ATTEMPTS and health.dropped > health.attempts * DROPPED_SHARE:
            self._limits[address] = 1
            log.info(
                "address_slowed_down",
                address=address,
                attempts=health.attempts,
                dropped=health.dropped,
            )

    async def acquire(self, address: str) -> Slots:
        """The held slots; the caller must release them."""
        slots = self._slots.get(address)
        if slots is None:
            slots = self._slots[address] = Slots(lambda: self.limit(address))
        await slots.acquire()
        return slots

    @asynccontextmanager
    async def slot(self, address: str) -> AsyncIterator[None]:
        slots = await self.acquire(address)
        try:
            yield
        finally:
            slots.release()
