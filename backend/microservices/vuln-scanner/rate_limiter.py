"""
Async rate limiter with sliding window for external API calls.
Used to prevent blacklisting by NVD API (5 req/s without key, 50 req/s with key).
"""
import asyncio
import logging
import time

logger = logging.getLogger(__name__)


class AsyncRateLimiter:
    """
    Sliding-window async rate limiter.

    Usage:
        limiter = AsyncRateLimiter(max_calls=5, period=1.0)  # 5 req/s
        async with limiter:
            await call_api()

    The limiter will block (asyncio.sleep) until a slot is available.
    """

    def __init__(self, max_calls: int, period: float = 1.0, name: str = ""):
        if max_calls < 1:
            raise ValueError("max_calls must be >= 1")
        if period <= 0:
            raise ValueError("period must be > 0")
        self.max_calls = max_calls
        self.period = period
        self.name = name or f"{max_calls}calls/{period}s"
        self._timestamps: list[float] = []
        self._lock = asyncio.Lock()

    async def acquire(self) -> float:
        """Block until a call slot is available. Returns wait time in seconds."""
        wait_time = 0.0
        while True:
            async with self._lock:
                now = time.monotonic()
                cutoff = now - self.period
                self._timestamps = [t for t in self._timestamps if t > cutoff]

                if len(self._timestamps) < self.max_calls:
                    self._timestamps.append(now)
                    return wait_time

                if self._timestamps:
                    next_slot = self._timestamps[0] + self.period
                    wait_time = next_slot - now
                else:
                    wait_time = self.period / self.max_calls

            if wait_time > 0:
                logger.debug(
                    "Rate limiter '%s' waiting %.2fs (filled %d/%d slots)",
                    self.name, wait_time, len(self._timestamps), self.max_calls,
                )
                await asyncio.sleep(min(wait_time, 0.5))

    async def __aenter__(self) -> "AsyncRateLimiter":
        await self.acquire()
        return self

    async def __aexit__(self, *exc_info) -> None:
        pass

    @property
    def remaining(self) -> int:
        now = time.monotonic()
        active = sum(1 for t in self._timestamps if now - t < self.period)
        return max(0, self.max_calls - active)


# ---------------------------------------------------------------------------
# Pre-configured limiters for known OSINT APIs
# ---------------------------------------------------------------------------

# NVD API rate limits:
# - Without API key: 5 requests per 30 seconds (official: 5 req/30s window)
# - With API key:    50 requests per 30 seconds
# We default to the unauthenticated limit (safe default).
NVD_LIMITER = AsyncRateLimiter(max_calls=5, period=30.0, name="NVD API")
