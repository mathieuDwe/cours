"""
Async rate limiter with sliding window for external API calls.
Used to prevent blacklisting by ip-api.com (45 req/min), AbuseIPDB (1000 req/day),
and other rate-limited external services.
"""
import asyncio
import logging
import time
from typing import Optional

logger = logging.getLogger(__name__)


class AsyncRateLimiter:
    """
    Sliding-window async rate limiter.

    Usage:
        limiter = AsyncRateLimiter(max_calls=45, period=60)  # 45 req/min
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
        """
        Block until a call slot is available.
        Returns the wait time in seconds (0 if no wait).
        """
        wait_time = 0.0
        while True:
            async with self._lock:
                now = time.monotonic()
                cutoff = now - self.period
                # Purge expired timestamps
                self._timestamps = [t for t in self._timestamps if t > cutoff]

                if len(self._timestamps) < self.max_calls:
                    self._timestamps.append(now)
                    return wait_time

                # Calculate how long until the next slot opens
                if self._timestamps:
                    next_slot = self._timestamps[0] + self.period
                    wait_time = next_slot - now
                else:
                    wait_time = self.period / self.max_calls

            # Wait outside the lock so other coroutines can check
            if wait_time > 0:
                logger.debug(
                    "Rate limiter '%s' waiting %.2fs (filled %d/%d slots)",
                    self.name, wait_time, len(self._timestamps), self.max_calls,
                )
                await asyncio.sleep(min(wait_time, 0.5))  # wake periodically

    async def __aenter__(self) -> "AsyncRateLimiter":
        await self.acquire()
        return self

    async def __aexit__(self, *exc_info) -> None:
        pass

    @property
    def remaining(self) -> int:
        """Approximate remaining calls in current window (not lock-safe)."""
        now = time.monotonic()
        active = sum(1 for t in self._timestamps if now - t < self.period)
        return max(0, self.max_calls - active)


# ---------------------------------------------------------------------------
# Pre-configured limiters for known OSINT APIs
# ---------------------------------------------------------------------------

# ip-api.com free tier: 45 requests per minute
IP_API_LIMITER = AsyncRateLimiter(max_calls=45, period=60.0, name="ip-api.com")

# AbuseIPDB free tier: 1000 requests per day (~1 req/86s avg)
# We use a conservative 1 req/sec to stay well under the daily cap
ABUSEIPDB_LIMITER = AsyncRateLimiter(max_calls=1, period=1.0, name="AbuseIPDB")
