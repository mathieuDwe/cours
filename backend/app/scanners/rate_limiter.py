"""
Async rate limiter with sliding window for external API calls.
Used to prevent blacklisting by ip-api.com (45 req/min), AbuseIPDB (1000 req/day),
and NVD API (5 req/30s without API key).
"""
import asyncio
import logging
import time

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


# ---------------------------------------------------------------------------
# Pre-configured limiters for OSINT APIs used by the app
# ---------------------------------------------------------------------------

# ip-api.com free tier: 45 requests per minute
IP_API_LIMITER = AsyncRateLimiter(max_calls=45, period=60.0, name="ip-api.com")

# AbuseIPDB free tier: 1000 requests per day (~1 req/86s avg)
# Conservative 1 req/sec to stay under daily cap
ABUSEIPDB_LIMITER = AsyncRateLimiter(max_calls=1, period=1.0, name="AbuseIPDB")

# NVD API: 5 requests per 30 seconds without API key
NVD_LIMITER = AsyncRateLimiter(max_calls=5, period=30.0, name="NVD API")
