"""
Middleware de sécurité : rate limiting, security headers, logging.
"""

import time
from collections import defaultdict
from datetime import datetime, timezone

from fastapi import FastAPI, Request, Response
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.types import ASGIApp


class RateLimiter:
    """Sliding window rate limiter par IP et par route."""

    def __init__(self, max_requests: int = 60, window_seconds: int = 60):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: dict[str, list[float]] = defaultdict(list)

    def is_allowed(self, key: str) -> bool:
        now = time.time()
        window_start = now - self.window_seconds
        timestamps = self._buckets[key]
        while timestamps and timestamps[0] < window_start:
            timestamps.pop(0)
        if len(timestamps) >= self.max_requests:
            return False
        timestamps.append(now)
        return True


# Sensitive endpoints with stricter rate limits
SENSITIVE_ENDPOINTS = {
    "/api/scan/": (20, 60),
    "/api/bruteforce/": (5, 60),
    "/api/sqlmap/": (10, 60),
    "/api/vulns/": (30, 60),
}

DEFAULT_RATE_LIMIT = (100, 60)


class SecurityMiddleware(BaseHTTPMiddleware):
    """Middleware principal de sécurité : rate limiting + security headers."""

    def __init__(self, app: ASGIApp):
        super().__init__(app)
        self._rate_limiters: dict[str, RateLimiter] = {}
        for prefix, (max_req, window) in SENSITIVE_ENDPOINTS.items():
            self._rate_limiters[prefix] = RateLimiter(max_req, window)
        self._default_limiter = RateLimiter(*DEFAULT_RATE_LIMIT)

    def _get_limiter(self, path: str) -> RateLimiter:
        for prefix, limiter in self._rate_limiters.items():
            if path.startswith(prefix):
                return limiter
        return self._default_limiter

    async def dispatch(self, request: Request, call_next):
        client_ip = request.client.host if request.client else "unknown"
        path = request.url.path

        # Rate limiting
        limiter = self._get_limiter(path)
        rate_key = f"{client_ip}:{path}"
        if not limiter.is_allowed(rate_key):
            return Response(
                content='{"detail":"Too Many Requests"}',
                status_code=429,
                media_type="application/json",
                headers={
                    "Retry-After": str(limiter.window_seconds),
                    "X-RateLimit-Limit": str(limiter.max_requests),
                },
            )

        response = await call_next(request)

        # Security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'; "
            "style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data:; "
            "connect-src 'self'; "
            "form-action 'self';"
        )
        response.headers["Cache-Control"] = "no-store, max-age=0"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = (
            "camera=(), microphone=(), geolocation=(), interest-cohort=()"
        )

        return response
