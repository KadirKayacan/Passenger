"""HTTP client construction with politeness controls."""

from __future__ import annotations

import asyncio
import importlib.util
import random
import time

import httpx

from .utils import UA_POOL


class HostSemaphores:
    """Limit concurrent in-flight requests per hostname."""

    def __init__(self, per_host: int = 1) -> None:
        self.per_host = max(1, int(per_host))
        self._semaphores: dict[str, asyncio.Semaphore] = {}

    def for_host(self, host: str) -> asyncio.Semaphore:
        sem = self._semaphores.get(host)
        if sem is None:
            sem = asyncio.Semaphore(self.per_host)
            self._semaphores[host] = sem
        return sem


class HostRateLimiter:
    """Minimum interval between requests to the same host (with jitter)."""

    def __init__(self, min_interval: float = 0.0, jitter: float = 0.0) -> None:
        self.min_interval = max(0.0, float(min_interval))
        self.jitter = max(0.0, float(jitter))
        self._locks: dict[str, asyncio.Lock] = {}
        self._next_allowed: dict[str, float] = {}

    async def wait(self, host: str) -> None:
        if self.min_interval <= 0 and self.jitter <= 0:
            return
        lock = self._locks.get(host)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[host] = lock
        async with lock:
            now = time.monotonic()
            wait_for = self._next_allowed.get(host, 0.0) - now
            if wait_for > 0:
                await asyncio.sleep(wait_for)
            delay = self.min_interval + (random.uniform(0, self.jitter) if self.jitter else 0.0)
            self._next_allowed[host] = time.monotonic() + delay


class PoliteTransport(httpx.AsyncBaseTransport):
    """Wrap any async transport with per-host concurrency + rate limits."""

    def __init__(
        self,
        inner: httpx.AsyncBaseTransport,
        *,
        semaphores: HostSemaphores,
        limiter: HostRateLimiter,
    ) -> None:
        self.inner = inner
        self.semaphores = semaphores
        self.limiter = limiter

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host or ""
        async with self.semaphores.for_host(host):
            await self.limiter.wait(host)
            return await self.inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self.inner.aclose()


def build_transport(
    *,
    proxy: str | None = None,
    verify_tls: bool = True,
    http2: bool = True,
    semaphores: HostSemaphores,
    limiter: HostRateLimiter,
) -> httpx.AsyncBaseTransport:
    http2_enabled = bool(http2)
    if http2_enabled and importlib.util.find_spec("h2") is None:
        http2_enabled = False
    transport = httpx.AsyncHTTPTransport(
        verify=verify_tls,
        http2=http2_enabled,
        retries=0,
        proxy=proxy,
        limits=httpx.Limits(max_connections=None, max_keepalive_connections=20),
    )
    return PoliteTransport(transport, semaphores=semaphores, limiter=limiter)


def build_client(
    *,
    timeout: float = 10.0,
    proxy: str | None = None,
    user_agent: str | None = None,
    verify_tls: bool = True,
    http2: bool = True,
    host_delay: float = 0.15,
    host_jitter: float = 0.15,
    per_host: int = 1,
    transport: httpx.AsyncBaseTransport | None = None,
    follow_redirects: bool = False,
    semaphores: HostSemaphores | None = None,
    limiter: HostRateLimiter | None = None,
) -> httpx.AsyncClient:
    """Create the shared async client used for a scan."""

    headers = {
        "User-Agent": user_agent or random.choice(UA_POOL),
        "Accept-Language": "en-US,en;q=0.9",
        "Accept": "*/*",
    }
    if transport is None:
        semaphores = semaphores or HostSemaphores(per_host)
        limiter = limiter or HostRateLimiter(host_delay, host_jitter)
        transport = build_transport(
            proxy=proxy,
            verify_tls=verify_tls,
            http2=http2,
            semaphores=semaphores,
            limiter=limiter,
        )
    return httpx.AsyncClient(
        transport=transport,
        timeout=httpx.Timeout(timeout),
        headers=headers,
        follow_redirects=follow_redirects,
    )
