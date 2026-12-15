"""Optional browser TLS impersonation via ``curl_cffi``.

Some sites sit behind DataDome / Cloudflare TLS-fingerprint checks that reject
plain Python HTTP clients regardless of headers. When the optional
``curl_cffi`` package is installed (it is pulled in by the ``user-scanner``
extra), modules can use this helper to send browser-impersonating requests with
a persistent cookie session. Without it, modules fall back to httpx or return
``unknown``.
"""

from __future__ import annotations

import asyncio
import threading
from typing import Any
from urllib.parse import urlparse

try:  # optional dependency
    from curl_cffi import requests as _cffi_requests
except Exception:  # pragma: no cover - depends on optional package
    _cffi_requests = None


class ImpersonationUnavailable(RuntimeError):
    """Raised when curl_cffi is not installed or impersonation is disabled."""


_config: dict[str, Any] = {"proxy": None, "timeout": 15.0, "impersonate": "chrome", "insecure": False}
_sessions: dict[tuple[str, str, bool, str], Any] = {}
_locks: dict[tuple[str, str, bool, str], threading.Lock] = {}
_registry_lock = threading.Lock()


def available() -> bool:
    return _cffi_requests is not None


def configure(
    *,
    proxy: str | None = None,
    timeout: float | None = None,
    impersonate: str | None = None,
    insecure: bool | None = None,
) -> None:
    """Set proxy/timeout used by impersonated requests for this process."""

    if proxy is not None:
        _config["proxy"] = proxy or None
    if timeout is not None:
        _config["timeout"] = max(1.0, float(timeout))
    if impersonate:
        _config["impersonate"] = str(impersonate)
    if insecure is not None:
        _config["insecure"] = bool(insecure)


def _get_session(url: str):
    if _cffi_requests is None:
        raise ImpersonationUnavailable("curl_cffi is not installed")
    host = (urlparse(url).hostname or "").lower()
    key = (
        str(_config["impersonate"]),
        str(_config["proxy"] or ""),
        bool(_config["insecure"]),
        host,
    )
    with _registry_lock:
        session = _sessions.get(key)
        if session is None:
            kwargs: dict[str, Any] = {"impersonate": key[0]}
            if _config["proxy"]:
                kwargs["proxy"] = _config["proxy"]
            if _config["insecure"]:
                kwargs["verify"] = False
            session = _cffi_requests.Session(**kwargs)
            _sessions[key] = session
            _locks[key] = threading.Lock()
        return session, _locks[key]


def _sync_request(method: str, url: str, **kwargs: Any) -> Any:
    session, lock = _get_session(url)
    kwargs.setdefault("timeout", _config["timeout"])
    allow_redirects = kwargs.pop("follow_redirects", None)
    if allow_redirects is not None:
        kwargs["allow_redirects"] = allow_redirects
    if _config["proxy"] and "proxy" not in kwargs and "proxies" not in kwargs:
        kwargs["proxy"] = _config["proxy"]
    with lock:
        return session.request(method.upper(), url, **kwargs)


async def impersonate_request_async(method: str, url: str, **kwargs: Any) -> Any:
    """Run a curl_cffi request in a worker thread and return its response."""

    if _cffi_requests is None:
        raise ImpersonationUnavailable("curl_cffi is not installed")
    return await asyncio.to_thread(_sync_request, method, url, **kwargs)
