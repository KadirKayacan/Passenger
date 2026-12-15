"""Optional bridge for the MIT-licensed ``user-scanner`` e-mail module pack.

If ``user-scanner`` is installed, its ~210 actively maintained e-mail modules
are imported and exposed as regular Passenger sites (``source="userscanner"``).
Native Passenger modules always take precedence for sites that exist in both.
Like every community pack, verdicts get a conservative confidence and can be
filtered out with ``--source native``.
"""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import pkgutil
import re
from typing import Any
from urllib.parse import urlparse

from .context import CheckContext
from .models import Outcome, SiteSpec
from .registry import SiteEntry

_CATEGORY_MAP = {
    "adult": "adult",
    "community": "community",
    "creator": "creator",
    "crm": "business",
    "dating": "dating",
    "dev": "development",
    "entertainment": "entertainment",
    "fitness": "fitness",
    "gaming": "gaming",
    "hosting": "hosting",
    "jobs": "jobs",
    "learning": "learning",
    "music": "music",
    "news": "news",
    "other": "other",
    "shopping": "shopping",
    "social": "social",
    "sports": "sports",
    "travel": "travel",
}

# Modules whose endpoint was verified to be a non-discriminating / wildcard
# oracle (would produce false positives) are deliberately excluded.
_LEGACY_BLOCKLIST = {"office365", "flickr"}

_DOMAIN_OVERRIDES = {
    "alza_at": "alza.at",
    "alza_cz": "alza.cz",
    "alza_de": "alza.de",
    "alza_hu": "alza.hu",
    "alza_sk": "alza.sk",
    "gravatar": "gravatar.com",
    "linga": "linga.com",
    "mastodon": "mastodon.social",
    "medal": "medal.tv",
    "memrise": "memrise.com",
    "ravelry": "ravelry.com",
    "trocvelo": "trocvelo.com",
}

_SHOW_URL_RE = re.compile(r'(?:show_url|SHOW_URL)\s*=\s*["\'](https?://[^"\']+)["\']')

_patched_proxy: str | None = None


def userscanner_available() -> bool:
    try:
        return importlib.util.find_spec("user_scanner") is not None
    except Exception:
        return False


def _install_proxy_patch(proxy: str) -> None:
    """Make user-scanner modules that build their own httpx clients use our proxy."""

    global _patched_proxy
    if _patched_proxy is not None:
        return
    try:
        import httpx

        original_async = httpx.AsyncClient.__init__
        original_sync = httpx.Client.__init__

        def patched_async(self, *args: Any, **kwargs: Any) -> None:
            if (
                "proxy" not in kwargs
                and "proxies" not in kwargs
                and kwargs.get("transport") is None
                and args == ()
            ):
                kwargs["proxy"] = proxy
            original_async(self, *args, **kwargs)

        def patched_sync(self, *args: Any, **kwargs: Any) -> None:
            if (
                "proxy" not in kwargs
                and "proxies" not in kwargs
                and kwargs.get("transport") is None
                and args == ()
            ):
                kwargs["proxy"] = proxy
            original_sync(self, *args, **kwargs)

        httpx.AsyncClient.__init__ = patched_async  # type: ignore[method-assign]
        httpx.Client.__init__ = patched_sync  # type: ignore[method-assign]
        _patched_proxy = proxy
    except Exception:
        pass


def configure_userscanner(proxy: str | None = None, timeout: float | None = None) -> None:
    """Propagate proxy / timeout settings to the optional module pack."""

    if not userscanner_available():
        return
    try:
        from user_scanner.core import helpers

        if proxy:
            helpers.set_proxy_manager(proxies=[proxy])
        if timeout:
            helpers.set_global_timeout(float(timeout))
    except Exception:
        pass
    if proxy:
        _install_proxy_patch(proxy)


def _extract_domain(source: str, site_name: str) -> str:
    match = _SHOW_URL_RE.search(source)
    if match:
        host = (urlparse(match.group(1)).hostname or "").lower()
        if host.startswith("www."):
            host = host[4:]
        if host:
            return host
    return _DOMAIN_OVERRIDES.get(site_name, f"{site_name.replace('_', '-')}.com")


def _classify_error(reason: str) -> str:
    low = (reason or "").lower()
    if any(k in low for k in ("429", "rate limit", "rate-limit", "too many request")):
        return "rate_limited"
    if any(
        k in low
        for k in (
            "403",
            "waf",
            "captcha",
            "bot",
            "challenge",
            "blocked",
            "cloudflare",
            "datadome",
            "access denied",
            "forbidden",
            "spam",
            "ip block",
            "flagged",
        )
    ):
        return "blocked"
    if any(
        k in low
        for k in (
            "timed out",
            "timeout",
            "connection",
            "network",
            "dns",
            "resolve",
            "ssl",
            "proxy",
            "remote end closed",
            "reset by peer",
        )
    ):
        return "network_error"
    return "module_error"


def _format_outcome(ctx: CheckContext, result: Any, site_name: str) -> Outcome:
    status_obj = getattr(result, "status", None)
    status_name = getattr(status_obj, "name", None)
    if status_name is None and isinstance(status_obj, str):
        status_name = status_obj.upper()
    try:
        reason = result.get_reason() if hasattr(result, "get_reason") else str(getattr(result, "reason", "") or "")
    except Exception:
        reason = ""
    reason = str(reason or "")

    if status_name == "SKIPPED":
        return ctx.unknown(
            f"skipped by community module: {reason or 'would notify the target'}",
            reason="unsupported",
            evidence="userscanner:skipped",
        )
    if status_name == "ERROR":
        classification = _classify_error(reason)
        detail = f"module error: {reason}" if reason else "module error"
        return ctx.unknown(detail[:220], reason=classification, evidence="userscanner:error")
    if status_name not in ("TAKEN", "AVAILABLE"):
        return ctx.unknown(
            "user-scanner module returned an unrecognised result",
            reason="module_error",
            evidence="userscanner:unknown",
        )

    extra_fields = dict(getattr(result, "extra", None) or {})
    media = dict(getattr(result, "media", None) or {})
    detail_parts: list[str] = []
    for key, value in extra_fields.items():
        if value in (None, "", False):
            continue
        detail_parts.append(f"{key}: {value}")
        if len(detail_parts) >= 8:
            break
    detail = "; ".join(detail_parts)

    extra: dict[str, Any] = {}
    if extra_fields:
        extra["fields"] = extra_fields
    if media:
        extra["media"] = media
    profile_url: str | None = None
    url = getattr(result, "url", None)
    if url:
        extra["url"] = str(url)
        try:
            parsed = urlparse(str(url))
            if parsed.path not in ("", "/"):
                profile_url = str(url)
        except Exception:
            pass

    if status_name == "TAKEN":
        return ctx.registered(
            detail or f"community module {site_name} reports the account exists",
            confidence=0.8,
            evidence="userscanner:taken",
            profile_url=profile_url,
            extra=extra or None,
        )
    return ctx.not_registered(
        detail or f"community module {site_name} reports the address is available",
        confidence=0.66,
        evidence="userscanner:available",
        extra=extra or None,
    )


def _make_check(validate_fn: Any, site_name: str):
    async def check(ctx: CheckContext) -> Outcome:
        try:
            result = await validate_fn(ctx.email)
        except Exception as exc:  # community modules should catch, but be safe
            return ctx.unknown(
                f"user-scanner module raised {type(exc).__name__}: {exc}"[:220],
                reason=_classify_error(str(exc)),
                evidence="userscanner:exception",
            )
        return _format_outcome(ctx, result, site_name)

    return check


def load_userscanner_entries(*, include_adult: bool = True) -> list[SiteEntry]:
    """Return SiteEntry objects for every active user-scanner e-mail module."""

    if not userscanner_available():
        return []
    try:
        from user_scanner import email_scan
    except Exception:
        return []

    infos = sorted(
        (
            info
            for info in pkgutil.walk_packages(email_scan.__path__, f"{email_scan.__name__}.")
            if not info.ispkg
        ),
        key=lambda info: info.name,
    )
    entries: list[SiteEntry] = []
    seen: set[str] = set()
    for info in infos:
        parts = info.name.split(".")
        if len(parts) != 4:
            continue
        _, _, folder, site_name = parts
        if site_name in seen or site_name in _LEGACY_BLOCKLIST:
            continue
        try:
            module = importlib.import_module(info.name)
        except Exception:
            continue
        validate_fn = getattr(module, f"validate_{site_name}", None)
        if not callable(validate_fn):
            candidates = [
                getattr(module, name)
                for name in dir(module)
                if name.startswith("validate_") and callable(getattr(module, name))
            ]
            if not candidates:
                continue
            validate_fn = candidates[0]
        seen.add(site_name)
        category = _CATEGORY_MAP.get(folder, "other")
        adult = category == "adult"
        if adult and not include_adult:
            continue
        try:
            source = inspect.getsource(module)
        except Exception:
            source = ""
        domain = _extract_domain(source, site_name)
        doc = (inspect.getdoc(module) or inspect.getdoc(validate_fn) or "").strip().splitlines()
        description = (
            doc[0][:240]
            if doc
            else f"E-mail check from the user-scanner community pack ({folder})."
        )
        spec = SiteSpec(
            name=site_name,
            domain=domain,
            category=category,
            method="community",
            description=description,
            source="userscanner",
            adult=adult,
            tags=("userscanner",),
            base_confidence=0.88,
        )
        entries.append(SiteEntry(spec=spec, check=_make_check(validate_fn, site_name)))
    return entries
