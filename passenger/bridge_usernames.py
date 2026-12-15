"""Username probe engine for bundled MailAccess/Maigret catalogues and user-scanner.

Username probes are an *indirect* pivot: they check whether a handle derived
from the e-mail local part exists on a platform. A hit does not prove the
account belongs to the e-mail owner, so hits are labelled ``source=username``
with a lower confidence and are kept separate from e-mail-based findings.
"""

from __future__ import annotations

import asyncio
import importlib
import importlib.util
import inspect
import pkgutil
import re
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlparse

from .bridge_maigret_usernames import load_maigret_username_entries
from .bridge_mailaccess_usernames import (
    configure_mailaccess_usernames,
    load_mailaccess_username_entries,
)
from .bridge_userscanner import configure_userscanner, userscanner_available
from .models import CheckResult, SiteSpec, Status
from .preflight import canonical_email

_CATEGORY_MAP = {
    "community": "community",
    "dev": "development",
    "social": "social",
    "learning": "learning",
    "gaming": "gaming",
    "finance": "finance",
    "music": "music",
    "other": "other",
    "shopping": "shopping",
    "creator": "creator",
    "adult": "adult",
    "dating": "dating",
    "donation": "finance",
    "political": "news",
    "email": "identity",
}

_DOMAIN_OVERRIDES = {
    "github": "github.com",
    "instagram": "instagram.com",
    "twitter": "x.com",
    "x": "x.com",
    "reddit": "reddit.com",
    "tiktok": "tiktok.com",
    "telegram": "t.me",
    "pinterest": "pinterest.com",
    "youtube": "youtube.com",
    "twitch": "twitch.tv",
    "steam": "steamcommunity.com",
}

_SHOW_URL_RE = re.compile(
    r'(?:show_url|SHOW_URL)\s*=\s*(?:f|rf)?["\'](?:https?:)?//([^/"\'{}\s]+)'
)
_URL_RE = re.compile(r'https?://([^/"\'{}\s]+)')


@dataclass(slots=True)
class UsernameEntry:
    spec: SiteSpec
    validate: Callable[[str], Any]
    is_async: bool


_entries_cache: list[UsernameEntry] | None = None


def username_scanner_available() -> bool:
    # Bundled MailAccess and Maigret username catalogues always ship with the
    # package; user-scanner adds another optional layer when installed.
    if userscanner_available():
        try:
            if importlib.util.find_spec("user_scanner.user_scan") is not None:
                return True
        except Exception:
            pass
    return True


def _extract_domain(source: str, site_name: str) -> str:
    match = _SHOW_URL_RE.search(source)
    if match:
        host = match.group(1).lower().lstrip(".")
    else:
        url_match = _URL_RE.search(source)
        host = url_match.group(1).lower() if url_match else ""
    if host.startswith("www."):
        host = host[4:]
    if host and "." in host and not host.endswith("."):
        return host
    return _DOMAIN_OVERRIDES.get(site_name, f"{site_name.replace('_', '-')}.com")


def load_username_entries(*, include_adult: bool = True) -> list[UsernameEntry]:
    """Import and cache every active username module from user-scanner."""

    global _entries_cache
    if _entries_cache is None:
        entries: list[UsernameEntry] = []
        if username_scanner_available():
            try:
                from user_scanner import user_scan
            except Exception:
                user_scan = None  # type: ignore[assignment]
            if user_scan is not None:
                infos = sorted(
                    (
                        info
                        for info in pkgutil.walk_packages(
                            user_scan.__path__, f"{user_scan.__name__}."
                        )
                        if not info.ispkg
                    ),
                    key=lambda info: info.name,
                )
                seen: set[str] = set()
                for info in infos:
                    parts = info.name.split(".")
                    if len(parts) != 4:
                        continue
                    _, _, folder, site_name = parts
                    if site_name in seen:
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
                    try:
                        source = inspect.getsource(module)
                    except Exception:
                        source = ""
                    domain = _extract_domain(source, site_name)
                    doc = (inspect.getdoc(module) or inspect.getdoc(validate_fn) or "").strip().splitlines()
                    description = (
                        doc[0][:240]
                        if doc
                        else f"Username check from the user-scanner community pack ({folder})."
                    )
                    spec = SiteSpec(
                        name=site_name,
                        domain=domain,
                        category=category,
                        method="username_probe",
                        description=description,
                        source="username",
                        adult=category == "adult",
                        tags=("username",),
                        base_confidence=0.68,
                    )
                    entries.append(
                        UsernameEntry(
                            spec=spec,
                            validate=validate_fn,
                            is_async=inspect.iscoroutinefunction(validate_fn),
                        )
                    )
        existing_domains = {entry.spec.domain.lower() for entry in entries}
        try:
            entries.extend(
                load_mailaccess_username_entries(
                    exclude_domains=existing_domains, include_adult=True
                )
            )
        except Exception:
            pass
        existing_domains = {entry.spec.domain.lower() for entry in entries}
        try:
            entries.extend(
                load_maigret_username_entries(
                    exclude_domains=existing_domains, include_adult=True
                )
            )
        except Exception:
            pass
        _entries_cache = entries
    if include_adult:
        return list(_entries_cache)
    return [entry for entry in _entries_cache if not entry.spec.adult]


def filter_username_entries(
    entries: list[UsernameEntry],
    *,
    categories: set[str] | None = None,
    sites: set[str] | None = None,
    skip: set[str] | None = None,
    include_adult: bool = False,
) -> list[UsernameEntry]:
    categories = categories or set()
    sites = sites or set()
    skip = skip or set()
    allow_adult = include_adult or "adult" in categories
    selected: list[UsernameEntry] = []
    for entry in entries:
        spec = entry.spec
        if sites and spec.name not in sites:
            continue
        if spec.name in skip:
            continue
        if spec.adult and not allow_adult:
            continue
        if categories and spec.category not in categories:
            continue
        selected.append(entry)
    return selected


def derive_usernames(
    email: str,
    discovered_usernames: list[str] | tuple[str, ...] | None = None,
    *,
    limit: int = 3,
) -> list[str]:
    """Build candidate handles from the local part (and discovered handles)."""

    clean = email.strip().lower()
    local, _, _domain = clean.rpartition("@")
    canonical_local = canonical_email(clean).rpartition("@")[0]
    candidates: list[str] = []

    def add(value: Any) -> None:
        if not isinstance(value, str):
            return
        handle = value.strip().lstrip("@").lower()
        if not (2 <= len(handle) <= 30):
            return
        if not re.fullmatch(r"[a-z0-9._-]+", handle):
            return
        if handle not in candidates:
            candidates.append(handle)

    add(local)
    if "+" in local:
        add(local.split("+", 1)[0])
    add(canonical_local)
    for handle in discovered_usernames or []:
        add(handle)
    return candidates[: max(1, limit)]


def _classify_error(reason: str) -> str:
    low = (reason or "").lower()
    if any(k in low for k in ("429", "rate limit", "rate-limit", "too many request")):
        return "rate_limited"
    if any(k in low for k in ("403", "waf", "captcha", "bot", "challenge", "blocked", "cloudflare", "forbidden", "spam", "flagged")):
        return "blocked"
    if any(k in low for k in ("timed out", "timeout", "connection", "network", "dns", "resolve", "ssl", "proxy", "closed", "reset", "length must", "can only", "invalid")):
        return "invalid_or_network"
    return "module_error"


def _make_hit(entry: UsernameEntry, username: str, result: Any, elapsed_ms: int) -> CheckResult:
    spec = entry.spec
    fields = dict(getattr(result, "extra", None) or {})
    media = dict(getattr(result, "media", None) or {})
    detail_parts: list[str] = []
    for key, value in fields.items():
        if value in (None, "", False):
            continue
        detail_parts.append(f"{key}: {value}")
        if len(detail_parts) >= 8:
            break
    detail = "; ".join(detail_parts) or f"username @{username} exists"
    extra: dict[str, Any] = {"username": username}
    if fields:
        extra["fields"] = fields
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
    return CheckResult(
        site=spec.name,
        domain=spec.domain,
        category=spec.category,
        status=Status.REGISTERED,
        confidence=spec.base_confidence,
        method=spec.method,
        description=spec.description,
        detail=detail,
        evidence="userscanner:username:taken",
        profile_url=profile_url,
        extra=extra,
        source="username",
        adult=spec.adult,
        elapsed_ms=elapsed_ms,
    )


async def scan_usernames(
    usernames: list[str] | tuple[str, ...],
    entries: list[UsernameEntry] | None = None,
    *,
    concurrency: int = 32,
    timeout: float = 12.0,
    include_adult: bool = False,
    categories: set[str] | None = None,
    sites: set[str] | None = None,
    skip: set[str] | None = None,
    proxy: str | None = None,
    on_progress: Callable[[int, int, str], None] | None = None,
) -> dict[str, Any]:
    """Probe usernames across username entries and return hits + stats."""

    started = time.perf_counter()
    handles = [u.strip().lstrip("@").lower() for u in usernames if u and u.strip()]
    if not handles:
        return {
            "hits": [],
            "checked": 0,
            "sites": 0,
            "available": 0,
            "skipped": 0,
            "errors": {},
            "usernames": [],
            "duration_s": 0.0,
        }
    if entries is None:
        entries = load_username_entries(include_adult=include_adult)
        entries = filter_username_entries(
            entries,
            categories=categories,
            sites=sites,
            skip=skip,
            include_adult=include_adult,
        )
    configure_userscanner(proxy=proxy, timeout=timeout)
    configure_mailaccess_usernames(proxy=proxy, timeout=timeout)

    total = len(entries) * len(handles)
    sem = asyncio.Semaphore(max(1, int(concurrency)))
    loop = asyncio.get_running_loop()
    executor = ThreadPoolExecutor(max_workers=max(4, int(concurrency)), thread_name_prefix="passenger-user")
    hits: list[CheckResult] = []
    errors: dict[str, int] = {}
    stats = {"checked": 0, "available": 0, "skipped": 0}
    lock = asyncio.Lock()

    async def run_one(entry: UsernameEntry, username: str) -> None:
        async with sem:
            started_one = time.perf_counter()
            result: Any = None
            error_reason: str | None = None
            try:
                if entry.is_async:
                    result = await asyncio.wait_for(entry.validate(username), timeout=timeout)
                else:
                    result = await asyncio.wait_for(
                        loop.run_in_executor(executor, entry.validate, username),
                        timeout=timeout,
                    )
            except asyncio.TimeoutError:
                error_reason = "timeout"
            except Exception as exc:
                error_reason = f"exception:{type(exc).__name__}"
            elapsed_ms = int((time.perf_counter() - started_one) * 1000)

            status_obj = getattr(result, "status", None)
            status_name = getattr(status_obj, "name", None)
            if status_name is None and isinstance(status_obj, str):
                status_name = status_obj.upper()

            hit: CheckResult | None = None
            async with lock:
                stats["checked"] += 1
                if error_reason:
                    errors[error_reason] = errors.get(error_reason, 0) + 1
                elif status_name == "TAKEN":
                    try:
                        hit = _make_hit(entry, username, result, elapsed_ms)
                    except Exception as exc:
                        errors[f"format:{type(exc).__name__}"] = errors.get(f"format:{type(exc).__name__}", 0) + 1
                    if hit is not None:
                        hits.append(hit)
                elif status_name == "AVAILABLE":
                    stats["available"] += 1
                elif status_name == "SKIPPED":
                    stats["skipped"] += 1
                else:
                    try:
                        reason = result.get_reason() if hasattr(result, "get_reason") else ""
                    except Exception:
                        reason = ""
                    classification = _classify_error(str(reason or ""))
                    errors[classification] = errors.get(classification, 0) + 1
                if on_progress is not None:
                    try:
                        on_progress(stats["checked"], total, entry.spec.name)
                    except Exception:
                        pass

    try:
        await asyncio.gather(
            *(run_one(entry, handle) for handle in handles for entry in entries)
        )
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    hits.sort(key=lambda r: (r.category, r.site, str((r.extra or {}).get("username", ""))))
    return {
        "hits": hits,
        "checked": stats["checked"],
        "sites": len(entries),
        "available": stats["available"],
        "skipped": stats["skipped"],
        "errors": errors,
        "usernames": handles,
        "duration_s": time.perf_counter() - started,
    }
