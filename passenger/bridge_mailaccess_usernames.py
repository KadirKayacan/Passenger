"""Username probes from MailAccess' validated username-url catalogue (MIT).

The bundled ``data/mailaccess_username_sites.json`` holds validated,
non-``alwaysHit`` entries from MailAccess. Entries whose domain is already
covered by the ``user-scanner`` username pack are skipped when both packs are
loaded, so the two catalogues complement each other.
"""

from __future__ import annotations

import html as html_lib
import json
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlparse

try:
    import httpx
except Exception:  # pragma: no cover
    httpx = None  # type: ignore[assignment]

from .models import SiteSpec

_DATA_PATH = Path(__file__).with_name("data") / "mailaccess_username_sites.json"
_CACHE: list["MailAccessUsernameEntry"] | None = None
_UA = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36"
)

_CATEGORY_MAP = {
    "coding": "development",
    "dev": "development",
    "tech": "development",
    "social": "social",
    "mastodon": "social",
    "discussion": "forum",
    "forum": "forum",
    "community": "community",
    "gaming": "gaming",
    "streaming": "entertainment",
    "anime": "entertainment",
    "video": "entertainment",
    "music": "music",
    "education": "learning",
    "learning": "learning",
    "business": "business",
    "finance": "finance",
    "shopping": "shopping",
    "dating": "dating",
    "news": "news",
    "blog": "media",
    "art": "creator",
    "photo": "creator",
    "design": "creator",
    "creator": "creator",
    "other": "other",
    "wiki": "other",
    "apps": "other",
    "hobby": "other",
    "auto": "other",
    "adult": "adult",
    "porn": "adult",
    "nsfw": "adult",
}

_BLOCK_MARKERS = (
    "just a moment...",
    "cf-chl",
    "attention required! | cloudflare",
    "request unsuccessful. incapsula",
    "captcha-delivery.com",
    "px-captcha",
    "ddos-guard",
    "enable javascript and cookies to continue",
)

_probe_config: dict[str, Any] = {"proxy": None, "timeout": 10.0}
_thread_local = threading.local()


def configure_mailaccess_usernames(
    *, proxy: str | None = None, timeout: float | None = None
) -> None:
    if proxy is not None:
        _probe_config["proxy"] = proxy or None
    if timeout is not None:
        _probe_config["timeout"] = max(1.0, float(timeout))


def _thread_client():
    if httpx is None:
        raise RuntimeError("httpx is unavailable")
    client = getattr(_thread_local, "client", None)
    key = (_probe_config.get("proxy"), _probe_config.get("timeout"))
    if client is None or getattr(_thread_local, "key", None) != key:
        try:
            if client is not None:
                client.close()
        except Exception:
            pass
        client = httpx.Client(
            timeout=httpx.Timeout(float(_probe_config.get("timeout") or 10.0)),
            proxy=_probe_config.get("proxy"),
            headers={"User-Agent": _UA, "Accept-Language": "en-US,en;q=0.9"},
            follow_redirects=False,
        )
        _thread_local.client = client
        _thread_local.key = key
    return client


class _ProbeStatus:
    __slots__ = ("name",)

    def __init__(self, name: str) -> None:
        self.name = name


class ProbeResult:
    """Minimal result object compatible with :func:`scan_usernames`."""

    def __init__(
        self,
        status: str,
        reason: str | None = None,
        *,
        extra: dict[str, Any] | None = None,
        media: dict[str, Any] | None = None,
        url: str | None = None,
    ) -> None:
        self.status = _ProbeStatus(status)
        self.reason = reason
        self.extra = extra or {}
        self.media = media or {}
        self.url = url

    def get_reason(self) -> str:
        return self.reason or ""


@dataclass(slots=True)
class MailAccessUsernameEntry:
    spec: SiteSpec
    site: dict[str, Any]
    is_async: bool = False

    def validate(self, username: str) -> ProbeResult:
        return probe_site(self.site, username)


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple, set)):
        return [str(v) for v in value if v is not None and str(v) != ""]
    return []


def _json_path(data: Any, path: str) -> Any:
    missing = object()
    node = data
    for part in str(path).split(".") if path else []:
        if isinstance(node, dict):
            if part not in node:
                return missing
            node = node[part]
        elif isinstance(node, list) and part.lstrip("-").isdigit():
            try:
                node = node[int(part)]
            except (IndexError, ValueError):
                return missing
        else:
            return missing
    return node


def _json_condition(data: Any, cond: dict[str, Any]) -> bool:
    missing = object()
    value = _json_path(data, str(cond.get("path") or ""))
    if "equals" in cond:
        return value is not missing and value == cond["equals"]
    if "contains" in cond:
        return value is not missing and str(cond["contains"]) in str(value)
    if "nonEmpty" in cond:
        filled = value is not missing and value not in (None, "", [], {})
        return filled is bool(cond["nonEmpty"])
    if "exists" in cond:
        return (value is not missing and value is not None) is bool(cond["exists"])
    return value is not missing and value is not None


def _conditions(raw: Any) -> list[dict[str, Any]]:
    if isinstance(raw, dict):
        return [raw]
    if isinstance(raw, list):
        return [c for c in raw if isinstance(c, dict)]
    return []


def _is_blocked(body: str) -> bool:
    low = (body or "")[:5000].lower()
    return any(marker in low for marker in _BLOCK_MARKERS)


def _detect_json(site: dict[str, Any], raw_body: str, status: int) -> str:
    found_status = site.get("foundStatus")
    missing_status = site.get("missingStatus")
    try:
        data = json.loads(raw_body) if raw_body and raw_body.strip() else None
    except Exception:
        data = None
    if data is not None:
        found = _conditions(site.get("jsonFound"))
        if found and all(_json_condition(data, c) for c in found) and (
            not found_status or status in found_status
        ):
            return "hit"
        if any(_json_condition(data, c) for c in _conditions(site.get("jsonMissing"))):
            return "miss"
    if missing_status and status in missing_status:
        return "miss"
    return "inconclusive"


def _domains_match(left: str, right: str) -> bool:
    a = urlparse(left).netloc.lower().removeprefix("www.")
    b = urlparse(right).netloc.lower().removeprefix("www.")
    return bool(a and b and a == b)


def _non_discriminating_url(url: str, username: str) -> bool:
    try:
        parsed = urlparse(url)
    except Exception:
        return False
    path = (parsed.path or "").strip("/").lower()
    if not path:
        return True
    token = (username or "").strip().lower()
    if token and token in path:
        return False
    if "/search" in path or path.split("/")[-1] in ("login", "signin", "404"):
        return True
    return False


def classify_response(site: dict[str, Any], response: Any, body: str, final_url: str) -> str:
    """Return ``hit``, ``miss`` or ``inconclusive`` for one probe response."""

    raw_body = body or ""
    text = html_lib.unescape(raw_body)
    status = int(response.status_code)

    if "e_code" in site and "m_code" in site:
        e_string = str(site.get("e_string") or "")
        m_string = str(site.get("m_string") or "")
        e_present = status == site.get("e_code") and (not e_string or e_string in text)
        m_present = status == site.get("m_code") and (not m_string or m_string in text)
        if e_present and m_present and e_string and e_string in m_string and e_string != m_string:
            return "miss"
        if e_present:
            return "hit"
        if m_present:
            return "miss"
        return "inconclusive"

    if status in (401, 403, 406, 429, 451) or 500 <= status <= 599:
        return "inconclusive"
    if text and _is_blocked(text):
        return "inconclusive"

    check_type = str(site.get("checkType") or "status_code")
    if check_type != "json" and site.get("missingStatus") and status in site["missingStatus"]:
        return "miss"
    if check_type in ("message", "tags") and status in (404, 410):
        return "miss"

    if check_type == "json":
        return _detect_json(site, raw_body, status)

    if check_type == "status_code":
        if status == 200:
            for marker in _as_list(site.get("absenceStrs")):
                if marker in text:
                    return "miss"
            try:
                min_bytes = int(site.get("min_response_bytes", 500))
            except (TypeError, ValueError):
                min_bytes = 500
            if len(text) < min_bytes:
                return "inconclusive"
            return "hit"
        if status == 404:
            return "miss"
        if status == 403 and site.get("ignore403"):
            return "inconclusive"
        if status in (429, 503, 599):
            return "inconclusive"
        return "miss"

    if check_type in ("message", "tags"):
        if not text.strip():
            return "inconclusive"
        presence = _as_list(site.get("presenseStrs"))
        absence = _as_list(site.get("absenceStrs"))
        if site.get("messageStrict"):
            if presence and all(marker in text for marker in presence):
                return "hit"
            if any(marker in text for marker in absence):
                return "miss"
            return "inconclusive"
        for marker in absence:
            if marker in text:
                return "miss"
        if presence:
            return "hit" if all(marker in text for marker in presence) else "miss"
        if absence:
            return "hit"
        return "miss"

    if check_type == "response_url":
        error_url = str(site.get("errorUrl") or "")
        if error_url and error_url in final_url:
            return "miss"
        main_url = str(site.get("urlMain") or "")
        try:
            parsed = urlparse(final_url)
            path = parsed.path or ""
        except Exception:
            path = ""
        if main_url and _domains_match(main_url, final_url) and path in ("", "/", "/404"):
            return "miss"
        if status in (404, 410):
            return "miss"
        if status in (429, 503):
            return "inconclusive"
        return "hit"

    return "miss"


def probe_site(site: dict[str, Any], username: str, *, client: Any = None) -> ProbeResult:
    """Run one MailAccess username-site probe and return a ProbeResult."""

    pattern = site.get("regexCheck")
    if pattern:
        try:
            if re.search(str(pattern), username) is None:
                return ProbeResult("SKIPPED", "username does not match site regex")
        except re.error:
            pass

    uri = str(site.get("uri_check") or "")
    if not uri:
        return ProbeResult("ERROR", "missing uri_check")
    url = uri.replace("{username}", quote(username, safe="._-~"))
    method = str(site.get("requestMethod") or "GET").upper()
    check_type = str(site.get("checkType") or "status_code")
    follow = check_type == "response_url"
    headers = {k: str(v) for k, v in (site.get("headers") or {}).items()}
    headers.setdefault("User-Agent", _UA)
    headers.setdefault("Accept-Language", "en-US,en;q=0.9")
    kwargs: dict[str, Any] = {
        "headers": headers,
        "follow_redirects": follow,
    }
    payload = site.get("requestPayload")
    if payload not in (None, "", {}, []):
        content_type = headers.get("Content-Type", headers.get("content-type", "")).lower()
        if isinstance(payload, str):
            kwargs["content"] = payload.replace("{username}", username)
        elif isinstance(payload, dict):
            if "json" in content_type or check_type == "json":
                kwargs["json"] = payload
            else:
                kwargs["data"] = {k: str(v).replace("{username}", username) for k, v in payload.items()}
        elif isinstance(payload, list):
            kwargs["json"] = payload

    try:
        own_client = client is None
        if own_client:
            client = _thread_client()
        response = client.request(method, url, **kwargs)
        body = response.text or ""
        final_url = str(response.url)
    except Exception as exc:  # network / TLS / timeout
        return ProbeResult("ERROR", f"{type(exc).__name__}: {exc}"[:160])

    status = response.status_code
    if status == 429:
        return ProbeResult("ERROR", "rate limited (HTTP 429)")
    if 500 <= status <= 599:
        return ProbeResult("ERROR", f"server error (HTTP {status})")
    if _is_blocked(body):
        return ProbeResult("ERROR", "blocked by WAF/challenge")

    verdict = classify_response(site, response, body, final_url)
    if verdict == "hit":
        if _non_discriminating_url(final_url, username):
            return ProbeResult("ERROR", "non-discriminating URL (generic page)")
        return ProbeResult(
            "TAKEN",
            extra={"source": site.get("source_label") or "mailaccess", "check_type": check_type},
            url=final_url,
        )
    if verdict == "miss":
        return ProbeResult("AVAILABLE")
    return ProbeResult("ERROR", f"inconclusive (HTTP {status})")


def load_mailaccess_username_entries(
    *, exclude_domains: set[str] | None = None, include_adult: bool = True
) -> list[MailAccessUsernameEntry]:
    global _CACHE
    if _CACHE is None:
        entries: list[MailAccessUsernameEntry] = []
        if _DATA_PATH.exists():
            try:
                payload = json.loads(_DATA_PATH.read_text(encoding="utf-8"))
                definitions = payload.get("sites", []) if isinstance(payload, dict) else []
            except Exception:
                definitions = []
            seen_ids: set[str] = set()
            for site in definitions:
                if not isinstance(site, dict):
                    continue
                site_id = str(site.get("id") or "").strip()
                domain = str(site.get("domain") or "").strip().lower().removeprefix("www.")
                if not site_id or not domain or site_id in seen_ids:
                    continue
                seen_ids.add(site_id)
                category = _CATEGORY_MAP.get(str(site.get("category") or "other").lower(), "other")
                spec = SiteSpec(
                    name=f"ma_{site_id}",
                    domain=domain,
                    category=category,
                    method="username_url",
                    description="Username probe from the MailAccess validated catalogue.",
                    source="mailaccess-username",
                    adult=category == "adult",
                    tags=("username", "mailaccess"),
                    base_confidence=0.68,
                )
                entries.append(MailAccessUsernameEntry(spec=spec, site=site))
        _CACHE = entries
    excluded = {d.lower().removeprefix("www.") for d in (exclude_domains or set())}
    result: list[MailAccessUsernameEntry] = []
    seen_domains: set[str] = set()
    for entry in _CACHE:
        if entry.spec.domain in excluded or entry.spec.domain in seen_domains:
            continue
        if entry.spec.adult and not include_adult:
            continue
        seen_domains.add(entry.spec.domain)
        result.append(entry)
    return result
