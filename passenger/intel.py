"""Optional enrichment: Gravatar profile, breach exposure (HIBP), DNS facts."""

from __future__ import annotations

import asyncio
from typing import Any
from urllib.parse import quote

import httpx

from .preflight import normalize_email, preflight
from .utils import NEUTRAL_UA, md5


async def _gravatar_profile(client: httpx.AsyncClient, email: str) -> dict[str, Any]:
    out: dict[str, Any] = {"exists": None, "error": None}
    hashed = md5(email)
    try:
        r = await client.get(
            f"https://en.gravatar.com/{hashed}.json",
            headers={"Accept": "application/json"},
            timeout=8.0,
        )
    except Exception as exc:
        out["error"] = type(exc).__name__
        return out
    if r.status_code == 404:
        out["exists"] = False
        return out
    if r.status_code != 200:
        out["error"] = f"HTTP {r.status_code}"
        return out
    data = None
    try:
        data = r.json()
    except Exception:
        out["error"] = "invalid JSON"
        return out
    entries = data.get("entry") if isinstance(data, dict) else None
    if not isinstance(entries, list) or not entries:
        out["error"] = "empty profile"
        return out
    entry = entries[0] if isinstance(entries[0], dict) else {}
    out.update(
        {
            "exists": True,
            "display_name": entry.get("displayName"),
            "username": entry.get("preferredUsername"),
            "profile_url": entry.get("profileUrl"),
            "avatar": entry.get("thumbnailUrl"),
            "location": entry.get("currentLocation"),
            "about": entry.get("aboutMe"),
        }
    )
    return out


async def _hibp_breaches(client: httpx.AsyncClient, email: str, api_key: str) -> dict[str, Any]:
    out: dict[str, Any] = {"checked": True, "count": 0, "breaches": [], "error": None}
    url = f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email, safe='')}"
    try:
        r = await client.get(
            url,
            params={"truncateResponse": "false"},
            headers={
                "hibp-api-key": api_key,
                "User-Agent": NEUTRAL_UA,
                "Accept": "application/json",
            },
            timeout=15.0,
        )
    except Exception as exc:
        out["error"] = type(exc).__name__
        return out
    if r.status_code == 404:
        return out
    if r.status_code == 200:
        try:
            breaches = r.json()
        except Exception:
            out["error"] = "invalid JSON"
            return out
        if not isinstance(breaches, list):
            out["error"] = "unexpected payload"
            return out
        simplified = []
        for breach in breaches:
            if not isinstance(breach, dict):
                continue
            simplified.append(
                {
                    "name": breach.get("Name"),
                    "title": breach.get("Title"),
                    "date": breach.get("BreachDate"),
                    "accounts": breach.get("PwnCount"),
                    "verified": breach.get("IsVerified"),
                    "sensitive": breach.get("IsSensitive"),
                    "data_classes": breach.get("DataClasses", []),
                }
            )
        simplified.sort(key=lambda b: str(b.get("date") or ""), reverse=True)
        out["breaches"] = simplified
        out["count"] = len(simplified)
        return out
    if r.status_code == 401:
        out["error"] = "invalid HIBP API key"
    elif r.status_code == 429:
        out["error"] = "HIBP rate limit reached (Retry-After: %s)" % r.headers.get("retry-after", "?")
    else:
        out["error"] = f"HTTP {r.status_code}"
    return out


async def gather_intel(
    email: str,
    *,
    check_mx: bool = True,
    hibp_key: str | None = None,
    timeout: float = 10.0,
    proxy: str | None = None,
    insecure: bool = False,
) -> dict[str, Any]:
    """Collect preflight facts + Gravatar profile + optional HIBP results."""

    clean = normalize_email(email)
    info = await preflight(clean, check_mx=check_mx, proxy=proxy, insecure=insecure, timeout=timeout)
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(timeout),
        headers={"User-Agent": NEUTRAL_UA, "Accept-Language": "en-US,en;q=0.9"},
        proxy=proxy,
        verify=not insecure,
    ) as client:
        tasks = [_gravatar_profile(client, clean)]
        if hibp_key:
            tasks.append(_hibp_breaches(client, clean, hibp_key))
        results = await asyncio.gather(*tasks, return_exceptions=True)
    gravatar = results[0]
    info["gravatar"] = gravatar if isinstance(gravatar, dict) else {"exists": None, "error": "lookup failed"}
    if hibp_key and len(results) > 1:
        hibp = results[1]
        info["breaches"] = hibp if isinstance(hibp, dict) else {"checked": True, "error": "lookup failed"}
    return info
