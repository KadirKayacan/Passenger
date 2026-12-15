"""Music service account checks."""

from __future__ import annotations

from ..context import CheckContext
from ..registry import site


@site(
    "spotify",
    "spotify.com",
    "music",
    "availability_api",
    "Spotify public signup validation endpoint.",
    base_confidence=0.95,
)
async def spotify(ctx: CheckContext):
    r = await ctx.client.get(
        "https://spclient.wg.spotify.com/signup/public/v1/account",
        params={"validate": "1", "email": ctx.email},
        headers={"Accept": "application/json", "Referer": "https://www.spotify.com/", "Origin": "https://www.spotify.com"},
    )
    guarded = ctx.guard(r, what="Spotify")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict) or "status" not in data:
        return ctx.unknown(f"unexpected Spotify response (HTTP {r.status_code})", reason="ambiguous")
    status = data.get("status")
    if status == 20:
        msg = ""
        if isinstance(data.get("errors"), dict):
            msg = str(data["errors"].get("email") or "")
        return ctx.registered(
            msg or "e-mail already registered with Spotify",
            confidence=0.95,
            evidence="spotify:status=20",
        )
    if status == 1:
        return ctx.not_registered(
            "e-mail available on Spotify (no account)",
            confidence=0.94,
            evidence="spotify:status=1",
        )
    if status == 130:
        return ctx.unknown(
            "Spotify refused to validate this address (status 130); not a clear negative",
            reason="ambiguous",
            evidence="spotify:status=130",
        )
    return ctx.unknown(f"unexpected Spotify status={status}", reason="ambiguous", evidence=f"spotify:status={status}")


@site(
    "soundcloud",
    "soundcloud.com",
    "music",
    "availability_api",
    "SoundCloud web-auth identifier endpoint (client_id extracted from the public site).",
    base_confidence=0.92,
)
async def soundcloud(ctx: CheckContext):
    import json as _json
    import re as _re

    headers = {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "User-Agent": (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
        ),
    }
    page = await ctx.client.get(
        "https://soundcloud.com/octobersveryown",
        headers=headers,
        follow_redirects=True,
    )
    guarded = ctx.guard(page, what="SoundCloud")
    if guarded:
        return guarded
    client_id = None
    for script in _re.findall(r"<script[^>]*>(.*?)</script>", page.text, _re.S):
        if '"clientId"' in script:
            try:
                client_id = _json.loads(script)["runtimeConfig"]["clientId"]
                break
            except Exception:
                continue
    if not client_id:
        match = _re.search(r'"clientId":"([^"]+)"', page.text)
        client_id = match.group(1) if match else None
    if not client_id:
        return ctx.unknown(
            f"SoundCloud page did not expose a client_id (HTTP {page.status_code})",
            reason="blocked",
        )
    r = await ctx.client.get(
        "https://api-auth.soundcloud.com/web-auth/identifier",
        params={"q": ctx.email, "client_id": client_id},
        headers={"Accept": "application/json", "Referer": "https://soundcloud.com/"},
    )
    guarded = ctx.guard(r, what="SoundCloud identifier")
    if guarded:
        return guarded
    data = ctx.json(r)
    if r.status_code == 200 and isinstance(data, dict) and data.get("status"):
        status = str(data.get("status"))
        if status == "in_use":
            return ctx.registered(
                "e-mail already registered with SoundCloud",
                confidence=0.92,
                evidence="soundcloud:in_use",
            )
        if status == "available":
            return ctx.not_registered(
                "e-mail available on SoundCloud",
                confidence=0.9,
                evidence="soundcloud:available",
            )
        return ctx.unknown(f"unexpected SoundCloud status={status!r}", reason="ambiguous")
    if r.status_code in (401, 403):
        return ctx.unknown(
            f"SoundCloud blocked the identifier probe (HTTP {r.status_code})",
            reason="blocked",
            evidence=f"soundcloud:{r.status_code}",
        )
    return ctx.unknown(f"unexpected SoundCloud response (HTTP {r.status_code})", reason="ambiguous")


@site(
    "bandlab",
    "bandlab.com",
    "music",
    "availability_api",
    "BandLab public signup e-mail validation endpoint.",
    base_confidence=0.94,
)
async def bandlab(ctx: CheckContext):
    r = await ctx.client.get(
        "https://www.bandlab.com/api/v1.3/validation/user",
        params={"email": ctx.email},
        headers={
            "Accept": "application/json",
            "Referer": "https://www.bandlab.com/",
            "Origin": "https://www.bandlab.com",
        },
    )
    guarded = ctx.guard(r, what="BandLab")
    if guarded:
        return guarded
    data = ctx.json(r)
    if (
        r.status_code != 200
        or not isinstance(data, dict)
        or not isinstance(data.get("isAvailable"), bool)
    ):
        return ctx.unknown(
            f"unexpected BandLab response (HTTP {r.status_code})",
            reason="ambiguous",
        )
    if data.get("isValid") is False:
        return ctx.unknown(
            "BandLab rejected the address as invalid; not a clear availability verdict",
            reason="ambiguous",
            evidence="bandlab:isValid=false",
        )
    if data["isAvailable"] is True:
        return ctx.not_registered(
            "e-mail available on BandLab (no account)",
            confidence=0.92,
            evidence="bandlab:isAvailable=true",
        )
    return ctx.registered(
        "e-mail already registered with BandLab",
        confidence=0.94,
        evidence="bandlab:isAvailable=false",
    )
