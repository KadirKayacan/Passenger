"""Entertainment / streaming platform account checks."""

from __future__ import annotations

from ..context import CheckContext
from ..registry import site


@site(
    "disney",
    "disney.com",
    "entertainment",
    "registration_api",
    "Disney guest-flow endpoint: REGISTRATION_FLOW vs LOGIN_FLOW / RECOVERY_FLOW.",
    base_confidence=0.91,
)
async def disney(ctx: CheckContext):
    r = await ctx.client.post(
        "https://registerdisney.go.com/jgc/v8/client/ESPN-ONESITE.WEB-PROD/guest-flow",
        params={"langPref": "en", "feature": "no-password-reuse"},
        json={"email": ctx.email},
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Origin": "https://cdn.registerdisney.go.com",
            "Referer": "https://cdn.registerdisney.go.com/",
        },
    )
    guarded = ctx.guard(r, what="Disney")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict):
        return ctx.unknown(f"Disney returned a non-JSON response (HTTP {r.status_code})", reason="ambiguous")
    flow = None
    if isinstance(data.get("data"), dict):
        flow = data["data"].get("guestFlow")
    if flow == "REGISTRATION_FLOW":
        return ctx.not_registered(
            "e-mail not registered with Disney; registration flow offered",
            confidence=0.91,
            evidence="disney:REGISTRATION_FLOW",
        )
    if flow in ("LOGIN_FLOW", "RECOVERY_FLOW"):
        return ctx.registered(
            f"Disney account exists ({flow})", confidence=0.91, evidence=f"disney:{flow}"
        )
    return ctx.unknown(f"unexpected Disney guestFlow={flow!r}", reason="ambiguous")


@site(
    "stremio",
    "stremio.com",
    "entertainment",
    "login_api",
    "Stremio login API with an intentionally wrong password (wrongPass vs wrongEmail).",
    base_confidence=0.91,
)
async def stremio(ctx: CheckContext):
    r = await ctx.client.post(
        "https://api.strem.io/api/login",
        json={
            "authKey": None,
            "email": ctx.email,
            "password": "PassengerWrongPass!42",
        },
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Origin": "https://www.stremio.com",
            "Referer": "https://www.stremio.com/",
        },
    )
    guarded = ctx.guard(r, what="Stremio")
    if guarded:
        return guarded
    data = ctx.json(r)
    error = data.get("error") if isinstance(data, dict) else None
    if not isinstance(error, dict):
        return ctx.unknown(f"unexpected Stremio response (HTTP {r.status_code})", reason="ambiguous")
    if error.get("wrongPass") is True:
        return ctx.registered(
            "Stremio account exists (wrong-password error)", confidence=0.91, evidence="stremio:wrongPass"
        )
    if error.get("wrongEmail") is True:
        return ctx.not_registered(
            "no Stremio account (wrong-email error)", confidence=0.9, evidence="stremio:wrongEmail"
        )
    return ctx.unknown(f"unexpected Stremio error object: {error}", reason="ambiguous")
