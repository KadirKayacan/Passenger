"""Community / local social platform account checks."""

from __future__ import annotations

from ..context import CheckContext
from ..registry import site


@site(
    "nextdoor",
    "nextdoor.com",
    "community",
    "login_api",
    "Nextdoor token endpoint with an intentionally wrong password (not_found vs invalid_grant).",
    base_confidence=0.9,
)
async def nextdoor(ctx: CheckContext):
    r = await ctx.client.post(
        "https://auth.nextdoor.com/v2/token",
        data={
            "scope": "openid",
            "client_id": "NEXTDOOR-WEB",
            "login_type": "basic",
            "grant_type": "password",
            "username": ctx.email,
            "password": "PassengerWrongPass!42",
        },
        headers={
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": "https://nextdoor.com",
            "Referer": "https://nextdoor.com/",
        },
    )
    guarded = ctx.guard(r, what="Nextdoor")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict):
        return ctx.unknown(f"Nextdoor returned a non-JSON response (HTTP {r.status_code})", reason="ambiguous")
    error = str(data.get("error") or "")
    if error in ("not_found", "unknown_user"):
        return ctx.not_registered(
            "no Nextdoor account for this address", confidence=0.9, evidence="nextdoor:not_found"
        )
    if error == "invalid_grant" and "authentication failed" in str(data).lower():
        return ctx.registered(
            "Nextdoor account exists (authentication failed with wrong password)",
            confidence=0.9,
            evidence="nextdoor:invalid_grant",
        )
    return ctx.unknown(f"unexpected Nextdoor error={error!r}", reason="ambiguous")
