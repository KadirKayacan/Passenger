"""CMS / publishing platform checks."""

from __future__ import annotations

from ..context import CheckContext
from ..registry import site


@site(
    "wordpress",
    "wordpress.com",
    "cms",
    "login_api",
    "WordPress.com auth-options endpoint (distinguishes unknown users, username-login accounts and normal accounts).",
    base_confidence=0.95,
)
async def wordpress(ctx: CheckContext):
    r = await ctx.client.get(
        f"https://public-api.wordpress.com/rest/v1.1/users/{ctx.email}/auth-options",
        headers={"Accept": "application/json"},
    )
    guarded = ctx.guard(r, what="WordPress.com")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict):
        if r.status_code == 404:
            return ctx.not_registered(
                "no WordPress.com account (HTTP 404)", confidence=0.93, evidence="wordpress:404"
            )
        return ctx.unknown(f"unexpected WordPress.com response (HTTP {r.status_code})", reason="ambiguous")
    error = str(data.get("error") or "")
    if error == "unknown_user":
        return ctx.not_registered(
            "no WordPress.com account uses this address",
            confidence=0.94,
            evidence="wordpress:unknown_user",
        )
    if error in ("login_limit_exceeded", "rate_limited"):
        return ctx.unknown(
            "WordPress.com requested a cooldown before answering",
            reason="rate_limited",
            evidence=f"wordpress:{error}",
        )
    if error == "email_login_not_allowed":
        # The endpoint only returns this for addresses tied to an account that
        # must log in with its username; unknown addresses return unknown_user.
        return ctx.registered(
            "WordPress.com account exists (email login disabled; use username instead)",
            confidence=0.82,
            evidence="wordpress:email_login_not_allowed",
        )
    if r.status_code == 200 and "email_verified" in data:
        if data.get("email_verified") is True:
            return ctx.registered(
                "WordPress.com account exists and e-mail is verified",
                confidence=0.92,
                evidence="wordpress:email_verified=true",
            )
        return ctx.unknown(
            "WordPress.com returned email_verified=false (account state ambiguous)",
            reason="ambiguous",
            evidence="wordpress:email_verified=false",
        )
    return ctx.unknown(f"unexpected WordPress.com payload (HTTP {r.status_code})", reason="ambiguous")
