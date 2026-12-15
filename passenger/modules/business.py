"""Business / SaaS / CRM / freelance platform account checks."""

from __future__ import annotations

from ..context import CheckContext
from ..registry import site
from ..utils import snippet


@site(
    "atlassian",
    "atlassian.com",
    "business",
    "availability_api",
    "Atlassian ID check-username endpoint (action=signup vs no_action).",
    base_confidence=0.93,
)
async def atlassian(ctx: CheckContext):
    r = await ctx.client.post(
        "https://id.atlassian.com/rest/check-username",
        json={"username": ctx.email},
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Origin": "https://id.atlassian.com",
            "Referer": "https://id.atlassian.com/login",
        },
    )
    guarded = ctx.guard(r, what="Atlassian")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict) or "action" not in data:
        return ctx.unknown(f"unexpected Atlassian response (HTTP {r.status_code})", reason="ambiguous")
    action = data.get("action")
    if action == "no_action":
        return ctx.registered(
            "Atlassian account exists", confidence=0.93, evidence="atlassian:action=no_action"
        )
    if action == "signup":
        return ctx.not_registered(
            "no Atlassian account; signup is offered",
            confidence=0.92,
            evidence="atlassian:action=signup",
        )
    return ctx.unknown(f"unexpected Atlassian action={action!r}", reason="ambiguous")


@site(
    "hubspot",
    "hubspot.com",
    "business",
    "login_api",
    "HubSpot login API: distinguishes INVALID_USER from INVALID_PASSWORD / PASSWORD_DEPRECATED.",
    base_confidence=0.9,
)
async def hubspot(ctx: CheckContext):
    r = await ctx.client.post(
        "https://api.hubspot.com/login-api/v1/login",
        json={"email": ctx.email, "password": "", "rememberLogin": False},
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Origin": "https://app.hubspot.com",
            "Referer": "https://app.hubspot.com/",
        },
    )
    guarded = ctx.guard(r, what="HubSpot")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict) or "status" not in data:
        return ctx.unknown(f"unexpected HubSpot response (HTTP {r.status_code})", reason="ambiguous")
    status = str(data.get("status") or "")
    if "RATE" in status.upper() or r.status_code == 429:
        return ctx.unknown(
            f"HubSpot throttled the login probe ({status or 'HTTP 429'})",
            reason="rate_limited",
            evidence=f"hubspot:{status or 429}",
        )
    if status == "INVALID_USER":
        return ctx.not_registered(
            "no HubSpot account", confidence=0.9, evidence="hubspot:INVALID_USER"
        )
    if status in ("INVALID_PASSWORD", "PASSWORD_DEPRECATED"):
        return ctx.registered(
            f"HubSpot account exists ({status})",
            confidence=0.9,
            evidence=f"hubspot:{status}",
        )
    return ctx.unknown(f"unexpected HubSpot status={status!r}", reason="ambiguous")


@site(
    "insightly",
    "insightly.com",
    "business",
    "availability_api",
    "Insightly signup isemailvalid endpoint.",
    base_confidence=0.91,
)
async def insightly(ctx: CheckContext):
    r = await ctx.client.post(
        "https://accounts.insightly.com/signup/isemailvalid",
        data={"emailaddress": ctx.email},
        headers={
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": "https://accounts.insightly.com",
            "Referer": "https://accounts.insightly.com/",
        },
    )
    guarded = ctx.guard(r, what="Insightly")
    if guarded:
        return guarded
    text = r.text.strip()
    data = ctx.json(r)
    joined = (text + " " + str(data)).lower()
    if "account exists for this address" in joined:
        return ctx.registered(
            "e-mail already registered with Insightly",
            confidence=0.91,
            evidence="insightly:account_exists",
        )
    if data is True or text.lower() == "true":
        return ctx.not_registered(
            "e-mail available on Insightly", confidence=0.9, evidence="insightly:true"
        )
    return ctx.unknown(f"unexpected Insightly response: {snippet(r.text)}", reason="ambiguous")


@site(
    "freelancer",
    "freelancer.com",
    "jobs",
    "availability_api",
    "Freelancer.com users/check endpoint.",
    base_confidence=0.93,
)
async def freelancer(ctx: CheckContext):
    r = await ctx.client.post(
        "https://www.freelancer.com/api/users/0.1/users/check",
        params={"compact": "true", "new_errors": "true"},
        json={"user": {"email": ctx.email}},
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Origin": "https://www.freelancer.com",
            "Referer": "https://www.freelancer.com/",
        },
    )
    guarded = ctx.guard(r, what="Freelancer")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict):
        return ctx.unknown(f"Freelancer returned a non-JSON response (HTTP {r.status_code})", reason="ambiguous")
    if "EMAIL_ALREADY_IN_USE" in r.text or "already exists" in str(data.get("message") or "").lower():
        return ctx.registered(
            "e-mail already registered with Freelancer.com",
            confidence=0.93,
            evidence="freelancer:EMAIL_ALREADY_IN_USE",
        )
    if data.get("status") == "success":
        return ctx.not_registered(
            "e-mail available on Freelancer.com",
            confidence=0.92,
            evidence="freelancer:status=success",
        )
    return ctx.unknown(f"unexpected Freelancer response (HTTP {r.status_code})", reason="ambiguous")
