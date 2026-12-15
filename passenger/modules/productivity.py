"""Productivity / SaaS account checks."""

from __future__ import annotations

from ..context import CheckContext
from ..registry import site
from ..utils import snippet


@site(
    "notion",
    "notion.so",
    "productivity",
    "login_api",
    "Notion getLoginOptions endpoint (hasAccount flag).",
    base_confidence=0.9,
)
async def notion(ctx: CheckContext):
    r = await ctx.client.post(
        "https://www.notion.so/api/v3/getLoginOptions",
        json={"email": ctx.email},
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Origin": "https://www.notion.so",
            "Referer": "https://www.notion.so/login",
        },
    )
    guarded = ctx.guard(r, what="Notion")
    if guarded:
        return guarded
    body = r.text
    if '"hasAccount":true' in body or '"hasAccount": true' in body:
        return ctx.registered("Notion account exists", confidence=0.92, evidence="notion:hasAccount=true")
    if '"hasAccount":false' in body or '"hasAccount": false' in body:
        return ctx.not_registered("no Notion account", confidence=0.9, evidence="notion:hasAccount=false")
    if r.status_code in (400, 401, 403):
        return ctx.unknown(
            f"Notion did not answer the lookup (HTTP {r.status_code}: {snippet(body, 100)})",
            reason="blocked",
            evidence=f"notion:{r.status_code}",
        )
    return ctx.unknown(f"unexpected Notion response (HTTP {r.status_code})", reason="ambiguous")


@site(
    "anydo",
    "any.do",
    "productivity",
    "availability_api",
    "Any.do check_email endpoint.",
    base_confidence=0.92,
)
async def anydo(ctx: CheckContext):
    r = await ctx.client.post(
        "https://sm-prod2.any.do/check_email",
        json={"email": ctx.email},
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Origin": "https://desktop.any.do",
            "Referer": "https://desktop.any.do/",
        },
    )
    guarded = ctx.guard(r, what="Any.do")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict) or "user_exists" not in data:
        return ctx.unknown(f"unexpected Any.do response (HTTP {r.status_code})", reason="ambiguous")
    if data.get("user_exists") is True:
        return ctx.registered("Any.do account exists", confidence=0.92, evidence="anydo:user_exists=true")
    if data.get("user_exists") is False:
        return ctx.not_registered("no Any.do account", confidence=0.9, evidence="anydo:user_exists=false")
    return ctx.unknown("unexpected Any.do payload", reason="ambiguous")
