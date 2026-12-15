"""Hosting platform account checks."""

from __future__ import annotations

from ..context import CheckContext
from ..registry import site
from ..utils import snippet


@site(
    "neocities",
    "neocities.org",
    "hosting",
    "availability_api",
    "Neocities create_validate endpoint for the e-mail field.",
    base_confidence=0.92,
)
async def neocities(ctx: CheckContext):
    r = await ctx.client.post(
        "https://neocities.org/create_validate",
        data={"field": "email", "value": ctx.email, "is_education": "false"},
        headers={
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": "https://neocities.org",
            "Referer": "https://neocities.org/",
        },
    )
    guarded = ctx.guard(r, what="Neocities")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict):
        return ctx.unknown(f"Neocities returned a non-JSON response (HTTP {r.status_code})", reason="ambiguous")
    if data.get("result") == "ok":
        return ctx.not_registered(
            "e-mail available on Neocities", confidence=0.92, evidence="neocities:result=ok"
        )
    error = str(data.get("error") or "")
    if "already exists" in error.lower():
        return ctx.registered(
            "e-mail already registered with Neocities",
            confidence=0.92,
            evidence="neocities:already_exists",
        )
    return ctx.unknown(f"unexpected Neocities response: {snippet(r.text)}", reason="ambiguous")
