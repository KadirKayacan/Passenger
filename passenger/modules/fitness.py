"""Fitness platform account checks."""

from __future__ import annotations

from ..context import CheckContext
from ..registry import site


@site(
    "myfitnesspal",
    "myfitnesspal.com",
    "fitness",
    "availability_api",
    "MyFitnessPal user-exists API.",
    base_confidence=0.93,
)
async def myfitnesspal(ctx: CheckContext):
    r = await ctx.client.get(
        "https://www.myfitnesspal.com/api/idm/user-exists",
        params={"email": ctx.email},
        headers={
            "Accept": "application/json",
            "Referer": "https://www.myfitnesspal.com/",
            "Origin": "https://www.myfitnesspal.com",
        },
    )
    guarded = ctx.guard(r, what="MyFitnessPal")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict) or "emailExists" not in data:
        return ctx.unknown(f"unexpected MyFitnessPal response (HTTP {r.status_code})", reason="ambiguous")
    if data.get("emailExists") is True:
        return ctx.registered(
            "MyFitnessPal account exists", confidence=0.93, evidence="myfitnesspal:emailExists=true"
        )
    if data.get("emailExists") is False:
        return ctx.not_registered(
            "no MyFitnessPal account", confidence=0.92, evidence="myfitnesspal:emailExists=false"
        )
    return ctx.unknown("unexpected MyFitnessPal payload", reason="ambiguous")
