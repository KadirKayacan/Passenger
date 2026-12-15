"""Gaming platform account checks."""

from __future__ import annotations

from ..context import CheckContext
from ..registry import site


@site(
    "chess",
    "chess.com",
    "gaming",
    "availability_api",
    "Chess.com e-mail availability callback.",
    base_confidence=0.97,
)
async def chess(ctx: CheckContext):
    r = await ctx.client.get(
        "https://www.chess.com/callback/email/available",
        params={"email": ctx.email},
        headers={"Accept": "application/json", "Referer": "https://www.chess.com/register"},
    )
    guarded = ctx.guard(r, what="Chess.com")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict) or "isEmailAvailable" not in data:
        return ctx.unknown(
            f"unexpected Chess.com response (HTTP {r.status_code})",
            reason="ambiguous",
            evidence=f"chess:{r.status_code}",
        )
    available = data.get("isEmailAvailable")
    reason = data.get("reason")
    if available is False:
        return ctx.registered(
            f"e-mail already registered with Chess.com ({reason or 'Email In Use'})",
            confidence=0.96,
            evidence="chess:isEmailAvailable=false",
        )
    if available is True:
        return ctx.not_registered(
            f"e-mail available on Chess.com ({reason or 'Email Available'})",
            confidence=0.95,
            evidence="chess:isEmailAvailable=true",
        )
    return ctx.unknown("unexpected Chess.com payload", reason="ambiguous")
