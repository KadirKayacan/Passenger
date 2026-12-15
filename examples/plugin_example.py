"""Example Passenger Python plugin.

Run with:
    passenger scan user@example.com --plugins examples/plugin_example.py --sites httpbin_demo

Rules for writing accurate modules:
  * Only return ``ctx.registered`` / ``ctx.not_registered`` when the response is
    an unambiguous, site-specific signal.
  * Turn rate limits, bot walls, captchas and unexpected HTML into
    ``ctx.unknown(..., reason="...")`` so they are never counted as negatives.
  * Call ``ctx.guard(response)`` first; it handles 429 / challenge / 5xx pages.
"""

from __future__ import annotations

from passenger.registry import site


@site(
    "httpbin_demo",
    "httpbin.org",
    "other",
    "demo_api",
    "Example plugin that demonstrates the CheckContext API safely.",
    base_confidence=0.8,
)
async def httpbin_demo(ctx):
    r = await ctx.client.get("https://httpbin.org/get", params={"email": ctx.email})
    guarded = ctx.guard(r, what="httpbin demo")
    if guarded:
        return guarded
    if r.status_code != 200:
        return ctx.unknown(f"unexpected status HTTP {r.status_code}", reason="ambiguous")
    data = ctx.json(r) or {}
    # httpbin merely echoes the query string - it has no existence signal, so
    # the honest answer is "unknown".
    return ctx.unknown(
        f"demo endpoint echoed {len(str(data.get('args', {})))} chars; no existence signal",
        reason="ambiguous",
        evidence=f"httpbin:http:{r.status_code}",
    )
