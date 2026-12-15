"""Event platform account checks."""

from __future__ import annotations

from ..context import CheckContext
from ..registry import site


def _find_csrf_cookie(response, client) -> str | None:
    for header in response.headers.get_list("set-cookie"):
        if "csrftoken=" in header:
            value = header.split("csrftoken=", 1)[1].split(";", 1)[0]
            if value:
                return value
    try:
        for cookie in client.cookies.jar:
            if cookie.name == "csrftoken" and cookie.value:
                return cookie.value
    except Exception:
        pass
    return None


@site(
    "eventbrite",
    "eventbrite.com",
    "events",
    "user_lookup_api",
    "Eventbrite /api/v3/users/lookup/ endpoint (CSRF cookie + JSON exists flag).",
    base_confidence=0.94,
)
async def eventbrite(ctx: CheckContext):
    landing = await ctx.client.get(
        "https://www.eventbrite.com/",
        headers={"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"},
    )
    guarded = ctx.guard(landing, what="Eventbrite")
    if guarded:
        return guarded
    token = _find_csrf_cookie(landing, ctx.client)
    if not token:
        return ctx.unknown("Eventbrite did not issue a CSRF cookie", reason="blocked")
    r = await ctx.client.post(
        "https://www.eventbrite.com/api/v3/users/lookup/",
        json={"email": ctx.email, "source_user_id": "", "source_provider": ""},
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Referer": "https://www.eventbrite.com/",
            "Origin": "https://www.eventbrite.com",
            "X-Csrftoken": token,
        },
    )
    guarded = ctx.guard(r, what="Eventbrite lookup")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict):
        return ctx.unknown(f"Eventbrite returned a non-JSON response (HTTP {r.status_code})", reason="ambiguous")
    exists = data.get("exists")
    if exists is True:
        detail = "Eventbrite account exists"
        if data.get("sign_in_methods"):
            detail += f" (sign-in: {', '.join(map(str, data['sign_in_methods']))})"
        extra = {k: data.get(k) for k in ("user_id", "can_login", "is_email_verified", "sign_in_methods") if k in data}
        return ctx.registered(
            detail, confidence=0.94, evidence="eventbrite:exists=true", extra=extra
        )
    if exists is False:
        return ctx.not_registered("no Eventbrite account", confidence=0.92, evidence="eventbrite:exists=false")
    return ctx.unknown("unexpected Eventbrite payload", reason="ambiguous")
