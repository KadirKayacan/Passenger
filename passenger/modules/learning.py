"""Learning platform account checks."""

from __future__ import annotations

from ..context import CheckContext
from ..registry import site


@site(
    "duolingo",
    "duolingo.com",
    "learning",
    "user_lookup_api",
    "Duolingo public user lookup by e-mail.",
    base_confidence=0.92,
)
async def duolingo(ctx: CheckContext):
    r = await ctx.client.get(
        "https://www.duolingo.com/2017-06-30/users",
        params={"email": ctx.email},
        headers={"Accept": "application/json", "Referer": "https://www.duolingo.com/", "Origin": "https://www.duolingo.com"},
    )
    guarded = ctx.guard(r, what="Duolingo")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict) or "users" not in data:
        return ctx.unknown(f"unexpected Duolingo response (HTTP {r.status_code})", reason="ambiguous")
    users = data.get("users")
    if not isinstance(users, list):
        return ctx.unknown("unexpected Duolingo payload", reason="ambiguous")
    if not users:
        return ctx.not_registered(
            "no public Duolingo user matched this e-mail",
            confidence=0.8,
            evidence="duolingo:users=[]",
        )
    user = users[0] if isinstance(users[0], dict) else {}
    username = user.get("username")
    profile_url = f"https://www.duolingo.com/profile/{username}" if username else None
    parts = []
    if username:
        parts.append(f"username: {username}")
    if user.get("name"):
        parts.append(f"name: {user['name']}")
    extra = {
        "username": username,
        "name": user.get("name"),
        "id": user.get("id"),
        "learning_language": user.get("learningLanguage"),
    }
    return ctx.registered(
        "; ".join(parts) or "Duolingo user found",
        confidence=0.93,
        evidence="duolingo:users:non-empty",
        profile_url=profile_url,
        extra={k: v for k, v in extra.items() if v is not None},
    )


@site(
    "coursera",
    "coursera.org",
    "learning",
    "login_api",
    "Coursera userAccounts getLoginMethods endpoint.",
    base_confidence=0.92,
)
async def coursera(ctx: CheckContext):
    r = await ctx.client.post(
        "https://www.coursera.org/api/userAccounts.v1",
        params={"action": "getLoginMethods", "email": ctx.email},
        json={},
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-Coursera-Application": "front-page",
            "X-Requested-With": "XMLHttpRequest",
            "Origin": "https://www.coursera.org",
            "Referer": "https://www.coursera.org/",
        },
    )
    guarded = ctx.guard(r, what="Coursera")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict) or "loginMethods" not in data:
        return ctx.unknown(f"unexpected Coursera response (HTTP {r.status_code})", reason="ambiguous")
    methods = data.get("loginMethods")
    if not isinstance(methods, list):
        return ctx.unknown("unexpected Coursera payload", reason="ambiguous")
    if methods:
        return ctx.registered(
            f"Coursera account exists (login methods: {', '.join(map(str, methods))})",
            confidence=0.92,
            evidence="coursera:loginMethods:non-empty",
            extra={"login_methods": methods},
        )
    return ctx.not_registered(
        "no Coursera account", confidence=0.9, evidence="coursera:loginMethods=[]"
    )
