"""Developer platform account checks."""

from __future__ import annotations

import re
from typing import Any

from .. import impersonate
from ..context import CheckContext
from ..registry import site


@site(
    "github",
    "github.com",
    "development",
    "registration_api",
    "GitHub: verified public-profile e-mail match plus the current signup e-mail validity endpoint.",
    base_confidence=0.95,
)
async def github(ctx: CheckContext):
    api_headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    # 1) Public profile e-mail search. The search API is fuzzy (it can match
    #    logins/names too), so every candidate profile is re-fetched and only
    #    an exact e-mail match is accepted as a positive.
    try:
        search = await ctx.client.get(
            "https://api.github.com/search/users",
            params={"q": f"{ctx.email} in:email", "per_page": 5},
            headers=api_headers,
        )
    except Exception:
        search = None
    if search is not None and search.status_code == 200:
        data = ctx.json(search) or {}
        items = data.get("items") if isinstance(data, dict) else None
        if isinstance(items, list):
            for item in items[:5]:
                login = item.get("login") if isinstance(item, dict) else None
                if not login:
                    continue
                try:
                    prof = await ctx.client.get(
                        f"https://api.github.com/users/{login}", headers=api_headers
                    )
                except Exception:
                    continue
                if prof.status_code != 200:
                    continue
                profile = ctx.json(prof) or {}
                profile_email = str(profile.get("email") or "")
                if profile_email.lower() == ctx.email.lower():
                    profile_url = profile.get("html_url") or item.get("html_url")
                    return ctx.registered(
                        f"e-mail is published on GitHub profile @{login}",
                        confidence=0.93,
                        evidence="github:public_profile_email_exact",
                        profile_url=profile_url,
                        extra={
                            "login": login,
                            "profile": profile_url,
                            "matched_by": "public profile email (exact)",
                        },
                    )

    # 2) Signup availability check (the current /email_validity_checks flow).
    signup_url = "https://github.com/signup"
    validity_url = "https://github.com/email_validity_checks"
    token_re = re.compile(
        r'<auto-check[^>]*src="/email_validity_checks"'
        r'[\s\S]*?<input[^>]*value="([^"]+)"[^>]*data-csrf="true"'
    )
    status_code: int | None = None
    text = ""
    headers_obj: Any = None
    if impersonate.available():
        try:
            page = await impersonate.impersonate_request_async(
                "GET", signup_url, follow_redirects=True
            )
            status_code, text, headers_obj = page.status_code, page.text, page.headers
        except Exception:
            status_code = None
    if status_code is None:
        try:
            page = await ctx.client.get(
                signup_url,
                follow_redirects=True,
                headers={
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Referer": "https://github.com/",
                },
            )
            status_code, text, headers_obj = page.status_code, page.text, page.headers
        except Exception as exc:
            return ctx.unknown(
                f"GitHub could not be reached ({type(exc).__name__})",
                reason="network_error",
            )
    guarded = ctx.guard_raw(status_code, text, headers_obj, what="GitHub")
    if guarded:
        return guarded
    if status_code == 403:
        return ctx.unknown(
            "GitHub blocked the signup page (HTTP 403); no public profile match was found",
            reason="blocked",
            evidence="github:403",
        )
    if status_code != 200:
        return ctx.unknown(f"GitHub signup page returned HTTP {status_code}", reason="ambiguous")
    token_match = token_re.search(text) or re.search(
        r'<auto-check[^>]*src="/email_validity_checks"[\s\S]{0,1200}?value="([^"]+)"',
        text,
    )
    if not token_match:
        return ctx.unknown(
            "GitHub signup page did not expose the email_validity_checks token (bot wall or flow change)",
            reason="blocked",
        )
    token = token_match.group(1)
    form = {"authenticity_token": token, "value": ctx.email}
    post_headers = {
        "origin": "https://github.com",
        "referer": signup_url,
        "accept": "*/*",
    }
    if impersonate.available():
        try:
            r = await impersonate.impersonate_request_async(
                "POST", validity_url, data=form, headers=post_headers
            )
            r_status, r_text, r_headers = r.status_code, r.text, r.headers
        except Exception:
            r_status, r_text, r_headers = None, "", None
    else:
        r_status, r_text, r_headers = None, "", None
    if r_status is None:
        try:
            resp = await ctx.client.post(
                validity_url,
                data=form,
                headers={
                    **post_headers,
                    "X-Requested-With": "XMLHttpRequest",
                },
            )
            r_status, r_text, r_headers = resp.status_code, resp.text, resp.headers
        except Exception as exc:
            return ctx.unknown(
                f"GitHub validity check failed ({type(exc).__name__})",
                reason="network_error",
            )
    guarded = ctx.guard_raw(r_status, r_text, r_headers, what="GitHub e-mail validity")
    if guarded:
        return guarded
    lower = (r_text or "").lower()
    if "already associated with an account" in lower or "already been taken" in lower:
        return ctx.registered(
            "e-mail already associated with a GitHub account",
            confidence=0.93,
            evidence="github:email_validity_checks:taken",
        )
    if r_status == 200 and "email is available" in lower:
        return ctx.not_registered(
            "e-mail available on GitHub",
            confidence=0.92,
            evidence="github:email_validity_checks:available",
        )
    return ctx.unknown(
        f"unexpected GitHub validity response (HTTP {r_status})",
        reason="ambiguous",
    )


@site(
    "replit",
    "replit.com",
    "development",
    "availability_api",
    "Replit /data/user/exists endpoint.",
    base_confidence=0.93,
)
async def replit(ctx: CheckContext):
    r = await ctx.client.post(
        "https://replit.com/data/user/exists",
        json={"email": ctx.email},
        headers={
            "Accept": "application/json",
            "X-Requested-With": "XMLHttpRequest",
            "Origin": "https://replit.com",
            "Referer": "https://replit.com/signup",
        },
    )
    guarded = ctx.guard(r, what="Replit")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict) or "exists" not in data:
        return ctx.unknown(
            f"Replit returned a non-JSON or blocked response (HTTP {r.status_code})",
            reason="blocked",
            evidence=f"replit:{r.status_code}",
        )
    if data.get("exists") is True:
        return ctx.registered("Replit account exists", confidence=0.93, evidence="replit:exists=true")
    if data.get("exists") is False:
        return ctx.not_registered("no Replit account", confidence=0.92, evidence="replit:exists=false")
    return ctx.unknown("unexpected Replit payload", reason="ambiguous")


def _parse_codepen(status_code: int, text: str, ctx: CheckContext):
    if status_code != 200:
        return None
    try:
        import json as _json

        data = _json.loads(text)
    except Exception:
        return None
    if not isinstance(data, dict) or data.get("success") is not True:
        return None
    payload = data.get("payload")
    errors = None
    if isinstance(payload, dict):
        err_obj = payload.get("errors")
        if isinstance(err_obj, dict):
            errors = err_obj.get("email")
    if not isinstance(errors, list):
        return None
    joined = " ".join(str(e) for e in errors).lower()
    if errors and ("already taken" in joined or "already in use" in joined):
        return ctx.registered(
            "e-mail already registered with CodePen",
            confidence=0.93,
            evidence="codepen:payload_errors_email:taken",
        )
    if len(errors) == 0:
        return ctx.not_registered(
            "e-mail available on CodePen",
            confidence=0.92,
            evidence="codepen:payload_errors_email:empty",
        )
    return None


@site(
    "codepen",
    "codepen.io",
    "development",
    "registration_api",
    "CodePen duplicate_check endpoint (CSRF protected; uses browser impersonation when available).",
    base_confidence=0.93,
)
async def codepen(ctx: CheckContext):
    signup_url = "https://codepen.io/accounts/signup/user/free"
    # Preferred path: curl_cffi browser session clears Cloudflare's TLS check
    # and keeps the CSRF cookie across the two requests.
    if impersonate.available():
        try:
            page = await impersonate.impersonate_request_async("GET", signup_url)
            guarded = ctx.guard_raw(page.status_code, page.text, page.headers, what="CodePen")
            if guarded and page.status_code == 429:
                return guarded
            if page.status_code == 200:
                match = re.search(r'<meta name="csrf-token" content="([^"]+)"', page.text)
                if match:
                    r = await impersonate.impersonate_request_async(
                        "POST",
                        "https://codepen.io/accounts/duplicate_check",
                        headers={
                            "x-csrf-token": match.group(1),
                            "origin": "https://codepen.io",
                            "referer": signup_url,
                            "accept": "application/json, */*",
                        },
                        data={"attribute": "email", "value": ctx.email, "context": "user"},
                    )
                    guarded = ctx.guard_raw(
                        r.status_code, r.text, r.headers, what="CodePen duplicate check"
                    )
                    if guarded:
                        return guarded
                    parsed = _parse_codepen(r.status_code, r.text, ctx)
                    if parsed is not None:
                        return parsed
        except Exception:
            pass
    # Fallback: direct httpx request (works on networks where Cloudflare allows it).
    page = await ctx.client.get(
        signup_url,
        headers={
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Referer": "https://codepen.io/",
            "Upgrade-Insecure-Requests": "1",
        },
    )
    guarded = ctx.guard(page, what="CodePen")
    if guarded:
        return guarded
    if page.status_code in (403, 429):
        return ctx.unknown(
            f"CodePen blocked the signup page request (HTTP {page.status_code})",
            reason="blocked",
            evidence=f"codepen:{page.status_code}",
        )
    match = re.search(r'<meta[^>]+name="csrf-token"[^>]+content="([^"]+)"', page.text) or re.search(
        r'name="csrf-token"\s+content="([^"]+)"', page.text
    )
    if page.status_code != 200 or not match:
        return ctx.unknown("CodePen signup page did not expose a CSRF token", reason="unsupported")
    r = await ctx.client.post(
        "https://codepen.io/accounts/duplicate_check",
        data={"attribute": "email", "value": ctx.email, "context": "user"},
        headers={
            "X-CSRF-Token": match.group(1),
            "X-Requested-With": "XMLHttpRequest",
            "Origin": "https://codepen.io",
            "Referer": signup_url,
            "Accept": "application/json, */*",
        },
    )
    guarded = ctx.guard(r, what="CodePen duplicate check")
    if guarded:
        return guarded
    parsed = _parse_codepen(r.status_code, r.text, ctx)
    if parsed is not None:
        return parsed
    return ctx.unknown(f"unexpected CodePen response (HTTP {r.status_code})", reason="ambiguous")


@site(
    "codecademy",
    "codecademy.com",
    "development",
    "registration_api",
    "Codecademy /register/validate endpoint (CSRF protected JSON validation).",
    base_confidence=0.93,
)
async def codecademy(ctx: CheckContext):
    page = await ctx.client.get(
        "https://www.codecademy.com/register?redirect=%2F",
        headers={
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Referer": "https://www.codecademy.com/",
        },
    )
    guarded = ctx.guard(page, what="Codecademy")
    if guarded:
        return guarded
    match = re.search(r'<meta[^>]+name="csrf-token"[^>]+content="([^"]+)"', page.text) or re.search(
        r'name="csrf-token"\s+content="([^"]+)"', page.text
    )
    if page.status_code != 200 or not match:
        return ctx.unknown(
            f"Codecademy signup page did not yield a CSRF token (HTTP {page.status_code})",
            reason="blocked",
        )
    r = await ctx.client.post(
        "https://www.codecademy.com/register/validate",
        content='{"user":{"email":"' + ctx.email.replace('"', '\\"') + '"}}',
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-CSRF-Token": match.group(1),
            "Origin": "https://www.codecademy.com",
            "Referer": "https://www.codecademy.com/register?redirect=%2F",
        },
    )
    guarded = ctx.guard(r, what="Codecademy validate")
    if guarded:
        return guarded
    lower = r.text.lower()
    if r.status_code in (400, 409, 422) and ("already been taken" in lower or "already taken" in lower):
        return ctx.registered(
            "e-mail already registered with Codecademy",
            confidence=0.93,
            evidence="codecademy:already_taken",
        )
    if r.status_code == 200:
        data = ctx.json(r)
        if isinstance(data, dict) and not data:
            return ctx.not_registered(
                "e-mail available on Codecademy (empty validation response)",
                confidence=0.91,
                evidence="codecademy:200:empty",
            )
        if isinstance(data, dict) and not data.get("errors"):
            return ctx.not_registered(
                "e-mail available on Codecademy (no validation errors)",
                confidence=0.89,
                evidence="codecademy:200:no_errors",
            )
    return ctx.unknown(f"unexpected Codecademy response (HTTP {r.status_code})", reason="ambiguous")


@site(
    "hackerrank",
    "hackerrank.com",
    "development",
    "availability_api",
    "HackerRank /auth/valid_email endpoint.",
    base_confidence=0.93,
)
async def hackerrank(ctx: CheckContext):
    r = await ctx.client.post(
        "https://www.hackerrank.com/auth/valid_email",
        json={"email": ctx.email},
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Origin": "https://www.hackerrank.com",
            "Referer": "https://www.hackerrank.com/",
        },
    )
    guarded = ctx.guard(r, what="HackerRank")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict):
        return ctx.unknown(f"HackerRank returned a non-JSON response (HTTP {r.status_code})", reason="blocked")
    internal_code = str(data.get("internal_status_code") or "")
    errors_text = str(data.get("errors") or "").lower()
    status = data.get("status")
    if internal_code == "already_registered" or "already registered" in errors_text:
        return ctx.registered(
            "e-mail already registered with HackerRank",
            confidence=0.93,
            evidence="hackerrank:already_registered",
        )
    if status is True and not errors_text:
        return ctx.not_registered(
            "e-mail available on HackerRank",
            confidence=0.91,
            evidence="hackerrank:status=true",
        )
    return ctx.unknown(
        f"unexpected HackerRank response (status={status!r}, errors={data.get('errors')!r})",
        reason="ambiguous",
    )


@site(
    "huggingface",
    "huggingface.co",
    "development",
    "availability_api",
    "Hugging Face /api/check-user-email endpoint.",
    base_confidence=0.93,
)
async def huggingface(ctx: CheckContext):
    r = await ctx.client.post(
        "https://huggingface.co/api/check-user-email",
        json={"email": ctx.email},
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Referer": "https://huggingface.co/join",
            "Origin": "https://huggingface.co",
        },
    )
    guarded = ctx.guard(r, what="Hugging Face")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict):
        return ctx.unknown(f"Hugging Face returned a non-JSON response (HTTP {r.status_code})", reason="blocked")
    error = str(data.get("error") or "")
    if r.status_code in (200, 409) and "already exists" in error.lower():
        return ctx.registered(
            "e-mail already registered with Hugging Face",
            confidence=0.93,
            evidence="huggingface:already_exists",
        )
    success = str(data.get("success") or "")
    if r.status_code == 200 and ("available" in success.lower() or data.get("available") is True):
        return ctx.not_registered(
            "e-mail available on Hugging Face",
            confidence=0.92,
            evidence="huggingface:available",
        )
    return ctx.unknown(f"unexpected Hugging Face response (HTTP {r.status_code})", reason="ambiguous")


@site(
    "devrant",
    "devrant.com",
    "development",
    "registration_api",
    "DevRant registration validation endpoint (empty credentials; cannot create an account).",
    base_confidence=0.91,
)
async def devrant(ctx: CheckContext):
    r = await ctx.client.post(
        "https://devrant.com/api/users",
        data={
            "app": "3",
            "type": "1",
            "email": ctx.email,
            "username": "",
            "password": "",
            "guid": "",
            "plat": "3",
        },
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Requested-With": "XMLHttpRequest",
            "Origin": "https://devrant.com",
            "Referer": "https://devrant.com/feed/top/month?login=1",
            "Accept": "application/json",
        },
    )
    guarded = ctx.guard(r, what="DevRant")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict):
        return ctx.unknown(f"DevRant returned a non-JSON response (HTTP {r.status_code})", reason="blocked")
    error = str(data.get("error") or "")
    lower = error.lower()
    if data.get("success") is False and "already registered" in lower:
        return ctx.registered(
            "e-mail already registered with DevRant",
            confidence=0.92,
            evidence="devrant:already_registered",
        )
    if "must enter a username" in lower:
        return ctx.not_registered(
            "e-mail available on DevRant (registration stopped at missing username)",
            confidence=0.9,
            evidence="devrant:missing_username",
        )
    return ctx.unknown(f"unexpected DevRant response: {error[:100]}", reason="ambiguous")
