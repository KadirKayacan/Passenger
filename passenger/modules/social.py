"""Social network account checks."""

from __future__ import annotations

import json
import re
import time

from ..context import CheckContext
from ..registry import site
from ..utils import snippet

INSTAGRAM_UA = (
    "Mozilla/5.0 (iPhone; CPU iPhone OS 16_6 like Mac OS X) "
    "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1"
)


@site(
    "twitter",
    "x.com",
    "social",
    "availability_api",
    "X (Twitter) e-mail availability endpoint.",
    base_confidence=0.96,
)
async def twitter(ctx: CheckContext):
    r = await ctx.client.get(
        "https://api.twitter.com/i/users/email_available.json",
        params={"email": ctx.email},
        headers={"Accept": "application/json", "Referer": "https://twitter.com/", "Origin": "https://twitter.com"},
    )
    guarded = ctx.guard(r, what="X/Twitter")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict) or "taken" not in data:
        return ctx.unknown(f"unexpected X/Twitter response (HTTP {r.status_code})", reason="ambiguous")
    if data.get("taken") is True:
        return ctx.registered(
            "e-mail is attached to an X/Twitter account",
            confidence=0.96,
            evidence="twitter:taken=true",
        )
    if data.get("taken") is False:
        if data.get("valid") is False:
            return ctx.unknown(
                "endpoint rejected the address as invalid, not as available",
                reason="ambiguous",
                evidence="twitter:valid=false",
            )
        return ctx.not_registered(
            "no X/Twitter account uses this address",
            confidence=0.95,
            evidence="twitter:taken=false",
        )
    return ctx.unknown("unexpected X/Twitter payload", reason="ambiguous")


@site(
    "instagram",
    "instagram.com",
    "social",
    "availability_api",
    "Instagram /api/v1/users/check_email/ endpoint (CSRF + X-IG-App-ID).",
    base_confidence=0.94,
)
async def instagram(ctx: CheckContext):
    page = await ctx.client.get(
        "https://www.instagram.com/",
        headers={
            "User-Agent": INSTAGRAM_UA,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
        follow_redirects=True,
    )
    guarded = ctx.guard(page, what="Instagram")
    if guarded:
        return guarded
    csrf = None
    try:
        for cookie in ctx.client.cookies.jar:
            if cookie.name == "csrftoken" and cookie.value:
                csrf = cookie.value
                break
    except Exception:
        pass
    if not csrf:
        match = re.search(r'["\']csrf_token["\']\s*:\s*["\']([^"\']+)["\']', page.text)
        csrf = match.group(1) if match else None
    if not csrf:
        return ctx.unknown(
            "Instagram did not issue a CSRF token (IP may be flagged)",
            reason="blocked",
            evidence=f"instagram:home:{page.status_code}",
        )
    r = await ctx.client.post(
        "https://www.instagram.com/api/v1/users/check_email/",
        data={"email": ctx.email, "sign_up_code": ""},
        headers={
            "x-csrftoken": csrf,
            "x-ig-app-id": "936619743392459",
            "x-requested-with": "XMLHttpRequest",
            "origin": "https://www.instagram.com",
            "referer": "https://www.instagram.com/",
            "accept": "*/*",
            "User-Agent": INSTAGRAM_UA,
        },
    )
    guarded = ctx.guard(r, what="Instagram e-mail check")
    if guarded:
        return guarded
    data = ctx.json(r)
    if r.status_code == 200 and isinstance(data, dict):
        if data.get("error_type") == "email_is_taken":
            return ctx.registered(
                "e-mail already attached to an Instagram account",
                confidence=0.94,
                evidence="instagram:email_is_taken",
            )
        if data.get("available") is True:
            return ctx.not_registered(
                "e-mail available on Instagram",
                confidence=0.92,
                evidence="instagram:available=true",
            )
        if data.get("error_type"):
            return ctx.unknown(
                f"Instagram returned error_type={data.get('error_type')!r}",
                reason="ambiguous",
            )
        return ctx.unknown("unexpected Instagram payload", reason="ambiguous")
    if r.status_code == 400 and isinstance(data, dict) and data.get("spam") is True:
        return ctx.unknown(
            "Instagram responded with a spam / throttling flag (not a clear negative)",
            reason="rate_limited",
            evidence="instagram:spam",
        )
    if r.status_code in (401, 403):
        return ctx.unknown(
            f"Instagram blocked the check attempt (HTTP {r.status_code})",
            reason="blocked",
            evidence=f"instagram:{r.status_code}",
        )
    return ctx.unknown(
        f"unexpected Instagram response (HTTP {r.status_code})", reason="ambiguous"
    )


@site(
    "discord",
    "discord.com",
    "social",
    "registration_api",
    "Discord registration validation endpoint. Uses deliberately invalid credentials so no account can be created.",
    base_confidence=0.93,
)
async def discord(ctx: CheckContext):
    payload = {
        "fingerprint": "",
        "email": ctx.email,
        # Deliberately invalid values: we only want the e-mail field error and
        # must never be able to actually register an account.
        "username": "a",
        "password": "x",
        "invite": None,
        "consent": True,
        "date_of_birth": "",
        "gift_code_sku_id": None,
        "captcha_key": None,
    }
    r = await ctx.client.post(
        "https://discord.com/api/v10/auth/register",
        json=payload,
        headers={
            "Origin": "https://discord.com",
            "Referer": "https://discord.com/",
            "Accept": "application/json",
        },
    )
    guarded = ctx.guard(r, what="Discord")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict):
        return ctx.unknown(f"Discord returned a non-JSON response (HTTP {r.status_code})", reason="blocked")
    if data.get("captcha_key"):
        return ctx.unknown(
            "Discord requires a captcha before validating registration",
            reason="rate_limited",
            evidence="discord:captcha_required",
        )
    errors = data.get("errors")
    if isinstance(errors, dict):
        email_errors = errors.get("email")
        if isinstance(email_errors, dict):
            entries = email_errors.get("_errors") or []
            codes = [e.get("code") for e in entries if isinstance(e, dict)]
            if any(c == "EMAIL_ALREADY_REGISTERED" for c in codes):
                return ctx.registered(
                    "e-mail already registered with Discord",
                    confidence=0.93,
                    evidence="discord:EMAIL_ALREADY_REGISTERED",
                )
            return ctx.unknown(f"Discord e-mail validation error: {codes}", reason="ambiguous")
        # Field validation happened and e-mail was not flagged.
        if any(key in errors for key in ("username", "password", "date_of_birth")):
            return ctx.not_registered(
                "Discord validated fields and raised no e-mail error",
                confidence=0.82,
                evidence="discord:no_email_error",
            )
    if data.get("token"):
        # Should not happen with intentionally invalid credentials; flag it.
        return ctx.unknown("Discord unexpectedly returned a token", reason="ambiguous")
    return ctx.unknown(f"unexpected Discord response (HTTP {r.status_code})", reason="ambiguous")


@site(
    "pinterest",
    "pinterest.com",
    "social",
    "availability_api",
    "Pinterest ApiResource/get endpoint for /v3/register/exists/.",
    base_confidence=0.94,
)
async def pinterest(ctx: CheckContext):
    data_str = json.dumps(
        {
            "options": {"url": "/v3/register/exists/", "data": {"email": ctx.email}},
            "context": {},
        },
        separators=(",", ":"),
    )
    params = {
        "source_url": "/signup/step1/",
        "data": data_str,
        "_": str(int(time.time() * 1000)),
    }
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/144.0.0.0 Mobile Safari/537.36"
        ),
        "Accept": "application/json, text/javascript, */*, q=0.01",
        "x-pinterest-pws-handler": "www/signup/[step].js",
        "x-app-version": "2503cde",
        "x-requested-with": "XMLHttpRequest",
        "x-pinterest-source-url": "/signup/step1/",
        "x-pinterest-appstate": "active",
        "origin": "https://www.pinterest.com",
        "referer": "https://www.pinterest.com/",
    }
    r = await ctx.client.get(
        "https://www.pinterest.com/resource/ApiResource/get/",
        params=params,
        headers=headers,
    )
    guarded = ctx.guard(r, what="Pinterest")
    if guarded:
        return guarded
    if r.status_code in (403, 404):
        return ctx.unknown(
            f"Pinterest blocked or changed the endpoint (HTTP {r.status_code})",
            reason="blocked",
            evidence=f"pinterest:{r.status_code}",
        )
    data = ctx.json(r)
    resource = data.get("resource_response") if isinstance(data, dict) else None
    exists = resource.get("data") if isinstance(resource, dict) else None
    if exists is True:
        return ctx.registered(
            "e-mail already registered with Pinterest",
            confidence=0.94,
            evidence="pinterest:exists=true",
        )
    if exists is False:
        return ctx.not_registered(
            "no Pinterest account uses this address",
            confidence=0.92,
            evidence="pinterest:exists=false",
        )
    return ctx.unknown("unexpected Pinterest payload", reason="ambiguous")


@site(
    "snapchat",
    "snapchat.com",
    "social",
    "login_api",
    "Snapchat Merlin login probe (legacy flow; reports unknown if the flow changed).",
    base_confidence=0.86,
)
async def snapchat(ctx: CheckContext):
    page = await ctx.client.get(
        "https://accounts.snapchat.com/accounts/login",
        headers={"Accept": "text/html,application/xhtml+xml"},
        follow_redirects=True,
    )
    guarded = ctx.guard(page, what="Snapchat")
    if guarded:
        return guarded
    xsrf_match = re.search(r'data-xsrf="([^"]+)"', page.text)
    client_match = re.search(r'data-web-client-id="([^"]+)"', page.text)
    if not xsrf_match or not client_match:
        return ctx.unknown(
            "Snapchat login page no longer exposes the xsrf/web-client-id tokens",
            reason="unsupported",
        )
    xsrf = xsrf_match.group(1)
    web_client_id = client_match.group(1)
    r = await ctx.client.post(
        "https://accounts.snapchat.com/accounts/merlin/login",
        json={"email": ctx.email, "app": "BITMOJI_APP"},
        headers={
            "X-XSRF-TOKEN": xsrf,
            "Content-Type": "application/json",
            "Cookie": f"xsrf_token={xsrf}; web_client_id={web_client_id}",
            "Origin": "https://accounts.snapchat.com",
            "Referer": "https://accounts.snapchat.com/accounts/login",
            "Accept": "*/*",
        },
    )
    guarded = ctx.guard(r, what="Snapchat login")
    if guarded:
        return guarded
    if r.status_code == 204:
        return ctx.not_registered(
            "Snapchat login probe returned 204 (no Snapchat account)",
            confidence=0.82,
            evidence="snapchat:204",
        )
    data = ctx.json(r)
    if isinstance(data, dict) and "hasSnapchat" in data:
        if data.get("hasSnapchat") is True:
            return ctx.registered("Snapchat account exists", confidence=0.87, evidence="snapchat:hasSnapchat=true")
        if data.get("hasSnapchat") is False:
            return ctx.not_registered("no Snapchat account", confidence=0.84, evidence="snapchat:hasSnapchat=false")
    return ctx.unknown("unexpected Snapchat login response", reason="ambiguous")

@site(
    "plurk",
    "plurk.com",
    "social",
    "availability_api",
    "Plurk Users/isEmailFound endpoint.",
    base_confidence=0.92,
)
async def plurk(ctx: CheckContext):
    r = await ctx.client.post(
        "https://www.plurk.com/Users/isEmailFound",
        data={"email": ctx.email},
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "X-Requested-With": "XMLHttpRequest",
            "Origin": "https://www.plurk.com",
            "Referer": "https://www.plurk.com/",
            "Accept": "*/*",
        },
    )
    guarded = ctx.guard(r, what="Plurk")
    if guarded:
        return guarded
    body = r.text.strip().lower()
    if body == "true":
        return ctx.registered("Plurk account exists", confidence=0.92, evidence="plurk:true")
    if body == "false":
        return ctx.not_registered("no Plurk account", confidence=0.9, evidence="plurk:false")
    return ctx.unknown(f"unexpected Plurk response: {snippet(r.text)}", reason="ambiguous")
