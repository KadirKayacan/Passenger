"""Shopping / marketplace account checks."""

from __future__ import annotations

import httpx
from bs4 import BeautifulSoup

from ..context import CheckContext
from ..registry import site
from ..utils import snippet


@site(
    "envato",
    "envato.com",
    "shopping",
    "availability_api",
    "Envato public validate_email endpoint (204 available / 422 already in use).",
    base_confidence=0.94,
)
async def envato(ctx: CheckContext):
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36"
        ),
        "Accept": "application/json",
        "Content-Type": "application/json",
        "x-client-version": "3.6.0",
        "Origin": "https://elements.envato.com",
        "Referer": "https://elements.envato.com/",
        "Accept-Language": "en-US,en;q=0.9",
    }
    payload = {"language_code": "en", "email": ctx.email}
    # Envato's Imperva WAF rejects HTTP/2 clients with a 403 block page but
    # accepts the same request over HTTP/1.1, so this module uses a dedicated
    # HTTP/1.1 client (still honouring proxy and TLS options).
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(ctx.timeout),
            http2=False,
            proxy=ctx.proxy,
            verify=ctx.verify_tls,
            follow_redirects=False,
            headers={"Accept-Language": "en-US,en;q=0.9"},
        ) as h1:
            r = await h1.post(
                "https://account.envato.com/api/public/validate_email",
                json=payload,
                headers=headers,
            )
    except httpx.TimeoutException:
        return ctx.unknown("Envato request timed out", reason="timeout")
    except httpx.HTTPError as exc:
        return ctx.unknown(f"Envato request failed ({type(exc).__name__})", reason="network_error")
    guarded = ctx.guard(r, what="Envato")
    if guarded:
        return guarded
    if r.status_code == 204:
        return ctx.not_registered(
            "e-mail available on Envato", confidence=0.93, evidence="envato:204"
        )
    if r.status_code == 422:
        data = ctx.json(r)
        message = str(data.get("error_message") or "").lower() if isinstance(data, dict) else r.text.lower()
        if "already in use" in message or "already been taken" in message:
            return ctx.registered(
                "e-mail already in use on Envato",
                confidence=0.94,
                evidence="envato:422:already_in_use",
            )
        return ctx.unknown(
            f"Envato validation failed without a clear reason: {snippet(r.text)}",
            reason="ambiguous",
        )
    if r.status_code == 403:
        return ctx.unknown(
            "Envato blocked the request (HTTP 403)", reason="blocked", evidence="envato:403"
        )
    return ctx.unknown(f"unexpected Envato response (HTTP {r.status_code})", reason="ambiguous")


@site(
    "amazon",
    "amazon.com",
    "shopping",
    "login_api",
    "Amazon sign-in identifier step: detects the password challenge for existing accounts.",
    base_confidence=0.85,
)
async def amazon(ctx: CheckContext):
    signin_url = (
        "https://www.amazon.com/ap/signin?openid.pape.max_auth_age=0"
        "&openid.return_to=https%3A%2F%2Fwww.amazon.com%2F%3F_encoding%3DUTF8"
        "%26ref_%3Dnav_ya_signin&openid.identity=http%3A%2F%2Fspecs.openid.net"
        "%2Fauth%2F2.0%2Fidentifier_select&openid.assoc_handle=usflex"
        "&openid.mode=checkid_setup&openid.claimed_id=http%3A%2F%2Fspecs.openid.net"
        "%2Fauth%2F2.0%2Fidentifier_select&openid.ns=http%3A%2F%2Fspecs.openid.net"
        "%2Fauth%2F2.0&"
    )
    page = await ctx.client.get(
        signin_url,
        headers={
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Referer": "https://www.amazon.com/",
        },
    )
    guarded = ctx.guard(page, what="Amazon")
    if guarded:
        return guarded
    if page.status_code != 200 or "ap/signin" not in str(page.url):
        return ctx.unknown(
            f"Amazon sign-in page unavailable from this network (HTTP {page.status_code})",
            reason="blocked",
            evidence=f"amazon:signin:{page.status_code}",
        )
    soup = BeautifulSoup(page.text, "html.parser")
    form = soup.find("form", {"name": "signIn"}) or soup.find("form")
    if form is None:
        return ctx.unknown("Amazon sign-in form not found", reason="unsupported")
    data = {
        field.get("name"): field.get("value", "")
        for field in form.select("input")
        if field.get("name")
    }
    if "email" not in data and "email" not in {i.get("name") for i in form.select("input")}:
        return ctx.unknown("Amazon sign-in form has no e-mail field", reason="unsupported")
    data["email"] = ctx.email
    r = await ctx.client.post(
        "https://www.amazon.com/ap/signin/",
        data=data,
        headers={
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Referer": str(page.url),
            "Origin": "https://www.amazon.com",
        },
    )
    guarded = ctx.guard(r, what="Amazon signin")
    if guarded:
        return guarded
    if r.status_code != 200:
        return ctx.unknown(
            f"Amazon sign-in step returned HTTP {r.status_code}",
            reason="ambiguous",
            evidence=f"amazon:post:{r.status_code}",
        )
    body_soup = BeautifulSoup(r.text, "html.parser")
    lower = r.text.lower()
    if body_soup.find("div", {"id": "auth-password-missing-alert"}) or (
        body_soup.find("input", {"type": "password"}) is not None and "auth-password" in r.text
    ):
        return ctx.registered(
            "Amazon account exists (password challenge shown)",
            confidence=0.86,
            evidence="amazon:password_challenge",
        )
    if "cannot find an account" in lower or "we cannot find an account with that e-mail address" in lower:
        return ctx.not_registered(
            "Amazon could not find an account for this e-mail",
            confidence=0.88,
            evidence="amazon:account_not_found",
        )
    return ctx.unknown("Amazon response could not be classified", reason="ambiguous")
