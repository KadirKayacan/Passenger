"""Identity / e-mail provider account checks."""

from __future__ import annotations

import re
from datetime import datetime, timezone

from ..context import CheckContext
from ..registry import site, verifier
from ..utils import NEUTRAL_UA, md5, sha256

PROTON_DOMAINS = {"proton.me", "protonmail.com", "protonmail.ch", "pm.me"}


@site(
    "gravatar",
    "gravatar.com",
    "identity",
    "profile_api",
    "Gravatar public profile lookup by e-mail hash (MD5 / SHA-256).",
    base_confidence=0.98,
)
async def gravatar(ctx: CheckContext):
    hashed = md5(ctx.email)
    r = await ctx.client.get(f"https://en.gravatar.com/{hashed}.json", headers={"Accept": "application/json"})
    guarded = ctx.guard(r, what="Gravatar")
    if guarded:
        return guarded
    if r.status_code == 404:
        return ctx.not_registered(
            "no Gravatar profile (HTTP 404)", confidence=0.97, evidence="gravatar:md5:404"
        )
    if r.status_code != 200:
        return ctx.unknown(f"unexpected Gravatar status HTTP {r.status_code}", reason="ambiguous")
    data = ctx.json(r)
    entry = None
    if isinstance(data, dict):
        entries = data.get("entry")
        if isinstance(entries, list) and entries:
            entry = entries[0]
    if not isinstance(entry, dict):
        return ctx.unknown("Gravatar returned 200 without a profile entry", reason="ambiguous")
    name_obj = entry.get("name")
    full_name = name_obj.get("formatted") if isinstance(name_obj, dict) else None
    extra: dict[str, object] = {
        "display_name": entry.get("displayName"),
        "profile_url": entry.get("profileUrl"),
        "username": entry.get("preferredUsername"),
        "avatar": entry.get("thumbnailUrl"),
        "about": entry.get("aboutMe"),
        "location": entry.get("currentLocation"),
        "full_name": full_name,
    }

    def _values(items):
        values = []
        if isinstance(items, list):
            for item in items:
                if isinstance(item, dict):
                    value = item.get("value") or item.get("url") or item.get("href")
                else:
                    value = item
                if isinstance(value, str) and value.strip():
                    values.append(value.strip())
        return values or None

    accounts = entry.get("accounts")
    if isinstance(accounts, list) and accounts:
        extra["accounts"] = accounts
        extra["linked_accounts"] = accounts
    urls = _values(entry.get("urls"))
    if urls:
        extra["urls"] = urls
    phones = _values(entry.get("phoneNumbers"))
    if phones:
        extra["phone_numbers"] = phones
    emails = _values(entry.get("emails"))
    if emails:
        extra["other_emails"] = emails
    photos = _values(entry.get("photos"))
    if photos:
        extra["photos"] = photos

    parts = []
    if extra["display_name"]:
        parts.append(f"name: {extra['display_name']}")
    if extra["username"]:
        parts.append(f"username: {extra['username']}")
    if extra["profile_url"]:
        parts.append(f"profile: {extra['profile_url']}")
    if accounts:
        parts.append(f"linked accounts: {len(accounts)}")
    if phones:
        parts.append(f"phone: {phones[0]}")
    if urls:
        parts.append(f"links: {len(urls)}")
    return ctx.registered(
        "; ".join(parts) or "Gravatar profile exists",
        confidence=0.98,
        evidence="gravatar:md5:200:entry",
        profile_url=extra["profile_url"],
        extra={k: v for k, v in extra.items() if v},
    )


@verifier("gravatar")
async def gravatar_verify(ctx: CheckContext):
    hashed = sha256(ctx.email)
    r = await ctx.client.get(
        f"https://secure.gravatar.com/{hashed}.json", headers={"Accept": "application/json"}
    )
    guarded = ctx.guard(r, what="Gravatar verify")
    if guarded:
        return guarded
    if r.status_code == 200:
        data = ctx.json(r)
        entries = data.get("entry") if isinstance(data, dict) else None
        if isinstance(entries, list) and entries:
            return ctx.registered("SHA-256 profile confirmed", confidence=0.98, evidence="gravatar:sha256:200")
        return ctx.unknown("unexpected Gravatar verify payload", reason="ambiguous")
    if r.status_code == 404:
        return ctx.not_registered("SHA-256 profile missing", confidence=0.97, evidence="gravatar:sha256:404")
    return ctx.unknown(f"Gravatar verify HTTP {r.status_code}", reason="ambiguous")


@site(
    "microsoft",
    "microsoft.com",
    "identity",
    "login_api",
    "Microsoft account existence via the GetCredentialType sign-in endpoint.",
    base_confidence=0.96,
)
async def microsoft(ctx: CheckContext):
    r = await ctx.client.post(
        "https://login.microsoftonline.com/common/GetCredentialType",
        json={"Username": ctx.email, "SendSAM": False},
        headers={
            "Origin": "https://login.microsoftonline.com",
            "Referer": "https://login.microsoftonline.com/",
            "Accept": "application/json",
        },
    )
    guarded = ctx.guard(r, what="Microsoft")
    if guarded:
        return guarded
    data = ctx.json(r)
    if not isinstance(data, dict) or "IfExistsResult" not in data:
        return ctx.unknown(f"unexpected Microsoft response (HTTP {r.status_code})", reason="ambiguous")
    throttle = data.get("ThrottleStatus")
    if throttle not in (None, 0):
        return ctx.unknown(f"Microsoft throttled the request (ThrottleStatus={throttle})", reason="rate_limited")
    exists = data.get("IfExistsResult")
    if exists == 0:
        return ctx.registered(
            "Microsoft account exists", confidence=0.96, evidence="microsoft:IfExistsResult=0"
        )
    if exists == 1:
        return ctx.not_registered(
            "no Microsoft account for this address",
            confidence=0.95,
            evidence="microsoft:IfExistsResult=1",
        )
    return ctx.unknown(f"unexpected IfExistsResult={exists}", reason="ambiguous")


@site(
    "firefox",
    "accounts.firefox.com",
    "identity",
    "account_api",
    "Mozilla / Firefox Account existence via the FxA status endpoint (HTTP/2).",
    base_confidence=0.98,
)
async def firefox(ctx: CheckContext):
    r = await ctx.client.post(
        "https://api.accounts.firefox.com/v1/account/status",
        json={"email": ctx.email},
        headers={
            # FxA deliberately rejects browser-like UAs on this endpoint.
            "User-Agent": NEUTRAL_UA,
            "Accept": "*/*",
            "Content-Type": "application/json",
        },
    )
    guarded = ctx.guard(r, what="Mozilla account")
    if guarded:
        return guarded
    if r.status_code == 406:
        return ctx.unknown(
            "endpoint requires HTTP/2 or rejected the request (HTTP 406)",
            reason="unsupported",
            evidence="firefox:406",
        )
    if r.status_code != 200:
        return ctx.unknown(f"unexpected Mozilla account status HTTP {r.status_code}", reason="ambiguous")
    data = ctx.json(r)
    exists = data.get("exists") if isinstance(data, dict) else None
    if exists is True:
        return ctx.registered("Mozilla / Firefox account exists", confidence=0.98, evidence="fxa:exists=true")
    if exists is False:
        return ctx.not_registered("no Mozilla / Firefox account", confidence=0.97, evidence="fxa:exists=false")
    return ctx.unknown("unexpected Mozilla account payload", reason="ambiguous")


@site(
    "protonmail",
    "proton.me",
    "identity",
    "pgp_key_api",
    "Proton Mail public key lookup (WKD-like PKS). Strongest for Proton domains.",
    base_confidence=0.97,
)
async def protonmail(ctx: CheckContext):
    r = await ctx.client.get(
        "https://api.protonmail.ch/pks/lookup",
        params={"op": "index", "search": ctx.email},
        headers={"Accept": "*/*"},
    )
    guarded = ctx.guard(r, what="Proton Mail")
    if guarded:
        return guarded
    if r.status_code != 200:
        return ctx.unknown(f"unexpected Proton PKS status HTTP {r.status_code}", reason="ambiguous")
    body = r.text
    is_proton_domain = ctx.domain in PROTON_DOMAINS
    if "info:1:1" in body:
        detail_parts = []
        extra: dict[str, object] = {}
        uid_match = re.search(r"^uid:([^:]*):([^:]*):([^:]*):([^:]*):", body, re.MULTILINE)
        if uid_match:
            uid = uid_match.group(1).encode().decode("unicode_escape", errors="ignore")
            extra["uid"] = uid
            if uid:
                detail_parts.append(f"uid: {uid[:120]}")
        pub_match = re.search(r"^pub:([^:]*):([^:]*):(\d+):(\d+):", body, re.MULTILINE)
        if pub_match:
            algorithm, bits = pub_match.group(1), pub_match.group(2)
            timestamp = int(pub_match.group(4))
            try:
                created = datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                extra["key_created"] = created
                detail_parts.append(f"PGP key since {created}")
            except Exception:
                pass
            if bits:
                detail_parts.append(f"key {algorithm}/{bits}")
        confidence = 0.96 if is_proton_domain else 0.88
        return ctx.registered(
            "; ".join(detail_parts) or "public PGP key published",
            confidence=confidence,
            evidence="proton:pks:info:1:1",
            extra=extra,
        )
    if "info:1:0" in body:
        if is_proton_domain:
            return ctx.not_registered(
                "no Proton account (no key material for this Proton address)",
                confidence=0.94,
                evidence="proton:pks:info:1:0",
            )
        return ctx.unknown(
            "no public PGP key found; inconclusive for non-Proton domains",
            reason="ambiguous",
            evidence="proton:pks:info:1:0",
        )
    return ctx.unknown("unexpected Proton PKS response", reason="ambiguous")


@site(
    "adobe",
    "adobe.com",
    "identity",
    "login_api",
    "Adobe account existence via the sign-in accounts endpoint.",
    base_confidence=0.96,
)
async def adobe(ctx: CheckContext):
    r = await ctx.client.post(
        "https://auth.services.adobe.com/signin/v2/users/accounts",
        json={"username": ctx.email, "usernameType": "EMAIL"},
        headers={"X-Ims-Clientid": "homepage_milo", "Content-Type": "application/json"},
    )
    guarded = ctx.guard(r, what="Adobe")
    if guarded:
        return guarded
    if r.status_code == 403:
        return ctx.unknown("Adobe rejected the request (HTTP 403)", reason="blocked")
    if r.status_code != 200:
        return ctx.unknown(f"unexpected Adobe status HTTP {r.status_code}", reason="ambiguous")
    data = ctx.json(r)
    if not isinstance(data, list):
        return ctx.unknown("unexpected Adobe payload", reason="ambiguous")
    if not data:
        return ctx.not_registered("no Adobe account", confidence=0.95, evidence="adobe:accounts=[]")
    account = data[0] if isinstance(data[0], dict) else {}
    methods = [
        m.get("id")
        for m in account.get("authenticationMethods", [])
        if isinstance(m, dict) and m.get("id")
    ]
    status_code = (account.get("status") or {}).get("code") if isinstance(account.get("status"), dict) else None
    parts = []
    if account.get("type"):
        parts.append(f"type: {account['type']}")
    if status_code:
        parts.append(f"status: {status_code}")
    if methods:
        parts.append(f"auth: {', '.join(methods)}")
    return ctx.registered(
        "; ".join(parts) or "Adobe account exists",
        confidence=0.96,
        evidence="adobe:accounts:non-empty",
        extra={"authentication_methods": methods, "account_type": account.get("type"), "status": status_code},
    )


@site(
    "behance",
    "behance.net",
    "creator",
    "adobe_id_api",
    "Behance accounts are Adobe IDs; existence is checked through Adobe's sign-in accounts endpoint.",
    base_confidence=0.9,
)
async def behance(ctx: CheckContext):
    r = await ctx.client.post(
        "https://auth.services.adobe.com/signin/v2/users/accounts",
        json={"username": ctx.email, "usernameType": "EMAIL"},
        headers={
            "x-ims-clientid": "BehanceWebSusi1",
            "Origin": "https://auth.services.adobe.com",
            "Referer": "https://www.behance.net/",
            "Accept": "application/json",
            "Content-Type": "application/json",
        },
    )
    guarded = ctx.guard(r, what="Behance/Adobe ID")
    if guarded:
        return guarded
    if r.status_code in (401, 403):
        return ctx.unknown(
            f"Adobe ID endpoint rejected the request (HTTP {r.status_code})",
            reason="blocked",
            evidence=f"behance:{r.status_code}",
        )
    if r.status_code != 200:
        return ctx.unknown(f"unexpected Adobe ID status HTTP {r.status_code}", reason="ambiguous")
    data = ctx.json(r)
    if not isinstance(data, list):
        return ctx.unknown("unexpected Adobe ID payload", reason="ambiguous")
    if not data:
        return ctx.not_registered(
            "no Adobe ID for this address; Behance account not found",
            confidence=0.89,
            evidence="behance:adobe_accounts=[]",
        )
    account = data[0] if isinstance(data[0], dict) else {}
    methods = [
        m.get("id")
        for m in account.get("authenticationMethods", [])
        if isinstance(m, dict) and m.get("id")
    ]
    return ctx.registered(
        "Adobe ID exists (covers Behance)" + (f"; auth: {', '.join(methods)}" if methods else ""),
        confidence=0.9,
        evidence="behance:adobe_accounts:non-empty",
        extra={"authentication_methods": methods},
    )
