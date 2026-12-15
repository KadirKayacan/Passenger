"""E-mail validation, normalization, MX/DNS preflight and provider intel."""

from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import httpx

from .utils import NEUTRAL_UA

try:
    import dns.asyncresolver
    import dns.exception
    import dns.resolver
except Exception:  # pragma: no cover - dnspython is a declared dependency
    dns = None  # type: ignore[assignment]

EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$"
)

GMAIL_DOMAINS = {"gmail.com", "googlemail.com"}
PLUS_ALIAS_DOMAINS = {
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "msn.com",
    "icloud.com",
    "me.com",
    "mac.com",
    "proton.me",
    "protonmail.com",
    "protonmail.ch",
    "pm.me",
    "fastmail.com",
    "fastmail.fm",
    "hey.com",
    "yandex.ru",
    "yandex.com",
    "tuta.com",
    "tutanota.com",
    "tutanota.de",
}

PROVIDER_DOMAINS = [
    (("gmail.com", "googlemail.com"), "Google Gmail"),
    (("outlook.com", "hotmail.com", "live.com", "msn.com", "passport.com"), "Microsoft Outlook/Hotmail"),
    (("yahoo.com", "ymail.com", "rocketmail.com", "yahoo.co.uk", "yahoo.fr", "yahoo.de", "yahoo.com.tr"), "Yahoo Mail"),
    (("icloud.com", "me.com", "mac.com"), "Apple iCloud"),
    (("proton.me", "protonmail.com", "protonmail.ch", "pm.me"), "Proton Mail"),
    (("yandex.ru", "yandex.com", "ya.ru", "yandex.com.tr"), "Yandex Mail"),
    (("mail.ru", "inbox.ru", "list.ru", "bk.ru", "internet.ru"), "Mail.ru / VK"),
    (("zoho.com", "zoho.eu", "zohomail.com"), "Zoho Mail"),
    (("gmx.com", "gmx.net", "gmx.de", "gmx.org"), "GMX"),
    (("fastmail.com", "fastmail.fm"), "Fastmail"),
    (("tuta.com", "tutanota.com", "tutanota.de"), "Tuta"),
    (("hey.com",), "HEY"),
    (("qq.com", "foxmail.com"), "QQ Mail"),
    (("163.com", "126.com", "yeah.net"), "NetEase Mail"),
    (("seznam.cz",), "Seznam"),
    (("web.de",), "WEB.DE"),
]

MX_PROVIDER_HINTS = [
    ("google.com", "Google Workspace"),
    ("googlemail.com", "Google Workspace"),
    ("outlook.com", "Microsoft 365"),
    ("protection.outlook.com", "Microsoft 365"),
    ("hotmail.com", "Microsoft 365"),
    ("yahoodns.net", "Yahoo Mail"),
    ("protonmail.ch", "Proton Mail"),
    ("proton.me", "Proton Mail"),
    ("icloud.com", "Apple iCloud"),
    ("yandex.net", "Yandex Mail"),
    ("mail.ru", "Mail.ru / VK"),
    ("zoho.com", "Zoho Mail"),
    ("zoho.eu", "Zoho Mail"),
    ("gmx.net", "GMX"),
    ("messagingengine.com", "Fastmail"),
    ("tutanota.de", "Tuta"),
    ("qq.com", "QQ Mail"),
    ("mimecast.com", "Mimecast gateway"),
    ("pphosted.com", "Proofpoint gateway"),
    ("barracudanetworks.com", "Barracuda gateway"),
]

ROLE_LOCAL_PARTS = {
    "admin", "administrator", "info", "support", "sales", "contact", "hello",
    "help", "billing", "accounts", "accounting", "hr", "jobs", "careers", "press",
    "media", "marketing", "office", "mail", "postmaster", "webmaster", "hostmaster",
    "abuse", "security", "noc", "root", "team", "service", "services", "enquiries",
    "inquiries", "privacy", "legal", "finance", "ops", "operations", "it", "dev",
    "developer", "developers", "noreply", "no-reply", "donotreply", "notifications",
}

COMMON_TYPOS = {
    "gmial.com": "gmail.com",
    "gamil.com": "gmail.com",
    "gmai.com": "gmail.com",
    "gmail.co": "gmail.com",
    "gmail.con": "gmail.com",
    "gnail.com": "gmail.com",
    "hotmial.com": "hotmail.com",
    "hotmal.com": "hotmail.com",
    "hotmail.co": "hotmail.com",
    "outlok.com": "outlook.com",
    "outllok.com": "outlook.com",
    "yaho.com": "yahoo.com",
    "yahooo.com": "yahoo.com",
    "yandex.com.tr": "yandex.com.tr",
    "iclod.com": "icloud.com",
    "protonmal.com": "protonmail.com",
}


def normalize_email(raw: str) -> str:
    return raw.strip().strip("<>").strip()


def validate_syntax(email: str) -> tuple[bool, str | None]:
    if not email or len(email) > 254:
        return False, "empty or too long"
    if email.count("@") != 1:
        return False, "must contain exactly one @"
    local, domain = email.rsplit("@", 1)
    if not local or len(local) > 64:
        return False, "local part invalid"
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return False, "local part has invalid dot placement"
    if not EMAIL_RE.match(email):
        return False, "invalid characters or domain"
    if domain.lower() in {"localhost", "example.invalid"}:
        return False, "not a real domain"
    return True, None


def canonical_email(email: str) -> str:
    """Return the provider-canonical alias (plus-addressing / Gmail dots)."""

    email = normalize_email(email).lower()
    local, sep, domain = email.rpartition("@")
    if not sep:
        return email
    if domain in GMAIL_DOMAINS:
        local = local.split("+", 1)[0].replace(".", "")
        return f"{local}@gmail.com"
    if domain in PLUS_ALIAS_DOMAINS and "+" in local:
        local = local.split("+", 1)[0]
    return f"{local}@{domain}"


def alias_variants(email: str) -> list[str]:
    """Original address plus canonical alias when they differ."""

    original = normalize_email(email).lower()
    canonical = canonical_email(original)
    return [original] if canonical == original else [original, canonical]


@lru_cache(maxsize=1)
def _disposable_set() -> frozenset[str]:
    path = Path(__file__).with_name("data") / "disposable_domains.txt"
    try:
        with path.open("r", encoding="utf-8", errors="ignore") as fh:
            return frozenset(
                line.strip().lower()
                for line in fh
                if line.strip() and not line.startswith("#")
            )
    except Exception:
        return frozenset()


def is_disposable(domain: str) -> bool:
    domain = domain.lower().strip(".")
    domains = _disposable_set()
    if domain in domains:
        return True
    parts = domain.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in domains:
            return True
    return False


def is_role_account(local_part: str) -> bool:
    return local_part.lower().split("+", 1)[0] in ROLE_LOCAL_PARTS


def provider_for_domain(domain: str) -> str | None:
    domain = domain.lower()
    for domains, label in PROVIDER_DOMAINS:
        if domain in domains:
            return label
    return None


def provider_from_mx(host: str) -> str | None:
    host = host.lower().rstrip(".")
    for suffix, label in MX_PROVIDER_HINTS:
        if host == suffix or host.endswith("." + suffix):
            return label
    return None


def typo_suggestion(domain: str) -> str | None:
    return COMMON_TYPOS.get(domain.lower())


async def mx_lookup(domain: str, timeout: float = 5.0) -> dict[str, object]:
    """Resolve MX records (with implicit-MX fallback to A/AAAA)."""

    info: dict[str, object] = {
        "domain": domain,
        "has_mx": False,
        "implicit_mx": False,
        "mx": [],
        "provider": None,
        "error": None,
    }
    if dns is None:
        info["error"] = "dnspython not installed"
        return info
    resolver = dns.asyncresolver.Resolver(configure=True)
    resolver.lifetime = timeout
    resolver.timeout = min(timeout, 4.0)
    try:
        answers = await resolver.resolve(domain, "MX")
        records = sorted(
            ((int(r.preference), str(r.exchange).rstrip(".")) for r in answers),
            key=lambda item: item[0],
        )
        info["mx"] = [{"preference": pref, "host": host} for pref, host in records]
        info["has_mx"] = bool(records)
        for _, host in records:
            provider = provider_from_mx(host)
            if provider:
                info["provider"] = provider
                break
        if info["provider"] is None:
            info["provider"] = provider_for_domain(domain)
        return info
    except dns.resolver.NXDOMAIN:
        info["error"] = "domain does not exist (NXDOMAIN)"
        return info
    except dns.resolver.NoAnswer:
        pass
    except dns.resolver.NoNameservers:
        info["error"] = "no nameservers answered"
        return info
    except (dns.exception.Timeout, TimeoutError):
        info["error"] = "DNS timeout"
        return info
    except Exception as exc:  # pragma: no cover - network dependent
        info["error"] = f"DNS error: {type(exc).__name__}"
        return info

    # RFC 5321 allows mail delivery via an A/AAAA record when no MX exists.
    for rrtype in ("A", "AAAA"):
        try:
            await resolver.resolve(domain, rrtype)
            info["has_mx"] = True
            info["implicit_mx"] = True
            info["provider"] = provider_for_domain(domain)
            return info
        except Exception:
            continue
    info["error"] = "no MX or address records (domain cannot receive mail)"
    return info


async def _dns_records(domain: str, timeout: float = 5.0) -> dict[str, object]:
    """Collect SPF / DMARC / NS records (best effort, never raises)."""

    info: dict[str, object] = {
        "spf": [],
        "dmarc": [],
        "dmarc_policy": None,
        "ns": [],
        "txt_count": 0,
        "error": None,
    }
    if dns is None:
        info["error"] = "dnspython not installed"
        return info
    resolver = dns.asyncresolver.Resolver(configure=True)
    resolver.lifetime = timeout
    resolver.timeout = min(timeout, 4.0)

    async def txt(name: str) -> list[str]:
        try:
            answers = await resolver.resolve(name, "TXT")
        except Exception:
            return []
        values: list[str] = []
        for record in answers:
            try:
                strings = getattr(record, "strings", None)
                if strings is not None:
                    raw = b"".join(strings)
                    values.append(raw.decode("utf-8", "ignore"))
                else:
                    values.append(str(record).strip('"'))
            except Exception:
                values.append(str(record))
        return values

    try:
        dom_txt, dmarc_txt = await asyncio.gather(txt(domain), txt(f"_dmarc.{domain}"))
        info["txt_count"] = len(dom_txt)
        spf = [t.strip() for t in dom_txt if t.strip().lower().startswith("v=spf1")]
        dmarc = [t.strip() for t in dmarc_txt if t.strip().lower().startswith("v=dmarc1")]
        info["spf"] = spf[:3]
        info["dmarc"] = dmarc[:3]
        if dmarc:
            match = re.search(r"\bp\s*=\s*(none|quarantine|reject)", dmarc[0], re.IGNORECASE)
            if match:
                info["dmarc_policy"] = match.group(1).lower()
        try:
            ns_answers = await resolver.resolve(domain, "NS")
            info["ns"] = sorted(str(r.target).rstrip(".").lower() for r in ns_answers)
        except Exception:
            pass
    except Exception as exc:
        info["error"] = f"DNS error: {type(exc).__name__}"
    return info


async def _rdap_lookup(
    domain: str,
    *,
    timeout: float = 6.0,
    proxy: str | None = None,
    insecure: bool = False,
) -> dict[str, object]:
    """Fetch public domain registration data via RDAP (best effort)."""

    out: dict[str, object] = {
        "registrar": None,
        "created": None,
        "expires": None,
        "updated": None,
        "age_days": None,
        "statuses": [],
        "nameservers": [],
        "dnssec": None,
        "error": None,
    }
    try:
        async with httpx.AsyncClient(
            timeout=httpx.Timeout(timeout),
            follow_redirects=True,
            proxy=proxy,
            verify=not insecure,
            headers={"User-Agent": NEUTRAL_UA, "Accept": "application/rdap+json"},
        ) as client:
            r = await client.get(f"https://rdap.org/domain/{domain}")
    except Exception as exc:
        out["error"] = type(exc).__name__
        return out
    if r.status_code != 200:
        out["error"] = "no RDAP record" if r.status_code == 404 else f"HTTP {r.status_code}"
        return out
    try:
        data = r.json()
    except Exception:
        out["error"] = "invalid RDAP JSON"
        return out
    if not isinstance(data, dict):
        out["error"] = "unexpected RDAP payload"
        return out
    events: dict[str, str] = {}
    for event in data.get("events", []) or []:
        if isinstance(event, dict) and event.get("eventAction") and event.get("eventDate"):
            events[str(event["eventAction"]).lower()] = str(event["eventDate"])
    created = events.get("registration")
    out["created"] = created
    out["expires"] = events.get("expiration")
    out["updated"] = events.get("last changed")
    if created:
        try:
            dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
            out["age_days"] = max(0, (datetime.now(timezone.utc) - dt).days)
        except Exception:
            pass
    out["statuses"] = [str(item) for item in (data.get("status") or [])][:8]
    out["nameservers"] = sorted(
        str(n.get("ldhName", "")).lower()
        for n in (data.get("nameservers") or [])
        if isinstance(n, dict) and n.get("ldhName")
    )
    secure_dns = data.get("secureDNS")
    if isinstance(secure_dns, dict):
        out["dnssec"] = bool(secure_dns.get("delegationSigned"))
    registrar = None
    for entity in data.get("entities", []) or []:
        if not isinstance(entity, dict):
            continue
        roles = [str(role).lower() for role in (entity.get("roles") or [])]
        if "registrar" not in roles:
            continue
        vcard = entity.get("vcardArray")
        if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
            for item in vcard[1]:
                if isinstance(item, list) and len(item) >= 4 and item[0] == "fn" and item[3]:
                    registrar = str(item[3])
                    break
        if registrar:
            break
    out["registrar"] = registrar
    return out


async def preflight(
    email: str,
    *,
    check_mx: bool = True,
    proxy: str | None = None,
    insecure: bool = False,
    timeout: float = 6.0,
) -> dict[str, object]:
    """Collect non-intrusive facts about the address before scanning."""

    clean = normalize_email(email)
    valid, err = validate_syntax(clean)
    local, sep, domain = clean.rpartition("@")
    domain = domain.lower()
    canonical = canonical_email(clean)
    data: dict[str, object] = {
        "email": clean,
        "valid_syntax": valid,
        "syntax_error": err,
        "local_part": local,
        "domain": domain,
        "canonical": canonical,
        "has_alias": canonical != clean.lower(),
        "disposable": is_disposable(domain) if sep else False,
        "role_account": is_role_account(local) if sep else False,
        "typo_suggestion": typo_suggestion(domain) if sep else None,
        "provider": provider_for_domain(domain) if sep else None,
        "mx": None,
    }
    if valid and check_mx:
        mx_info = await mx_lookup(domain)
        data["mx"] = mx_info
        if mx_info.get("provider") and not data["provider"]:
            data["provider"] = mx_info["provider"]
        data["deliverable"] = bool(mx_info.get("has_mx"))
        if data["deliverable"]:
            dns_info, rdap_info = await asyncio.gather(
                _dns_records(domain, timeout=min(timeout, 5.0)),
                _rdap_lookup(domain, timeout=timeout, proxy=proxy, insecure=insecure),
            )
            data["dns"] = dns_info
            data["rdap"] = rdap_info
    else:
        data["deliverable"] = None
    return data
