"""Username probes from the valid Maigret site catalogue (MIT).

The bundled ``data/maigret_username_sites.json`` holds a subset of Maigret's
non-engine site checks that were validated live: every entry must report a hit
for its ``usernameClaimed`` handle and a miss for its ``usernameUnclaimed``
handle. Entries whose domain is already covered by the ``user-scanner`` or
MailAccess username packs are skipped at load time.
"""

from __future__ import annotations

import json
from pathlib import Path

from .bridge_mailaccess_usernames import MailAccessUsernameEntry
from .models import SiteSpec

_DATA_PATH = Path(__file__).with_name("data") / "maigret_username_sites.json"
_CACHE: list[MailAccessUsernameEntry] | None = None

_VALID_CATEGORIES = {
    "identity",
    "social",
    "community",
    "development",
    "gaming",
    "music",
    "learning",
    "shopping",
    "events",
    "cms",
    "business",
    "jobs",
    "productivity",
    "creator",
    "entertainment",
    "news",
    "media",
    "finance",
    "fitness",
    "sports",
    "travel",
    "dating",
    "hosting",
    "forum",
    "adult",
    "other",
}


def maigret_usernames_available() -> bool:
    return _DATA_PATH.exists()


def load_maigret_username_entries(
    *, exclude_domains: set[str] | None = None, include_adult: bool = True
) -> list[MailAccessUsernameEntry]:
    global _CACHE
    if _CACHE is None:
        entries: list[MailAccessUsernameEntry] = []
        if _DATA_PATH.exists():
            try:
                payload = json.loads(_DATA_PATH.read_text(encoding="utf-8"))
                definitions = payload.get("sites", []) if isinstance(payload, dict) else []
            except Exception:
                definitions = []
            seen_ids: set[str] = set()
            seen_domains: set[str] = set()
            for site in definitions:
                if not isinstance(site, dict):
                    continue
                site_id = str(site.get("id") or "").strip()
                domain = str(site.get("domain") or "").strip().lower().removeprefix("www.")
                if not site_id or not domain or site_id in seen_ids or domain in seen_domains:
                    continue
                seen_ids.add(site_id)
                seen_domains.add(domain)
                category = str(site.get("category") or "other").lower()
                if category not in _VALID_CATEGORIES:
                    category = "other"
                site = dict(site)
                site.setdefault("source_label", "maigret")
                spec = SiteSpec(
                    name=site_id,
                    domain=domain,
                    category=category,
                    method="username_url",
                    description="Username probe from the validated Maigret catalogue.",
                    source="maigret-username",
                    adult=category == "adult" or bool(site.get("adult")),
                    tags=("username", "maigret"),
                    base_confidence=0.68,
                )
                entries.append(MailAccessUsernameEntry(spec=spec, site=site))
        _CACHE = entries
    excluded = {d.lower().removeprefix("www.") for d in (exclude_domains or set())}
    result: list[MailAccessUsernameEntry] = []
    seen_domains: set[str] = set()
    for entry in _CACHE:
        if entry.spec.domain in excluded or entry.spec.domain in seen_domains:
            continue
        if entry.spec.adult and not include_adult:
            continue
        seen_domains.add(entry.spec.domain)
        result.append(entry)
    return result
