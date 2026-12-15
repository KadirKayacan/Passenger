"""Optional compatibility bridge for the legacy ``holehe`` module pack.

If ``holehe`` is installed, its 120+ community modules are imported and exposed
as regular Passenger sites (``source="holehe"``). Native Passenger modules
always take precedence for sites that exist in both. Because legacy modules
are less precise (some report "not registered" for any unexpected response),
their verdicts receive lower confidence and can be filtered out with
``--source native``.
"""

from __future__ import annotations

import importlib
import importlib.util
import pkgutil
from typing import Any

from .context import CheckContext
from .models import Outcome
from .registry import SiteEntry
from .models import SiteSpec

# Factual name -> domain table matching the holehe module pack.
_HOLEHE_DOMAINS: dict[str, str] = {
    "aboutme": "about.me", "adobe": "adobe.com", "amazon": "amazon.com", "amocrm": "amocrm.com",
    "anydo": "any.do", "archive": "archive.org", "armurerieauxerre": "armurerie-auxerre.com", "atlassian": "atlassian.com",
    "axonaut": "axonaut.com", "babeshows": "babeshows.co.uk", "badeggsonline": "badeggsonline.com", "biosmods": "bios-mods.com",
    "biotechnologyforums": "biotechnologyforums.com", "bitmoji": "bitmoji.com", "blablacar": "blablacar.com", "blackworldforum": "blackworldforum.com",
    "blip": "blip.fm", "blitzortung": "forum.blitzortung.org", "bluegrassrivals": "bluegrassrivals.com", "bodybuilding": "bodybuilding.com",
    "buymeacoffee": "buymeacoffee.com", "cambridgemt": "discussion.cambridge-mt.com", "caringbridge": "caringbridge.org", "chinaphonearena": "chinaphonearena.com",
    "clashfarmer": "clashfarmer.com", "codecademy": "codecademy.com", "codeigniter": "forum.codeigniter.com", "codepen": "codepen.io",
    "coroflot": "coroflot.com", "cpaelites": "cpaelites.com", "cpahero": "cpahero.com", "cracked_to": "cracked.to",
    "crevado": "crevado.com", "deliveroo": "deliveroo.com", "demonforums": "demonforums.net", "devrant": "devrant.com",
    "diigo": "diigo.com", "discord": "discord.com", "docker": "docker.com", "dominosfr": "dominos.fr",
    "ebay": "ebay.com", "ello": "ello.co", "envato": "envato.com", "eventbrite": "eventbrite.com",
    "evernote": "evernote.com", "fanpop": "fanpop.com", "firefox": "firefox.com", "flickr": "flickr.com",
    "freelancer": "freelancer.com", "freiberg": "drachenhort.user.stunet.tu-freiberg.de", "garmin": "garmin.com", "github": "github.com",
    "google": "google.com", "gravatar": "gravatar.com", "hubspot": "hubspot.com", "imgur": "imgur.com",
    "insightly": "insightly.com", "instagram": "instagram.com", "issuu": "issuu.com", "koditv": "forum.kodi.tv",
    "komoot": "komoot.com", "laposte": "laposte.fr", "lastfm": "last.fm", "lastpass": "lastpass.com",
    "mail_ru": "mail.ru", "mybb": "community.mybb.com", "myspace": "myspace.com", "nattyornot": "nattyornotforum.nattyornot.com",
    "naturabuy": "naturabuy.fr", "ndemiccreations": "forum.ndemiccreations.com", "nextpvr": "forums.nextpvr.com", "nike": "nike.com",
    "nimble": "nimble.com", "nocrm": "nocrm.io", "nutshell": "nutshell.com", "odnoklassniki": "ok.ru",
    "office365": "office365.com", "onlinesequencer": "onlinesequencer.net", "parler": "parler.com", "patreon": "patreon.com",
    "pinterest": "pinterest.com", "pipedrive": "pipedrive.com", "plurk": "plurk.com", "pornhub": "pornhub.com",
    "protonmail": "protonmail.ch", "quora": "quora.com", "rambler": "rambler.ru", "redtube": "redtube.com",
    "replit": "replit.com", "rocketreach": "rocketreach.co", "samsung": "samsung.com", "seoclerks": "seoclerks.com",
    "sevencups": "7cups.com", "smule": "smule.com", "snapchat": "snapchat.com", "soundcloud": "soundcloud.com",
    "sporcle": "sporcle.com", "spotify": "spotify.com", "strava": "strava.com", "taringa": "taringa.net",
    "teamleader": "teamleader.eu", "teamtreehouse": "teamtreehouse.com", "tellonym": "tellonym.me", "thecardboard": "thecardboard.org",
    "therianguide": "forums.therian-guide.com", "thevapingforum": "thevapingforum.com", "tumblr": "tumblr.com", "tunefind": "tunefind.com",
    "twitter": "twitter.com", "venmo": "venmo.com", "vivino": "vivino.com", "voxmedia": "voxmedia.com",
    "vrbo": "vrbo.com", "vsco": "vsco.co", "wattpad": "wattpad.com", "wordpress": "wordpress.com",
    "xing": "xing.com", "xnxx": "xnxx.com", "xvideos": "xvideos.com", "yahoo": "yahoo.com",
    "zoho": "zoho.com",
}

# Legacy modules whose verdicts were found to be unreliable (e.g. a broken
# endpoint or a deterministic wildcard oracle) are deliberately excluded.
_LEGACY_BLOCKLIST = {"office365", "flickr", "samsung", "evernote", "rocketreach"}

_CATEGORY_MAP = {
    "cms": "cms",
    "company": "business",
    "crm": "business",
    "crowfunding": "finance",
    "forum": "forum",
    "jobs": "business",
    "learning": "learning",
    "mails": "identity",
    "medias": "media",
    "medical": "other",
    "music": "music",
    "osint": "other",
    "payment": "finance",
    "porn": "adult",
    "productivity": "productivity",
    "products": "events",
    "programing": "development",
    "real_estate": "shopping",
    "shopping": "shopping",
    "social_media": "social",
    "software": "productivity",
    "sport": "other",
    "transport": "other",
}


def holehe_available() -> bool:
    try:
        return importlib.util.find_spec("holehe") is not None
    except Exception:
        return False


def _format_outcome(ctx: CheckContext, output: dict[str, Any], site_name: str) -> Outcome:
    method = str(output.get("method") or "legacy")
    details: list[str] = []
    if output.get("emailrecovery"):
        details.append(f"recovery: {output['emailrecovery']}")
    if output.get("phoneNumber"):
        details.append(f"phone: {output['phoneNumber']}")
    others = output.get("others")
    if isinstance(others, dict):
        for key, value in others.items():
            if value not in (None, ""):
                details.append(f"{key}: {value}")
    detail = "; ".join(details) or None
    structured: dict[str, Any] = {}
    if output.get("emailrecovery"):
        structured["email_recovery"] = output["emailrecovery"]
    if output.get("phoneNumber"):
        structured["phone"] = output["phoneNumber"]
    if isinstance(others, dict):
        for key, value in others.items():
            if value not in (None, ""):
                structured[str(key)] = value
    extra = {"fields": structured} if structured else None
    if output.get("rateLimit"):
        return ctx.unknown(
            "legacy module reports rate limit / blocked",
            reason="rate_limited",
            evidence=f"holehe:{method}:rateLimit",
        )
    exists = output.get("exists")
    if exists is True and not output.get("rateLimit"):
        return ctx.registered(
            detail or f"legacy module {site_name} reports the account exists",
            confidence=0.78,
            evidence=f"holehe:{method}:exists=true",
            extra=extra,
        )
    if exists is False and not output.get("rateLimit"):
        # Legacy modules frequently treat unexpected responses as "not exists",
        # so negatives get a deliberately lower confidence.
        return ctx.not_registered(
            detail or f"legacy module {site_name} reports no account",
            confidence=0.64,
            evidence=f"holehe:{method}:exists=false",
            extra=extra,
        )
    return ctx.unknown("legacy module returned an inconclusive result", reason="ambiguous", evidence=f"holehe:{method}")


def load_holehe_entries(*, include_adult: bool = True) -> list[SiteEntry]:
    """Return SiteEntry objects for every importable holehe module."""

    if not holehe_available():
        return []
    try:
        from holehe import modules as holehe_modules
    except Exception:
        return []

    entries: list[SiteEntry] = []
    seen: set[str] = set()
    module_infos = sorted(
        (
            info
            for info in pkgutil.walk_packages(holehe_modules.__path__, f"{holehe_modules.__name__}.")
            if not info.ispkg
        ),
        key=lambda info: info.name,
    )
    for info in module_infos:
        parts = info.name.split(".")
        if len(parts) < 3:
            continue
        folder, site_name = parts[-2], parts[-1]
        if site_name.startswith("_") or site_name in seen or site_name in _LEGACY_BLOCKLIST:
            continue
        try:
            mod = importlib.import_module(info.name)
        except Exception:
            continue
        fn = getattr(mod, site_name, None)
        if not callable(fn):
            continue
        seen.add(site_name)

        category = _CATEGORY_MAP.get(folder, "other")
        adult = category == "adult"
        if adult and not include_adult:
            continue
        spec = SiteSpec(
            name=site_name,
            domain=_HOLEHE_DOMAINS.get(site_name, f"{site_name.replace('_', '')}.com"),
            category=category,
            method="legacy",
            description=f"Legacy holehe module ({folder}.{site_name}); lower confidence, verify positives.",
            source="holehe",
            adult=adult,
            tags=("legacy",),
            base_confidence=0.85,
        )

        def make_check(holehe_fn: Any, name: str):
            async def check(ctx: CheckContext) -> Outcome:
                out: list[dict[str, Any]] = []
                await holehe_fn(ctx.email, ctx.client, out)
                if not out:
                    return ctx.unknown("legacy module returned no result", reason="no_result")
                return _format_outcome(ctx, out[0], name)

            return check

        entries.append(SiteEntry(spec=spec, check=make_check(fn, site_name)))
    return entries
