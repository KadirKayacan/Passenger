"""Extract structured identity signals from confirmed findings."""

from __future__ import annotations

import re
from typing import Any, Iterable
from urllib.parse import urlparse

from .models import CheckResult, Status


def _norm_key(key: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(key).strip().lower()).strip("_")


_FIELD_GROUPS: dict[str, set[str]] = {
    "usernames": {
        "username", "user_name", "login", "handle", "preferred_username", "preferredusername",
        "screen_name", "screenname", "account_username", "profile_username", "user_handle",
    },
    "display_names": {
        "name", "fullname", "full_name", "display_name", "displayname", "real_name", "realname",
        "first_name", "firstname", "owner_name", "profile_name", "full_username",
    },
    "emails": {
        "email", "email_address", "emailaddress", "email_recovery", "emailrecovery", "recovery",
        "recovery_email", "contact_email", "backup_email", "other_email", "other_emails",
        "alternate_email",
    },
    "phones": {
        "phone", "phone_number", "phonenumber", "phone_numbers", "mobile", "phone_hint",
        "telephone", "phone_recovery",
    },
    "profile_urls": {
        "profile", "profile_url", "profileurl", "html_url", "url", "urls", "link", "web_url",
        "page_url",
    },
    "avatars": {
        "avatar", "avatar_url", "avatarurl", "picture", "profile_picture", "photo", "image",
        "thumbnail", "thumbnail_url", "profile_pic", "photos",
    },
    "locations": {
        "location", "city", "country", "region", "current_location", "currentlocation", "address",
    },
    "bios": {
        "bio", "about", "about_me", "aboutme", "description", "summary", "headline", "tagline",
    },
    "created_dates": {
        "created", "created_at", "createdat", "joined", "join_date", "date_joined", "member_since",
        "create_date", "registration_date", "registered", "date_time_of_the_creation",
        "account_created", "signup_date",
    },
    "linked_accounts": {"accounts", "linked_accounts", "connected_accounts", "verified_accounts"},
}

_KEY_GROUP: dict[str, str] = {}
for _group, _keys in _FIELD_GROUPS.items():
    for _key in _keys:
        _KEY_GROUP[_key] = _group

# Keys that are bookkeeping / already handled structurally.
_SKIP_KEYS = {
    "fields", "media", "verification", "control", "cached", "response", "request", "raw",
    "headers", "cookies", "status_code", "status", "error", "errors", "message",
}
_URL_GROUPS = {"profile_urls", "avatars"}


def _clean(value: Any) -> str | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        cleaned = " ".join(value.split()).strip()
        if not cleaned or cleaned.lower() in {"none", "null", "true", "false", "-", "n/a", "unknown"}:
            return None
        return cleaned[:300]
    return None


def _is_specific_url(value: str) -> bool:
    if not isinstance(value, str):
        return False
    if value.startswith("//"):
        value = "https:" + value
    if not value.lower().startswith(("http://", "https://")):
        return False
    try:
        parsed = urlparse(value)
    except Exception:
        return False
    if not parsed.netloc:
        return False
    if parsed.path in ("", "/") and not parsed.query:
        return False
    return True


def _format_account(item: Any) -> str | None:
    if isinstance(item, str):
        return _clean(item)
    if not isinstance(item, dict):
        return None
    domain = item.get("domain") or item.get("service") or item.get("site") or ""
    username = item.get("username") or item.get("user") or item.get("handle") or ""
    display = item.get("display") or item.get("display_name") or item.get("name") or ""
    url = item.get("url") or item.get("profile_url") or item.get("link") or ""
    verified = item.get("verified")
    left = ": ".join(str(p) for p in (domain, username or display) if p)
    if url:
        left = f"{left} ({url})" if left else str(url)
    if verified is True:
        left += " [verified]"
    return _clean(left)


def extract_findings(
    results: Iterable[CheckResult],
    *,
    exclude_values: set[str] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Collect usernames, names, phones, links, bios and other metadata.

    Values are deduplicated case-insensitively and keep the list of sites that
    reported them. Only confirmed (``registered``) results are considered.
    """

    exclude = {str(v).strip().lower() for v in (exclude_values or set()) if v}
    buckets: dict[str, dict[str, dict[str, Any]]] = {g: {} for g in _FIELD_GROUPS}
    buckets["details"] = {}

    def add(group: str, raw_value: Any, source: str) -> None:
        if group in _URL_GROUPS:
            cleaned = _clean(raw_value)
            if not cleaned or not _is_specific_url(cleaned):
                return
            if cleaned.startswith("//"):
                cleaned = "https:" + cleaned
        else:
            cleaned = _clean(raw_value)
            if not cleaned:
                return
        if cleaned.lower() in exclude:
            return
        key = cleaned.lower()
        bucket = buckets.setdefault(group, {})
        record = bucket.get(key)
        if record is None:
            record = {"value": cleaned, "sources": []}
            bucket[key] = record
        if source and source not in record["sources"]:
            record["sources"].append(source)

    for result in results:
        if result.status != Status.REGISTERED:
            continue
        source = result.site
        if result.profile_url:
            add("profile_urls", result.profile_url, source)
        extra = result.extra if isinstance(result.extra, dict) else {}
        dicts: list[dict[str, Any]] = [extra]
        for nested_key in ("fields", "media"):
            nested = extra.get(nested_key)
            if isinstance(nested, dict):
                dicts.append(nested)

        for data in dicts:
            for key, value in data.items():
                norm = _norm_key(key)
                if norm in _SKIP_KEYS:
                    continue
                group = _KEY_GROUP.get(norm)
                if group == "linked_accounts":
                    if isinstance(value, list):
                        for item in value:
                            add("linked_accounts", _format_account(item), source)
                    else:
                        add("linked_accounts", _format_account(value), source)
                    continue
                if group in ("phones",):
                    if isinstance(value, list):
                        for item in value:
                            add(group, item, source)
                    else:
                        add(group, value, source)
                    continue
                if group == "avatars" and isinstance(value, list):
                    for item in value:
                        if isinstance(item, dict):
                            item = item.get("value") or item.get("url")
                        add("avatars", item, source)
                    continue
                if isinstance(value, (str, int, float)) and not isinstance(value, bool):
                    if group:
                        add(group, value, source)
                    elif norm not in ("user_id", "id", "uid"):
                        # Unclassified scalar metadata (account status, streak, etc.)
                        cleaned = _clean(value)
                        if cleaned:
                            add("details", f"{key}: {cleaned}", source)
                elif isinstance(value, list) and group:
                    for item in value:
                        add(group, item, source)

        # Legacy / holehe results carry metadata in the free-form detail string
        # ("FullName: Jane; recovery: a***@gmail.com; phone: ***123").
        if result.detail:
            for segment in result.detail.split(";"):
                if ":" not in segment:
                    continue
                key, _, value = segment.partition(":")
                group = _KEY_GROUP.get(_norm_key(key))
                if group and group != "linked_accounts":
                    add(group, value.strip(), source)

    output: dict[str, list[dict[str, Any]]] = {}
    for group, bucket in buckets.items():
        # Skip bare numeric "details" if nothing meaningful.
        values = list(bucket.values())
        if not values:
            continue
        values.sort(key=lambda item: (-len(item["sources"]), item["value"].lower()))
        output[group] = values
    return output


GROUP_LABELS = {
    "usernames": "Usernames",
    "display_names": "Display names",
    "emails": "E-mail addresses",
    "phones": "Phone hints",
    "profile_urls": "Profile links",
    "avatars": "Avatars / media",
    "locations": "Locations",
    "bios": "Bios / descriptions",
    "created_dates": "Account dates",
    "linked_accounts": "Linked accounts",
    "details": "Account details",
}
