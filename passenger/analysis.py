"""Explainable exposure assessment and cross-account correlation.

The score is a transparent heuristic built from listed factors, not a
proprietary risk model. Every point added to the score is shown with the
evidence that produced it.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

from .findings import extract_findings
from .models import CheckResult, Status

_CATEGORY_WEIGHTS = {
    "finance": 8,
    "identity": 6,
    "business": 5,
    "social": 5,
    "shopping": 4,
    "adult": 4,
    "development": 4,
    "creator": 3,
    "jobs": 3,
    "learning": 2,
    "gaming": 2,
    "music": 2,
    "hosting": 4,
    "community": 2,
    "entertainment": 2,
    "news": 1,
    "travel": 2,
    "fitness": 1,
    "dating": 3,
    "events": 2,
}


def _score_level(score: int) -> str:
    if score < 15:
        return "low"
    if score < 35:
        return "moderate"
    if score < 60:
        return "elevated"
    return "high"


def analyze(
    results: Iterable[CheckResult],
    *,
    intel: dict[str, Any] | None = None,
    findings: dict[str, Any] | None = None,
    username_hits: int = 0,
) -> dict[str, Any]:
    """Build correlations, categories, timeline, risk factors and advice."""

    results = list(results)
    intel = intel or {}
    if findings is None:
        findings = extract_findings(results)

    registered = [r for r in results if r.status == Status.REGISTERED]
    verified = [r for r in registered if r.verified]
    unverified = [r for r in registered if not r.verified]

    category_counts: dict[str, int] = {}
    source_counts: dict[str, int] = {}
    for r in registered:
        category_counts[r.category] = category_counts.get(r.category, 0) + 1
        source_counts[r.source] = source_counts.get(r.source, 0) + 1

    # --- cross-account correlations ---------------------------------------
    correlations: list[dict[str, Any]] = []
    for group in ("usernames", "display_names", "phones", "avatars", "linked_accounts"):
        for item in findings.get(group, []) or []:
            sources = list(item.get("sources") or [])
            if len(sources) < 2:
                continue
            correlations.append(
                {
                    "type": group,
                    "value": item.get("value"),
                    "site_count": len(sources),
                    "sites": sources,
                    "strength": "strong" if len(sources) >= 3 else "shared",
                }
            )
    correlations.sort(key=lambda c: (-c["site_count"], c["type"], str(c["value"])))

    top_usernames = [c for c in correlations if c["type"] == "usernames"]
    top_names = [c for c in correlations if c["type"] == "display_names"]
    if top_usernames and top_usernames[0]["site_count"] >= 3 and top_names:
        identity_link = "strong"
    elif top_usernames or top_names or findings.get("linked_accounts"):
        identity_link = "partial"
    elif registered:
        identity_link = "weak"
    else:
        identity_link = "none"

    # --- transparent risk heuristic ----------------------------------------
    factors: list[dict[str, Any]] = []

    n = len(registered)
    if n >= 20:
        spread_pts = 25
    elif n >= 11:
        spread_pts = 20
    elif n >= 6:
        spread_pts = 15
    elif n >= 3:
        spread_pts = 10
    elif n >= 1:
        spread_pts = 5
    else:
        spread_pts = 0
    if spread_pts:
        factors.append(
            {
                "label": "Account spread",
                "detail": f"{n} confirmed account(s) across {len(category_counts)} categor(y/ies)",
                "points": spread_pts,
            }
        )

    weighted_categories = sorted(
        ((cat, _CATEGORY_WEIGHTS.get(cat, 1)) for cat in category_counts),
        key=lambda item: (-item[1], item[0]),
    )
    category_pts = min(25, sum(weight for _, weight in weighted_categories)) if weighted_categories else 0
    if category_pts:
        factors.append(
            {
                "label": "Sensitive categories",
                "detail": ", ".join(f"{cat} (+{weight})" for cat, weight in weighted_categories[:6]),
                "points": category_pts,
            }
        )

    phones = findings.get("phones", []) or []
    other_emails = findings.get("emails", []) or []
    linked = findings.get("linked_accounts", []) or []
    recovery_pts = min(16, (8 if phones else 0) + (5 if other_emails else 0) + (3 if linked else 0))
    if recovery_pts:
        bits = []
        if phones:
            bits.append(f"{len(phones)} phone hint(s)")
        if other_emails:
            bits.append(f"{len(other_emails)} alternate e-mail(s)")
        if linked:
            bits.append(f"{len(linked)} linked account(s)")
        factors.append(
            {
                "label": "Recovery / linked identifiers",
                "detail": ", ".join(bits),
                "points": recovery_pts,
            }
        )

    breaches = intel.get("breaches") if isinstance(intel, dict) else None
    if isinstance(breaches, dict) and breaches.get("checked") and not breaches.get("error"):
        count = int(breaches.get("count") or 0)
        if count:
            factors.append(
                {
                    "label": "Breach exposure (HIBP)",
                    "detail": f"address appears in {count} known breach(es)",
                    "points": min(20, count * 4),
                }
            )

    hygiene_bits: list[str] = []
    hygiene_pts = 0
    if intel.get("disposable"):
        hygiene_pts += 8
        hygiene_bits.append("disposable e-mail domain (+8)")
    if intel.get("role_account"):
        hygiene_pts += 3
        hygiene_bits.append("role / shared mailbox pattern (+3)")
    rdap = intel.get("rdap") if isinstance(intel.get("rdap"), dict) else None
    age_days = rdap.get("age_days") if rdap else None
    if isinstance(age_days, int):
        if age_days < 30:
            hygiene_pts += 6
            hygiene_bits.append(f"domain registered {age_days} day(s) ago (+6)")
        elif age_days < 365:
            hygiene_pts += 3
            hygiene_bits.append(f"domain younger than a year ({age_days} days, +3)")
    dns = intel.get("dns") if isinstance(intel.get("dns"), dict) else None
    if dns:
        if not dns.get("spf"):
            hygiene_pts += 1
            hygiene_bits.append("no SPF record (+1)")
        if not dns.get("dmarc"):
            hygiene_pts += 2
            hygiene_bits.append("no DMARC record (+2)")
        elif dns.get("dmarc_policy") == "none":
            hygiene_pts += 1
            hygiene_bits.append("DMARC policy p=none (+1)")
    if hygiene_pts and registered:
        factors.append(
            {
                "label": "Domain hygiene",
                "detail": ", ".join(hygiene_bits),
                "points": min(15, hygiene_pts),
            }
        )

    total = min(100, sum(int(f["points"]) for f in factors))
    if registered:
        confidence = "high" if (len(unverified) / len(registered)) <= 0.2 else "medium"
    else:
        confidence = "high"

    recommendations: list[str] = []
    if isinstance(breaches, dict) and breaches.get("checked") and not breaches.get("error"):
        if int(breaches.get("count") or 0):
            recommendations.append("Change passwords for breached services and enable MFA everywhere.")
    else:
        recommendations.append("Re-run with --breaches (HIBP API key) to include breach exposure in the score.")
    if unverified:
        recommendations.append(
            f"Manually review {len(unverified)} unverified positive(s): {', '.join(r.site for r in unverified[:6])}."
        )
    if phones or other_emails or linked:
        recommendations.append(
            "Remove or harden recovery phone numbers, alternate e-mails and linked social accounts."
        )
    if intel.get("disposable"):
        recommendations.append("Address uses a disposable domain; treat findings as low-trust.")
    if rdap and isinstance(age_days, int) and age_days < 365:
        recommendations.append("Domain is young; verify ownership out-of-band before trusting it.")
    if dns and (not dns.get("dmarc") or dns.get("dmarc_policy") == "none"):
        recommendations.append("Domain lacks enforcing DMARC; spoofed mail from this domain is easier.")
    if n >= 10:
        recommendations.append("High account spread: use per-service e-mail aliases and delete old accounts.")
    if username_hits:
        recommendations.append(
            f"{username_hits} username-derived profile(s) found; confirm whether they belong to the same person."
        )

    timeline = []
    for item in findings.get("created_dates", []) or []:
        value = str(item.get("value") or "")
        match = re.match(r"(\d{4}-\d{2}-\d{2})", value)
        timeline.append(
            {
                "date": match.group(1) if match else value[:10],
                "value": value,
                "sites": list(item.get("sources") or []),
            }
        )
    timeline.sort(key=lambda item: item["date"])

    return {
        "registered": n,
        "verified": len(verified),
        "unverified": len(unverified),
        "username_hits": int(username_hits),
        "categories": dict(sorted(category_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        "sources": dict(sorted(source_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        "correlations": correlations,
        "identity_link": identity_link,
        "timeline": timeline,
        "risk": {
            "score": total,
            "level": _score_level(total),
            "confidence": confidence,
            "factors": factors,
            "note": "Transparent heuristic based solely on the listed factors; not a factual risk verdict.",
        },
        "recommendations": recommendations,
    }
