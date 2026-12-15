from __future__ import annotations

import asyncio
from enum import Enum

import pytest

from passenger.bridge_usernames import (
    UsernameEntry,
    derive_usernames,
    filter_username_entries,
    load_username_entries,
    scan_usernames,
    username_scanner_available,
)
from passenger.engine import ScanConfig, scan
from passenger.findings import extract_findings
from passenger.models import CheckResult, SiteSpec, Status

from test_engine import make_entry


def _result(site: str, **kwargs) -> CheckResult:
    defaults = dict(
        site=site,
        domain=f"{site}.example",
        category="other",
        status=Status.REGISTERED,
        confidence=0.9,
        source="userscanner",
    )
    defaults.update(kwargs)
    return CheckResult(**defaults)


def test_extract_findings_collects_and_deduplicates_metadata():
    r1 = _result(
        "alpha",
        profile_url="https://alpha.example/u/jdoe",
        extra={
            "username": "jdoe",
            "url": "https://alpha.example/",
            "fields": {
                "name": "John Doe",
                "phone": "+1***555",
                "bio": "Security researcher",
                "email": "other@example.com",
                "entity_type": "teacher",
                "location": "Berlin",
            },
            "media": {"avatar": "https://cdn.example/a.jpg"},
        },
    )
    r2 = _result(
        "beta",
        extra={
            "fields": {
                "username": "JDOE",  # duplicate case-insensitively
                "display_name": "John Doe",
                "phone": "+1***555",
                "email": "user@example.com",  # scanned address -> excluded
                "url": "https://beta.example/",  # generic root URL -> ignored
            },
            "accounts": [
                {"domain": "twitter.com", "username": "jdoe", "url": "https://twitter.com/jdoe", "verified": True}
            ],
        },
    )
    r3 = _result(
        "legacy",
        source="holehe",
        detail="FullName: John Doe; recovery: r***@gmail.com; Date, time of the creation: 2020-01-02",
    )
    unknown = _result("other", status=Status.UNKNOWN, detail="name: Fake")

    findings = extract_findings([r1, r2, r3, unknown], exclude_values={"user@example.com"})
    assert [i["value"] for i in findings["usernames"]] == ["jdoe"]
    assert findings["usernames"][0]["sources"] == ["alpha", "beta"]
    assert {i["value"] for i in findings["display_names"]} == {"John Doe"}
    assert {i["value"] for i in findings["phones"]} == {"+1***555"}
    email_values = {i["value"] for i in findings["emails"]}
    assert email_values == {"other@example.com", "r***@gmail.com"}
    assert "user@example.com" not in email_values
    assert {i["value"] for i in findings["profile_urls"]} == {"https://alpha.example/u/jdoe"}
    assert findings["avatars"][0]["value"] == "https://cdn.example/a.jpg"
    assert findings["locations"][0]["value"] == "Berlin"
    assert findings["bios"][0]["value"] == "Security researcher"
    assert findings["created_dates"][0]["value"] == "2020-01-02"
    assert any("twitter.com: jdoe" in item["value"] for item in findings["linked_accounts"])
    assert any("entity_type: teacher" in item["value"] for item in findings["details"])
    # Unknown results are never used for findings
    assert all(item["sources"] != ["other"] for items in findings.values() for item in items)


def test_findings_are_included_in_report_exports(tmp_path):
    from passenger import output
    from passenger.models import ScanReport

    report = ScanReport(
        email="user@example.com",
        canonical="user@example.com",
        results=[_result("alpha", extra={"username": "jdoe", "fields": {"name": "John"}})],
        username_results=[_result("github", source="username", extra={"username": "jdoe", "fields": {"name": "John"}})],
        username_meta={"usernames": ["jdoe"], "checked": 1, "sites": 1, "errors": {}},
        options={"mode": "email"},
    )
    data = report.to_dict()
    assert "findings" in data
    assert data["findings"]["usernames"][0]["value"] == "jdoe"
    assert set(data["findings"]["usernames"][0]["sources"]) == {"alpha", "github"}
    assert len(data["username_results"]) == 1
    assert data["username_meta"]["checked"] == 1

    html_path = tmp_path / "r.html"
    output.write_html(report, html_path)
    html = html_path.read_text(encoding="utf-8")
    assert "Discovered details" in html
    assert "Username-derived profiles (1)" in html

    md_path = tmp_path / "r.md"
    output.write_markdown(report, md_path)
    md = md_path.read_text(encoding="utf-8")
    assert "## Discovered details" in md
    assert "## Username-derived profiles (1)" in md

    csv_path = tmp_path / "r.csv"
    output.write_csv(report, csv_path)
    csv_text = csv_path.read_text(encoding="utf-8")
    assert "kind" in csv_text.splitlines()[0]
    assert ",username" in csv_text


def test_derive_usernames_from_local_part_and_discovered():
    assert derive_usernames("John.Doe+tag@gmail.com") == ["john.doe", "johndoe"]
    assert derive_usernames("jane_doe@example.com", ["janedoe", "Jane Doe", "@janedoe2"]) == [
        "jane_doe",
        "janedoe",
        "janedoe2",
    ]
    assert derive_usernames("ab@example.com", None, limit=1) == ["ab"]
    assert derive_usernames("weird+tag@example.com") == ["weird"]


@pytest.mark.skipif(not username_scanner_available(), reason="user-scanner is not installed")
def test_username_pack_loader_and_filters():
    entries = load_username_entries(include_adult=True)
    assert len(entries) > 2000
    names = {e.spec.name for e in entries}
    assert {"github", "instagram", "reddit", "tiktok", "pinterest"} <= names
    by_name = {e.spec.name: e for e in entries}
    assert by_name["github"].spec.domain == "github.com"
    assert by_name["github"].spec.source == "username"
    assert by_name["github"].spec.category == "development"
    assert any(e.spec.adult for e in entries)

    non_adult = load_username_entries(include_adult=False)
    assert all(not e.spec.adult for e in non_adult)
    filtered = filter_username_entries(
        entries, sites={"github", "instagram", "reddit"}, include_adult=False
    )
    assert {e.spec.name for e in filtered} == {"github", "instagram", "reddit"}
    by_cat = filter_username_entries(entries, categories={"music"}, include_adult=False)
    assert by_cat and all(e.spec.category == "music" for e in by_cat)


class FakeStatus(Enum):
    TAKEN = 0
    AVAILABLE = 1
    ERROR = 2
    SKIPPED = 3


class FakeResult:
    def __init__(self, status, reason=None, extra=None, media=None, url=None):
        self.status = status
        self.reason = reason
        self.extra = extra or {}
        self.media = media or {}
        self.url = url

    def get_reason(self):
        return self.reason or ""


def _username_entry(name: str, fn, category: str = "development") -> UsernameEntry:
    spec = SiteSpec(
        name=name,
        domain=f"{name}.example",
        category=category,
        method="username_probe",
        source="username",
        base_confidence=0.68,
    )
    return UsernameEntry(spec=spec, validate=fn, is_async=False)


def test_scan_usernames_maps_hits_and_errors():
    def taken(user):
        return FakeResult(
            FakeStatus.TAKEN,
            extra={"name": "Jane", "followers": 12},
            media={"avatar": "https://img.example/a.jpg"},
            url=f"https://hit.example/{user}",
        )

    def available(user):
        return FakeResult(FakeStatus.AVAILABLE)

    def errored(user):
        return FakeResult(FakeStatus.ERROR, "Rate limited (429)")

    def skipped(user):
        return FakeResult(FakeStatus.SKIPPED)

    def broken(user):
        raise RuntimeError("boom")

    entries = [
        _username_entry("hit", taken),
        _username_entry("free", available),
        _username_entry("limited", errored),
        _username_entry("skipped", skipped),
        _username_entry("broken", broken, category="music"),
    ]
    result = asyncio.run(scan_usernames(["JaneDoe"], entries, concurrency=3, timeout=2))
    assert result["checked"] == 5
    assert result["sites"] == 5
    assert result["available"] == 1
    assert result["skipped"] == 1
    assert result["usernames"] == ["janedoe"]
    assert len(result["hits"]) == 1
    hit = result["hits"][0]
    assert hit.site == "hit"
    assert hit.source == "username"
    assert hit.status == Status.REGISTERED
    assert hit.confidence == 0.68
    assert hit.profile_url == "https://hit.example/janedoe"
    assert hit.extra["username"] == "janedoe"
    assert hit.extra["fields"]["followers"] == 12
    assert "name: Jane" in hit.detail
    assert result["errors"].get("rate_limited") == 1
    assert sum(result["errors"].values()) == 2


async def test_control_positives_can_be_disabled_and_alias_merge_works():
    def handler_factory(*args, **kwargs):
        raise AssertionError("no network expected")

    async def always_registered(ctx):
        return ctx.registered("hit", confidence=0.9, evidence="test:always")

    entry = make_entry("always", always_registered)
    # default: control probe catches the wildcard endpoint
    report = await scan(
        "user@example.com", [entry],
        ScanConfig(cache=None, retries=0, timeout=2, verify=False),
    )
    assert report.results[0].status == Status.UNKNOWN
    assert report.results[0].reason == "control_failed"

    report2 = await scan(
        "user@example.com", [entry],
        ScanConfig(cache=None, retries=0, timeout=2, verify=False, control_positives=False),
    )
    assert report2.results[0].status == Status.REGISTERED

    # alias merging: chess_com / x fall back to the native platform names
    from passenger.engine import _merge_alias_results

    native = _result("twitter", source="native", status=Status.NOT_REGISTERED, confidence=0.95)
    community = _result("x", source="userscanner", status=Status.REGISTERED, confidence=0.8)
    merged = _merge_alias_results([native, community])
    assert len(merged) == 1
    assert merged[0].site == "twitter"
    assert merged[0].status == Status.REGISTERED
    assert merged[0].extra["merged_from"]
