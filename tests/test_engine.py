from __future__ import annotations

import asyncio

import httpx
import pytest

from passenger.cache import Cache
from passenger.engine import ScanConfig, scan
from passenger.models import SiteSpec, Status
from passenger.registry import SiteEntry


def make_entry(name: str, check, *, category: str = "other", source: str = "native",
               domains: tuple[str, ...] = (), base_confidence: float = 0.9) -> SiteEntry:
    spec = SiteSpec(
        name=name,
        domain=f"{name}.example",
        category=category,
        method="test",
        source=source,
        domains=domains,
        base_confidence=base_confidence,
    )
    return SiteEntry(spec=spec, check=check)


async def test_scan_classifies_and_sorts_results():
    calls = {"reg": 0, "neg": 0}

    async def reg(ctx):
        calls["reg"] += 1
        if ctx.email.startswith("psgrctl"):
            return ctx.not_registered("control is free", confidence=0.9, evidence="test:control")
        return ctx.registered("found it", confidence=0.9, evidence="test:reg")

    async def neg(ctx):
        calls["neg"] += 1
        return ctx.not_registered("not found", confidence=0.9, evidence="test:neg")

    async def unk(ctx):
        return ctx.unknown("blocked", reason="blocked")

    async def boom(ctx):
        raise RuntimeError("module exploded")

    async def netfail(ctx):
        raise httpx.ConnectError("no route")

    entries = [
        make_entry("neg", neg),
        make_entry("unk", unk),
        make_entry("reg", reg),
        make_entry("boom", boom),
        make_entry("netfail", netfail),
    ]
    events = []
    report = await scan(
        "user@example.com",
        entries,
        ScanConfig(cache=None, retries=0, timeout=2, verify=True),
        on_result=lambda r, done, total: events.append((r.site, done, total)),
    )
    by_site = {r.site: r for r in report.results}
    assert by_site["reg"].status == Status.REGISTERED
    assert by_site["reg"].verified is True
    assert by_site["reg"].control == "passed"
    assert by_site["reg"].confidence == pytest.approx(0.95)
    assert calls["reg"] == 3  # primary + verification + wildcard control probe
    assert by_site["neg"].status == Status.NOT_REGISTERED
    assert by_site["unk"].status == Status.UNKNOWN
    assert by_site["unk"].reason == "blocked"
    assert by_site["unk"].confidence == 0.0
    assert by_site["boom"].status == Status.ERROR
    assert by_site["boom"].reason == "module_error"
    assert by_site["netfail"].status == Status.ERROR
    assert by_site["netfail"].reason == "network_error"
    # sorting: registered first, then unknowns, errors, negatives
    assert report.results[0].site == "reg"
    assert report.results[-1].site == "neg"
    # callback fires for each result with monotonically increasing counts
    assert [e[1] for e in events] == [1, 2, 3, 4, 5]
    assert len(report.results) == 5
    assert report.counts()["registered"] == 1


async def test_verification_conflict_downgrades_to_unknown():
    state = {"n": 0}

    async def conflicting(ctx):
        state["n"] += 1
        if ctx.is_verification:
            return ctx.not_registered("second probe disagrees", confidence=0.9, evidence="test:second")
        return ctx.registered("first probe", confidence=0.9, evidence="test:first")

    entry = make_entry("conflict", conflicting)
    report = await scan("user@example.com", [entry], ScanConfig(cache=None, retries=0, timeout=2))
    result = report.results[0]
    assert result.status == Status.UNKNOWN
    assert result.reason == "verification_conflict"
    assert result.confidence == 0.0
    assert result.verified is False
    assert "disagrees" in (result.detail or "")


async def test_verification_inconclusive_reduces_confidence():
    async def flaky(ctx):
        if ctx.is_verification:
            return ctx.unknown("rate limited", reason="rate_limited")
        return ctx.registered("primary hit", confidence=0.9, evidence="test:primary")

    report = await scan(
        "user@example.com", [make_entry("flaky", flaky)],
        ScanConfig(cache=None, retries=0, timeout=2, control_positives=False),
    )
    result = report.results[0]
    assert result.status == Status.REGISTERED
    assert result.verified is False
    assert result.confidence == pytest.approx(0.79, abs=0.01)


async def test_control_probe_detects_wildcard_endpoint():
    seen_emails = []

    async def wildcard(ctx):
        seen_emails.append(ctx.email)
        return ctx.registered("always taken", confidence=0.95, evidence="test:wildcard")

    entry = make_entry("wildcard", wildcard)
    report = await scan(
        "user@example.com", [entry], ScanConfig(cache=None, retries=0, timeout=2, verify=True, control=True)
    )
    result = report.results[0]
    assert result.status == Status.UNKNOWN
    assert result.reason == "control_failed"
    assert result.control == "failed"
    assert result.confidence == 0.0
    # primary + verification + control probe
    assert len(seen_emails) == 3
    assert any(e.startswith("psgrctl") for e in seen_emails)


async def test_control_probe_passes_for_legitimate_endpoint():
    async def legit(ctx):
        if ctx.email.startswith("psgrctl"):
            return ctx.not_registered("control is free", confidence=0.9, evidence="test:control")
        return ctx.registered("real user", confidence=0.9, evidence="test:real")

    report = await scan(
        "user@example.com", [make_entry("legit", legit)],
        ScanConfig(cache=None, retries=0, timeout=2, verify=True, control=True),
    )
    result = report.results[0]
    assert result.status == Status.REGISTERED
    assert result.verified is True
    assert result.control == "passed"
    assert result.confidence == pytest.approx(0.95)


async def test_verify_negatives_can_detect_false_negative():
    async def unstable(ctx):
        if ctx.is_verification:
            return ctx.registered("actually exists", confidence=0.9, evidence="test:second")
        return ctx.not_registered("not found", confidence=0.9, evidence="test:first")

    report = await scan(
        "user@example.com", [make_entry("unstable", unstable)],
        ScanConfig(cache=None, retries=0, timeout=2, verify=False, verify_negatives=True),
    )
    result = report.results[0]
    assert result.status == Status.UNKNOWN
    assert result.reason == "verification_conflict"


async def test_retry_recovers_transient_network_error():
    state = {"n": 0}

    async def flaky(ctx):
        state["n"] += 1
        if state["n"] == 1:
            raise httpx.ConnectError("temporary")
        return ctx.not_registered("ok now", confidence=0.9, evidence="test:ok")

    report = await scan(
        "user@example.com", [make_entry("flaky", flaky)],
        ScanConfig(cache=None, retries=1, retry_backoff=0.01, timeout=2, verify=False),
    )
    result = report.results[0]
    assert result.status == Status.NOT_REGISTERED
    assert state["n"] == 2


async def test_timeout_produces_timeout_error():
    async def slow(ctx):
        await asyncio.sleep(0.5)
        return ctx.registered("too late", confidence=0.9)

    report = await scan(
        "user@example.com", [make_entry("slow", slow)],
        ScanConfig(cache=None, retries=0, timeout=0.05, verify=False),
    )
    result = report.results[0]
    assert result.status == Status.ERROR
    assert result.reason == "timeout"


async def test_domain_restricted_entry_only_runs_for_matching_domain():
    async def proton(ctx):
        return ctx.not_registered("no key", confidence=0.9)

    entry = make_entry("proton", proton, domains=("proton.me",))
    report_gmail = await scan("user@gmail.com", [entry], ScanConfig(cache=None, retries=0, timeout=2, verify=False))
    assert report_gmail.results == []
    report_proton = await scan("user@proton.me", [entry], ScanConfig(cache=None, retries=0, timeout=2, verify=False))
    assert len(report_proton.results) == 1


async def test_cache_skips_second_probe_and_respects_mode():
    calls = {"n": 0}

    async def neg(ctx):
        calls["n"] += 1
        return ctx.not_registered("cached", confidence=0.9, evidence="test:cache")

    entry = make_entry("cached_site", neg)
    cache = Cache(":memory:")
    config = ScanConfig(cache=cache, retries=0, timeout=2, verify=False)
    first = await scan("user@example.com", [entry], config)
    assert first.results[0].cached is False
    second = await scan("user@example.com", [entry], config)
    assert second.results[0].cached is True
    assert second.results[0].status == Status.NOT_REGISTERED
    assert calls["n"] == 1
    # different mode (verify on) must not reuse the cached entry
    config_verify = ScanConfig(cache=cache, retries=0, timeout=2, verify=True)
    third = await scan("user@example.com", [entry], config_verify)
    assert third.results[0].cached is False
    assert calls["n"] == 2
    cache.close()


async def test_scan_with_mock_transport_end_to_end():
    def handler(request: httpx.Request) -> httpx.Response:
        email = request.url.params["email"]
        # A realistic endpoint: taken for the target, free for the random control.
        return httpx.Response(200, json={"isEmailAvailable": email.startswith("psgrctl")})

    async def api_check(ctx):
        r = await ctx.client.get("https://example.test/available", params={"email": ctx.email})
        data = ctx.json(r)
        if data and data.get("isEmailAvailable") is False:
            return ctx.registered("taken", confidence=0.95, evidence="mock:false")
        if data and data.get("isEmailAvailable") is True:
            return ctx.not_registered("free", confidence=0.9, evidence="mock:true")
        return ctx.unknown("unexpected")

    entry = make_entry("mockapi", api_check)
    report = await scan(
        "user@example.com", [entry],
        ScanConfig(cache=None, retries=0, timeout=2, transport=httpx.MockTransport(handler)),
    )
    result = report.results[0]
    assert result.status == Status.REGISTERED
    assert result.verified is True
    assert result.control == "passed"
    assert result.confidence == pytest.approx(0.95)
    assert result.profile_url is None


async def test_compose_fallback_entry_uses_alternate_on_unknown():
    from passenger.registry import compose_fallback_entry
    from passenger.models import SiteSpec

    calls = {"primary": 0, "alt": 0}

    async def primary(ctx):
        calls["primary"] += 1
        return ctx.unknown("blocked", reason="blocked")

    async def alt(ctx):
        calls["alt"] += 1
        return ctx.not_registered("available", confidence=0.9, evidence="alt:available")

    async def alt_reg(ctx):
        calls["alt"] += 1
        return ctx.registered("exists", confidence=0.9, evidence="alt:exists")

    def entry(name, source, fn):
        spec = SiteSpec(name=name, domain="x.example", category="other", method="test", source=source)
        return SiteEntry(spec=spec, check=fn)

    composite = compose_fallback_entry([
        entry("demo", "native", primary),
        entry("demo", "userscanner", alt),
    ])
    from passenger.context import CheckContext
    import httpx as _httpx

    async with _httpx.AsyncClient() as client:
        ctx = CheckContext("user@example.com", client, spec=composite.spec)
        outcome = await composite.check(ctx)
    assert outcome.status == Status.NOT_REGISTERED
    assert outcome.source == "userscanner"
    assert outcome.extra["fallback"]["primary_source"] == "native"
    assert calls == {"primary": 1, "alt": 1}

    # If the primary is conclusive, alternates must not run.
    calls["alt"] = 0

    async def conclusive(ctx):
        return ctx.not_registered("primary works", confidence=0.9)

    composite2 = compose_fallback_entry([
        entry("demo2", "native", conclusive),
        entry("demo2", "userscanner", alt_reg),
    ])
    async with _httpx.AsyncClient() as client:
        ctx = CheckContext("user@example.com", client, spec=composite2.spec)
        outcome2 = await composite2.check(ctx)
    assert outcome2.status == Status.NOT_REGISTERED
    assert outcome2.source in (None, "native")
    assert calls["alt"] == 0
