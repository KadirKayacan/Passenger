from __future__ import annotations

import io
import json

from rich.console import Console

from passenger import output
from passenger.analysis import analyze
from passenger.models import CheckResult, ScanReport, Status


def _reg(site: str, category: str, *, source: str = "native", verified: bool = True,
         detail: str | None = None, extra: dict | None = None, confidence: float = 0.95) -> CheckResult:
    return CheckResult(
        site=site,
        domain=f"{site}.example",
        category=category,
        status=Status.REGISTERED,
        confidence=confidence,
        detail=detail,
        source=source,
        verified=verified,
        extra=extra,
    )


def _intel(**overrides):
    intel = {
        "email": "user@example.com",
        "domain": "example.com",
        "provider": "Example Mail",
        "disposable": False,
        "role_account": False,
        "mx": {"mx": [{"preference": 10, "host": "mx.example.com"}], "provider": "Example Mail"},
        "dns": {
            "spf": ["v=spf1 -all"],
            "dmarc": ["v=DMARC1; p=reject"],
            "dmarc_policy": "reject",
            "ns": ["ns1.example.com", "ns2.example.com"],
            "txt_count": 2,
            "error": None,
        },
        "rdap": {
            "registrar": "Example Registrar",
            "created": "2026-01-01T00:00:00Z",
            "expires": "2027-01-01T00:00:00Z",
            "age_days": 100,
            "dnssec": True,
            "nameservers": ["ns1.example.com"],
            "statuses": [],
            "error": None,
        },
    }
    intel.update(overrides)
    return intel


def test_analysis_correlations_risk_and_recommendations():
    results = [
        _reg("alpha", "finance", extra={"username": "jdoe", "fields": {"name": "John Doe", "phone": "+1***"}}),
        _reg("beta", "social", extra={"fields": {"username": "jdoe", "display_name": "John Doe"}}),
        _reg("gamma", "social", source="userscanner", verified=False, confidence=0.7,
             extra={"username": "jdoe", "fields": {"name": "John Doe"}}),
        _reg("delta", "identity", extra={"created": "2020-05-01"}),
    ]
    intel = _intel(
        breaches={"checked": True, "count": 2, "breaches": [], "error": None},
    )
    assessment = analyze(results, intel=intel)
    assert assessment["registered"] == 4
    assert assessment["verified"] == 3
    assert assessment["unverified"] == 1
    assert assessment["categories"]["social"] == 2
    assert assessment["sources"] == {"native": 3, "userscanner": 1}

    correlations = assessment["correlations"]
    assert any(c["type"] == "usernames" and c["value"] == "jdoe" and c["site_count"] == 3 for c in correlations)
    assert any(c["type"] == "display_names" and c["value"] == "John Doe" and c["site_count"] == 3 for c in correlations)
    assert assessment["identity_link"] == "strong"

    risk = assessment["risk"]
    assert risk["score"] == sum(f["points"] for f in risk["factors"])
    assert 0 <= risk["score"] <= 100
    assert risk["level"] == {"low": "low", "moderate": "moderate", "elevated": "elevated", "high": "high"}[risk["level"]]
    labels = [f["label"] for f in risk["factors"]]
    assert {"Account spread", "Sensitive categories", "Recovery / linked identifiers", "Breach exposure (HIBP)", "Domain hygiene"} <= set(labels)
    assert risk["confidence"] == "medium"  # 1 of 4 positives is unverified
    recs = " ".join(assessment["recommendations"])
    assert "Change passwords for breached services" in recs
    assert "unverified positive" in recs
    assert "young" in recs
    assert assessment["timeline"][0]["date"] == "2020-05-01"


def test_analysis_zero_registered_is_low():
    assessment = analyze([], intel=_intel())
    assert assessment["registered"] == 0
    assert assessment["risk"]["score"] == 0
    assert assessment["risk"]["level"] == "low"
    assert assessment["identity_link"] == "none"
    assert any("--breaches" in rec for rec in assessment["recommendations"])


def test_report_assessment_and_domain_intel_in_outputs(tmp_path):
    report = ScanReport(
        email="user@example.com",
        canonical="user@example.com",
        results=[
            _reg("alpha", "finance", extra={"username": "jdoe"}),
            _reg("beta", "social", extra={"fields": {"username": "jdoe"}}),
        ],
        intel=_intel(),
        options={"mode": "email", "verify": True, "control": True},
    )
    data = report.to_dict()
    assert "assessment" in data
    assert data["assessment"]["registered"] == 2
    assert data["intel"]["rdap"]["registrar"] == "Example Registrar"

    buffer = io.StringIO()
    console = Console(file=buffer, no_color=True, width=140, force_terminal=False)
    output.print_report(console, report)
    text = buffer.getvalue()
    assert "Assessment" in text
    assert "Exposure heuristic" in text
    assert "registrar Example Registrar" in text
    assert "DMARC ✓ reject" in text
    assert "Correlations" in text

    html_path = tmp_path / "r.html"
    output.write_html(report, html_path)
    html = html_path.read_text(encoding="utf-8")
    assert "<h2>Assessment</h2>" in html
    assert "Domain</dt>" in html
    assert "DNS security" in html
    assert "Exposure heuristic" in html
    assert "Correlations" in html

    md_path = tmp_path / "r.md"
    output.write_markdown(report, md_path)
    md = md_path.read_text(encoding="utf-8")
    assert "## Assessment" in md
    assert "Domain registered: 2026-01-01" in md
    assert "SPF: yes · DMARC: yes (p=reject)" in md
    assert "Correlation (usernames): `jdoe` on 2 sites" in md

    json_path = tmp_path / "r.json"
    output.write_json(report, json_path)
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["assessment"]["risk"]["score"] == sum(
        f["points"] for f in payload["assessment"]["risk"]["factors"]
    )
