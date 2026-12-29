from __future__ import annotations

import io
import json

import pytest
from rich.console import Console

from passenger import output
from passenger.bridge_holehe import _format_outcome, holehe_available, load_holehe_entries
from passenger.cli import main
from passenger.context import CheckContext
from passenger.models import CheckResult, ScanReport, SiteSpec, Status


def _sample_report() -> ScanReport:
    results = [
        CheckResult(
            site="chess", domain="chess.com", category="gaming", status=Status.REGISTERED,
            confidence=0.96, method="availability_api", detail="e-mail already registered",
            evidence="chess:isEmailAvailable=false", verified=True, control="passed", source="native",
        ),
        CheckResult(
            site="twitter", domain="x.com", category="social", status=Status.REGISTERED,
            confidence=0.81, method="availability_api", detail="<legacy & found>",
            evidence="holehe:register:exists=true", source="holehe", verified=True,
        ),
        CheckResult(
            site="github", domain="github.com", category="development", status=Status.UNKNOWN,
            confidence=0.0, method="registration_api", detail="bot challenge", reason="blocked", source="native",
        ),
        CheckResult(
            site="discord", domain="discord.com", category="social", status=Status.ERROR,
            confidence=0.0, method="registration_api", reason="network_error", error="ConnectError: boom", source="native",
        ),
        CheckResult(
            site="spotify", domain="spotify.com", category="music", status=Status.NOT_REGISTERED,
            confidence=0.94, method="availability_api", detail="available", source="native",
        ),
    ]
    return ScanReport(
        email="user@example.com",
        canonical="user@example.com",
        results=results,
        started_at="2026-01-01T00:00:00+00:00",
        duration_s=2.5,
        intel={
            "provider": "Google Gmail",
            "mx": {"mx": [{"preference": 10, "host": "gmail-smtp-in.l.google.com"}], "provider": "Google Workspace"},
            "disposable": False,
            "role_account": False,
            "has_alias": False,
            "gravatar": {"exists": True, "display_name": "Jane <Doe>", "profile_url": "https://gravatar.com/jane"},
            "breaches": {"checked": True, "count": 1, "breaches": [{"name": "ExampleBreach", "title": "Example", "date": "2024-01-01", "data_classes": ["Emails"]}]},
        },
        options={"verify": True, "control": True, "sites": 5},
    )


def test_exports_json_csv_markdown_html(tmp_path):
    report = _sample_report()

    json_path = tmp_path / "r.json"
    output.write_json(report, json_path)
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload["tool"] == "Passenger"
    assert payload["counts"]["registered"] == 2
    assert payload["results"][0]["verified"] is True

    csv_path = tmp_path / "r.csv"
    output.write_csv(report, csv_path)
    csv_text = csv_path.read_text(encoding="utf-8")
    assert "chess" in csv_text
    assert "holehe" in csv_text

    md_path = tmp_path / "r.md"
    output.write_markdown(report, md_path)
    md_text = md_path.read_text(encoding="utf-8")
    assert "# Passenger report — user@example.com" in md_text
    assert "| chess |" in md_text
    assert "Unknown / not verifiable" in md_text

    html_path = tmp_path / "r.html"
    output.write_html(report, html_path)
    html_text = html_path.read_text(encoding="utf-8")
    assert "<!DOCTYPE html>" in html_text
    assert "chess" in html_text
    assert "&lt;legacy &amp; found&gt;" in html_text
    assert "data-status=\"registered\"" in html_text
    assert "ExampleBreach" in html_text

    out = tmp_path / "auto.csv"
    assert output.export_report(report, out) == "csv"
    assert out.exists()
    with pytest.raises(ValueError):
        output.export_report(report, tmp_path / "x.weird")


def test_console_report_sections_and_escaping():
    report = _sample_report()
    buffer = io.StringIO()
    console = Console(file=buffer, no_color=True, width=140, force_terminal=False)
    output.print_report(console, report, show_all=True, show_unknown=True)
    text = buffer.getvalue()
    assert "Registered (2)" in text
    assert "chess" in text
    assert "Unknown / not verifiable (2)" in text
    assert "Not registered (1)" in text
    assert "spotify" in text
    assert "Summary" in text
    assert "<legacy & found>" in text
    assert "@kadirkayacan" in text


def test_console_header_has_developer_credit():
    buffer = io.StringIO()
    console = Console(file=buffer, no_color=True, width=120, force_terminal=False)
    output.print_header(console)
    text = buffer.getvalue()
    assert "Passenger" in text
    assert "@kadirkayacan" in text
    assert "github.com/KadirKayacan/Passenger" in text


def test_console_report_only_used_hides_other_sections():
    report = _sample_report()
    buffer = io.StringIO()
    console = Console(file=buffer, no_color=True, width=140, force_terminal=False)
    output.print_report(console, report, only_used=True)
    text = buffer.getvalue()
    assert "Registered (2)" in text
    assert "Not registered" not in text
    assert "Unknown / not verifiable" not in text


def _outcome_for(output_dict):
    spec = SiteSpec(name="legacy", domain="legacy.example", category="other", method="legacy", source="holehe")
    ctx = CheckContext("user@example.com", None, spec=spec)  # type: ignore[arg-type]
    return _format_outcome(ctx, output_dict, "legacy")


def test_holehe_outcome_mapping_precision_first():
    reg = _outcome_for({"exists": True, "rateLimit": False, "method": "register"})
    assert reg.status == Status.REGISTERED
    assert reg.confidence == 0.78

    neg = _outcome_for({"exists": False, "rateLimit": False, "method": "register"})
    assert neg.status == Status.NOT_REGISTERED
    assert neg.confidence == 0.64  # legacy negatives are deliberately low confidence

    rl = _outcome_for({"exists": False, "rateLimit": True, "method": "register"})
    assert rl.status == Status.UNKNOWN
    assert rl.reason == "rate_limited"

    unknown = _outcome_for({"exists": None, "rateLimit": False, "method": "register"})
    assert unknown.status == Status.UNKNOWN

    detail = _outcome_for({"exists": True, "rateLimit": False, "method": "login", "emailrecovery": "a***@gmail.com", "phoneNumber": "***123", "others": {"FullName": "Jane"}})
    assert "recovery: a***@gmail.com" in (detail.detail or "")
    assert "FullName: Jane" in (detail.detail or "")


def test_holehe_bridge_skips_blocklisted_and_colliding_sites():
    if not holehe_available():
        pytest.skip("holehe is not installed")
    entries = load_holehe_entries()
    names = {e.spec.name for e in entries}
    assert len(entries) > 50
    assert "office365" not in names  # unreliable oracle, blocklisted
    assert "flickr" not in names
    # native sites that collide are filtered later by the CLI; bridge itself is complete
    assert all(e.spec.source == "holehe" for e in entries)


def test_cli_version_modules_and_validation(capsys):
    assert main(["version"]) == 0
    version_out = capsys.readouterr().out
    assert "Passenger" in version_out
    assert "@kadirkayacan" in version_out

    assert main(["modules", "--no-holehe", "--no-userscanner", "--no-mailaccess", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    names = {m["name"] for m in payload}
    assert {"chess", "twitter", "firefox", "adobe", "wordpress"} <= names
    assert all(m["source"] == "native" for m in payload)

    assert main(["scan", "not-an-email", "--no-holehe"]) == 1
    captured = capsys.readouterr()
    assert "invalid e-mail" in captured.err

    assert main(["cache", "path"]) == 0
    assert "cache.sqlite3" in capsys.readouterr().out


def test_cli_bare_and_help_show_banner(capsys):
    assert main([]) == 0
    out = capsys.readouterr().out
    assert "@kadirkayacan" in out
    assert "usage: passenger" in out
    assert main(["--help"]) == 0
    out = capsys.readouterr().out
    assert "Passenger v" in out
    assert "@kadirkayacan" in out
    assert "usage: passenger" in out
