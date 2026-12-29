from __future__ import annotations

import io
from types import SimpleNamespace

from rich.console import Console

from passenger import output
from passenger.models import CheckResult, ScanReport, SiteSpec, Status


def _report() -> ScanReport:
    results = [
        CheckResult(
            site="chess", domain="chess.com", category="gaming", status=Status.REGISTERED,
            confidence=0.96, method="availability_api", detail="e-mail already registered",
            verified=True, source="native", extra={"fields": {"username": "jdoe"}},
        ),
        CheckResult(
            site="canva", domain="canva.com", category="creator", status=Status.REGISTERED,
            confidence=0.85, method="community", detail="community module reports the account exists",
            source="userscanner", extra={"fields": {"username": "jdoe"}},
        ),
        CheckResult(
            site="github", domain="github.com", category="development", status=Status.UNKNOWN,
            confidence=0.0, method="registration_api", detail="bot challenge", reason="blocked", source="native",
        ),
        CheckResult(
            site="discord", domain="discord.com", category="social", status=Status.ERROR,
            confidence=0.0, method="registration_api", reason="network_error",
            error="ConnectError: boom", source="native",
        ),
        CheckResult(
            site="spotify", domain="spotify.com", category="music", status=Status.NOT_REGISTERED,
            confidence=0.94, method="availability_api", detail="available", source="native",
        ),
    ]
    report = ScanReport(
        email="user@example.com",
        canonical="user@example.com",
        results=results,
        started_at="2026-01-01T00:00:00+00:00",
        duration_s=2.5,
        intel={
            "provider": "Google Workspace",
            "mx": {"mx": [{"host": "gmail-smtp-in.l.google.com"}], "provider": "Google Workspace"},
            "gravatar": {"exists": True, "display_name": "Jane <Doe>", "profile_url": "https://gravatar.com/jane"},
        },
        options={"verify": True, "control": True, "sites": 5},
    )
    report.username_results = [
        CheckResult(
            site="github", domain="github.com", category="development", status=Status.REGISTERED,
            confidence=0.68, detail="username @jdoe exists", source="username",
            extra={"username": "jdoe"},
        )
    ]
    report.username_meta = {
        "usernames": ["jdoe"], "checked": 100, "sites": 100, "errors": {"blocked": 2},
    }
    return report


def _render(width: int, *, show_all: bool = True, show_unknown: bool = True,
            only_used: bool = False) -> str:
    buffer = io.StringIO()
    console = Console(file=buffer, no_color=True, width=width, force_terminal=False)
    output.print_header(console)
    output.print_report(console, _report(), show_all=show_all, show_unknown=show_unknown,
                        only_used=only_used)
    return buffer.getvalue()


def test_terminal_output_fits_widths_and_keeps_content():
    required = [
        "user@example.com", "Registered (2)", "chess", "e-mail already registered",
        "canva", "Username-derived profiles (1)", "@jdoe", "Discovered details",
        "Assessment", "Exposure heuristic", "Correlations", "Recommendations",
        "Unknown / not verifiable (2)", "blocked / bot wall", "bot challenge",
        "Not registered (1)", "spotify", "Summary", "@kadirkayacan",
    ]
    for width in (40, 60, 80, 100, 120, 200):
        text = _render(width)
        limit = min(width, output.MAX_CONTENT_WIDTH)
        lines = text.splitlines()
        assert lines, width
        assert max(len(line) for line in lines) <= limit, (width, max(len(line) for line in lines))
        for needle in required:
            assert needle in text, (width, needle)


def test_wide_terminal_is_capped_and_narrow_uses_compact_blocks():
    wide = _render(200)
    assert max(len(line) for line in wide.splitlines()) <= output.MAX_CONTENT_WIDTH
    narrow = _render(40)
    # Narrow registered/unknown/negative sections render as readable two-line blocks.
    assert "chess ✓  ·  gaming  ·  96%" in narrow
    assert "github  ·  blocked / bot wall" in narrow
    assert "music  (1)" in narrow
    assert "spotify" in narrow
    # Summary wraps with hanging indentation instead of one overlong line.
    summary_lines = [line for line in narrow.splitlines() if line.startswith(("Summary", "         "))]
    assert summary_lines and any("Summary" in line for line in summary_lines)


def test_narrow_output_does_not_overflow_long_unbroken_values():
    long_url = "https://example.com/" + "a" * 120
    report = ScanReport(
        email="longlocalpart" + "x" * 35 + "@example.com",
        canonical="same",
        results=[
            CheckResult(
                site="example", domain="example.com", category="other", status=Status.REGISTERED,
                confidence=0.9, detail="found at " + long_url, verified=True, source="native",
            ),
            CheckResult(
                site="unknownsite", domain="x.io", category="social", status=Status.UNKNOWN,
                confidence=0.0, reason="blocked", detail="challenge at " + long_url, source="native",
            ),
        ],
        started_at="2026-01-01T00:00:00+00:00",
        duration_s=1.0,
        intel={"gravatar": {"exists": True, "display_name": "Jane", "profile_url": long_url}},
        options={},
    )
    buffer = io.StringIO()
    console = Console(file=buffer, no_color=True, width=40, force_terminal=False)
    output.print_header(console)
    output.print_report(console, report, show_all=True, show_unknown=True)
    text = buffer.getvalue()
    assert max(len(line) for line in text.splitlines()) <= 40
    assert "example" in text and "unknownsite" in text


def test_only_used_and_hide_sections_still_responsive():
    text = _render(60, only_used=True)
    assert "Registered (2)" in text
    assert "Not registered" not in text
    assert "Unknown / not verifiable" not in text
    assert max(len(line) for line in text.splitlines()) <= 60
    hidden = _render(60, show_all=False, show_unknown=False)
    assert "Not registered (1)" in hidden and "use --all to list them" in hidden
    assert "spotify" not in hidden
    assert max(len(line) for line in hidden.splitlines()) <= 60


def test_print_modules_responsive_widths():
    class Entry:
        def __init__(self, spec):
            self.spec = spec

    entries = [
        Entry(SiteSpec(name="github", domain="github.com", category="development", method="availability_api",
                       description="GitHub account check with a fairly long description for wrapping")),
        Entry(SiteSpec(name="chess", domain="chess.com", category="gaming", method="availability_api",
                       description="Chess.com e-mail availability endpoint")),
    ]
    for width in (40, 80, 120):
        buffer = io.StringIO()
        console = Console(file=buffer, no_color=True, width=width, force_terminal=False)
        output.print_modules(console, entries)
        text = buffer.getvalue()
        assert "github" in text and "2 modules" in text
        assert max(len(line) for line in text.splitlines()) <= min(width, output.MAX_CONTENT_WIDTH)


def test_banner_is_responsive_and_contains_credit():
    for width in (20, 30, 40, 58, 60, 80, 120, 200):
        buffer = io.StringIO()
        console = Console(file=buffer, no_color=True, width=width, force_terminal=False)
        output.print_banner(console)
        text = buffer.getvalue()
        lines = text.splitlines()
        limit = min(width, output.MAX_CONTENT_WIDTH)
        assert lines and max(len(line) for line in lines) <= limit, width
        assert "Passenger" in text
        assert "@kadirkayacan" in text
        if width >= 40:
            assert "github.com/KadirKayacan/Passenger" in text
        elif width >= 28:
            assert "github.com" in text
    wide = io.StringIO()
    output.print_banner(Console(file=wide, no_color=True, width=100, force_terminal=False))
    assert "____" in wide.getvalue()
    compact = io.StringIO()
    output.print_banner(Console(file=compact, no_color=True, width=40, force_terminal=False))
    assert "P A S S E N G E R" in compact.getvalue()
