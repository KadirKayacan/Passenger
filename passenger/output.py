"""Console rendering and report exports (JSON / CSV / Markdown / HTML)."""

from __future__ import annotations

import csv
import html
import json
import textwrap
from pathlib import Path
from typing import Any, Iterable

from rich import box
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.padding import Padding
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from . import __developer__, __url__, __version__
from .findings import GROUP_LABELS
from .models import CheckResult, ScanReport, Status

STATUS_ICON = {
    Status.REGISTERED: "✓",
    Status.UNKNOWN: "?",
    Status.ERROR: "!",
    Status.NOT_REGISTERED: "✗",
}

_PANEL_BORDER = "bright_black"
_ACCENT = "bold cyan"
MAX_CONTENT_WIDTH = 112
NARROW_WIDTH = 78

REASON_LABELS = {
    "rate_limited": "rate limited",
    "blocked": "blocked / bot wall",
    "server_error": "server error",
    "ambiguous": "ambiguous response",
    "no_result": "no result",
    "unsupported": "flow changed / unsupported",
    "verification_conflict": "verification conflict",
    "control_failed": "wildcard control failed",
    "timeout": "timeout",
    "network_error": "network error",
    "module_error": "module error",
}


def make_console(*, no_color: bool = False, quiet: bool = False) -> Console:
    return Console(no_color=no_color, highlight=False, quiet=quiet, soft_wrap=False)


def reason_label(reason: str | None) -> str:
    if not reason:
        return "-"
    return REASON_LABELS.get(reason, reason.replace("_", " "))


def detail_text(result: CheckResult) -> str:
    parts: list[str] = []
    if result.detail:
        parts.append(result.detail)
    if result.profile_url and result.profile_url not in (result.detail or ""):
        parts.append(result.profile_url)
    if result.error:
        parts.append(result.error)
    if result.source == "holehe" and result.status == Status.NOT_REGISTERED:
        parts.append("legacy module; lower confidence")
    return " — ".join(parts) if parts else "-"


def _content_width(console: Console) -> int:
    """Terminal width clamped to a readable range (consistent on very wide screens)."""
    raw = getattr(console, "width", None)
    try:
        width = int(raw) if raw else 80
    except (TypeError, ValueError):
        width = 80
    return max(20, min(width, MAX_CONTENT_WIDTH))


def _print(console: Console, renderable: Any = "", *, width: int | None = None, **kwargs: Any) -> None:
    target = width or _content_width(console)
    console.print(renderable, width=target, **kwargs)


def _indent(text: Text, spaces: int = 2) -> Padding:
    return Padding(text, (0, 0, 0, spaces), expand=False)


def _wrap_meta(items: list[str], width: int, indent: str = "        ") -> list[str]:
    """Packs metadata chips into lines with a hanging indent for narrow widths."""
    if not items:
        return []
    if len(indent) >= width - 8:
        indent = "  "
    lines: list[str] = []
    current = indent
    sep = " · "
    for item in items:
        chunks: list[str] = []
        if len(indent) + len(item) > width:
            chunks = textwrap.wrap(item, width=max(8, width - len(indent)),
                                    break_long_words=True, break_on_hyphens=False) or [item]
        else:
            chunks = [item]
        for chunk in chunks:
            if current.strip() == "":
                current = indent + chunk
            elif len(current) + len(sep) + len(chunk) <= width:
                current = current + sep + chunk
            else:
                lines.append(current)
                current = indent + chunk
    if current.strip():
        lines.append(current)
    return lines


def _wrap_styled(console: Console, tokens: list[Text], *, width: int,
                 prefix: Text | None = None, sep: str = "  ·  ") -> None:
    """Prints styled chips wrapped to width with a hanging indent."""
    prefix = prefix or Text("")
    indent = " " * len(prefix.plain)
    line = Text()
    line.append_text(prefix)
    line_len = len(prefix.plain)
    first = True

    def flush() -> None:
        _print(console, line, width=width)

    for token in tokens:
        token_len = len(token.plain)
        sep_len = len(sep) if not first else 0
        if not first and line_len + sep_len + token_len > width:
            flush()
            line = Text(indent)
            line_len = len(indent)
            first = True
            sep_len = 0
        if not first:
            line.append(sep, style="bright_black")
            line_len += len(sep)
        line.append_text(token)
        line_len += token_len
        first = False
    flush()


_BANNER_ART = [
    "  ____   _    ____ ____  _____ _   _  ____ _____ ____",
    " |  _ \\ / \\  / ___/ ___|| ____| \\ | |/ ___| ____|  _ \\",
    " | |_) / _ \\ \\___ \\___ \\|  _| |  \\| | |  _|  _| |_) |",
    " |  __/ ___ \\ ___) |__) | |___| |\\  | |_| | |___|  _ <",
    " |_| /_/   \\_\\____/____/|_____|_| \\_|\\____|_____|_| \\_\\",
]


def print_banner(console: Console) -> None:
    """Responsive startup banner (ASCII logo on wide terminals, compact on narrow)."""
    width = _content_width(console)
    body = Text(justify="center")
    if width >= 59:
        body.append("\n".join(_BANNER_ART), style="bold bright_cyan")
        body.append("\n\n")
        body.append("precision-first e-mail footprint scanner\n", style="dim")
        body.append(f"Passenger v{__version__}  ·  by ", style="dim")
        body.append(__developer__, style="bold magenta")
        body.append("\n")
        body.append(__url__.removeprefix("https://"), style="dim cyan")
    else:
        body.append("P A S S E N G E R" if width >= 32 else "Passenger", style="bold bright_cyan")
        body.append("\n")
        body.append(("e-mail account footprint scanner" if width >= 32 else "e-mail OSINT scanner") + "\n", style="dim")
        if width >= 38:
            body.append(f"Passenger v{__version__}  ·  by ", style="dim")
            body.append(__developer__, style="bold magenta")
        else:
            body.append(f"Passenger v{__version__}\n", style="dim")
            body.append("by ", style="dim")
            body.append(__developer__, style="bold magenta")
        link = __url__.removeprefix("https://")
        if width >= 38:
            body.append("\n")
            body.append(link, style="dim cyan")
        elif width >= 28:
            body.append("\n")
            body.append(link.rsplit("/", 1)[0], style="dim cyan")
    panel = Panel(
        body,
        box=box.ROUNDED,
        border_style="bright_cyan",
        padding=(0, 1),
        width=width,
    )
    _print(console, panel, width=width)


def print_header(console: Console) -> None:
    print_banner(console)


def print_scan_header(console: Console, report: ScanReport) -> None:
    width = _content_width(console)
    _print(console, "", width=width)
    if width >= 46:
        target = Text()
        target.append("Target  ", style="dim")
        target.append(report.email, style="bold bright_white")
        _print(console, target, width=width, overflow="fold")
        indent = "        "
    else:
        _print(console, Text("Target", style="dim"), width=width)
        _print(console, Text("  " + report.email, style="bold bright_white"), width=width, overflow="fold")
        indent = "  "
    meta: list[str] = []
    mode = report.options.get("mode")
    if mode == "username":
        umeta = report.username_meta or {}
        checked = umeta.get("checked", len(report.results))
        sites = umeta.get("sites")
        handle_text = ", ".join("@" + h for h in (umeta.get("usernames") or []))
        detail = f"{checked} username probes"
        if sites:
            detail += f" across {sites} sites"
        if handle_text:
            detail += f" for {handle_text}"
        meta.append(detail + f" in {report.duration_s:.1f}s")
    else:
        if report.canonical and report.canonical != report.email.lower():
            meta.append(f"canonical alias: {report.canonical}")
        meta.append(f"{len(report.results)} sites checked in {report.duration_s:.1f}s")
        if report.username_results:
            meta.append(f"{len(report.username_results)} username-derived hit(s)")
        if report.options.get("verify"):
            meta.append("verification on")
        if report.options.get("control"):
            meta.append("control probes on")
    for line in _wrap_meta(meta, width, indent=indent):
        _print(console, Text(line, style="dim"), width=width, overflow="fold")


def print_intel(console: Console, intel: dict[str, Any]) -> None:
    if not intel:
        return
    lines: list[str] = []
    domain = intel.get("domain")
    if domain:
        mx = intel.get("mx")
        if isinstance(mx, dict):
            mx_hosts = mx.get("mx") or []
            hosts = ", ".join(str(m["host"]) for m in mx_hosts[:3]) if mx_hosts else None
            provider = mx.get("provider") or intel.get("provider")
            if mx.get("implicit_mx"):
                lines.append("mail routing: implicit MX (A/AAAA record)")
            elif hosts:
                lines.append(
                    f"mail routing: {rich_escape(str(provider or 'custom MX'))} ({rich_escape(hosts)})"
                )
            elif mx.get("error"):
                lines.append(f"mail routing: [yellow]{rich_escape(str(mx['error']))}[/yellow]")
        elif intel.get("provider"):
            lines.append(f"provider: {rich_escape(str(intel['provider']))}")

    rdap = intel.get("rdap")
    if isinstance(rdap, dict) and (rdap.get("created") or rdap.get("registrar")):
        created = str(rdap.get("created") or "")[:10]
        expires = str(rdap.get("expires") or "")[:10]
        age = rdap.get("age_days")
        bits: list[str] = []
        if created:
            age_part = f" ({age / 365.25:.1f}y ago)" if isinstance(age, int) else ""
            bits.append(f"registered {created}{age_part}")
        if rdap.get("registrar"):
            bits.append(f"registrar {rich_escape(str(rdap['registrar']))}")
        if expires:
            bits.append(f"expires {expires}")
        if bits:
            lines.append("domain: " + " · ".join(bits))
    dns = intel.get("dns")
    if isinstance(dns, dict):
        bits = [f"SPF {'✓' if dns.get('spf') else '✗'}"]
        if dns.get("dmarc"):
            policy = dns.get("dmarc_policy")
            bits.append("DMARC ✓" + (f" {rich_escape(str(policy))}" if policy else ""))
        else:
            bits.append("DMARC ✗")
        if isinstance(rdap, dict) and rdap.get("dnssec") is not None:
            bits.append(f"DNSSEC {'✓' if rdap.get('dnssec') else '✗'}")
        ns = dns.get("ns") or []
        if ns:
            bits.append(
                f"NS {rich_escape(str(ns[0]))}" + (f" (+{len(ns) - 1})" if len(ns) > 1 else "")
            )
        lines.append("DNS: " + " · ".join(bits))

    flags: list[str] = []
    if intel.get("disposable"):
        flags.append("[red]disposable e-mail domain[/red]")
    if intel.get("role_account"):
        flags.append("[yellow]role / shared mailbox pattern[/yellow]")
    if intel.get("typo_suggestion"):
        flags.append(
            f"[yellow]possible typo → did you mean @{rich_escape(str(intel['typo_suggestion']))}?[/yellow]"
        )
    if intel.get("has_alias"):
        flags.append(f"alias → {rich_escape(str(intel.get('canonical')))}")
    if flags:
        lines.append(" · ".join(flags))

    gravatar = intel.get("gravatar")
    if isinstance(gravatar, dict) and gravatar.get("exists"):
        g = "Gravatar profile: " + rich_escape(
            str(gravatar.get("display_name") or gravatar.get("username") or "exists")
        )
        if gravatar.get("profile_url"):
            g += f" ({rich_escape(str(gravatar['profile_url']))})"
        lines.append(g)

    breaches = intel.get("breaches")
    if isinstance(breaches, dict) and breaches.get("checked"):
        if breaches.get("error"):
            lines.append(f"[yellow]breach check: {rich_escape(str(breaches['error']))}[/yellow]")
        elif breaches.get("count"):
            names = ", ".join(rich_escape(str(b.get("name"))) for b in breaches.get("breaches", [])[:8])
            more = "…" if breaches.get("count", 0) > 8 else ""
            lines.append(f"[red]breaches: {breaches['count']}[/red] ({names}{more})")
        else:
            lines.append("breaches: none found")

    if lines:
        width = _content_width(console)
        _print(console, Panel(
            "\n".join(lines),
            title=f"[{_ACCENT}]Preflight intel[/{_ACCENT}]",
            box=box.ROUNDED,
            border_style=_PANEL_BORDER,
            padding=(0, 1),
            width=width,
        ), width=width)


def _append_source(cell: Text, result: CheckResult) -> None:
    if result.source and result.source not in ("native", "declarative"):
        cell.append(f"  · {result.source}", style="dim")


def _confidence_text(confidence: float) -> Text:
    pct = int(round(confidence * 100))
    if confidence >= 0.8:
        style = "green"
    elif confidence >= 0.55:
        style = "yellow"
    else:
        style = "red"
    return Text(f"{pct}%", style=style)


def _registered_table(results: list[CheckResult], width: int = 100) -> Table:
    table = Table(
        box=box.SIMPLE_HEAD,
        expand=True,
        show_lines=False,
        padding=(0, 1),
        header_style="bold",
        border_style=_PANEL_BORDER,
        width=width,
    )
    table.add_column("Site", style="bold green", no_wrap=True)
    table.add_column("Category", style="dim", no_wrap=True)
    table.add_column("Confidence", justify="right", no_wrap=True)
    table.add_column("Details", overflow="fold", ratio=1)
    for r in results:
        site = Text(r.site, style="bold green")
        if r.verified:
            site.append(" ✓", style="green")
        elif r.cached:
            site.append(" ↻", style="dim")
        details = Text(detail_text(r))
        _append_source(details, r)
        table.add_row(
            site,
            Text(r.category),
            _confidence_text(r.confidence),
            details,
        )
    return table


def _render_registered(console: Console, results: list[CheckResult], width: int) -> None:
    if width >= 76:
        _print(console, _registered_table(results, width), width=width)
        return
    for idx, r in enumerate(results):
        if idx:
            _print(console, "", width=width)
        header = Text()
        header.append(r.site, style="bold green")
        if r.verified:
            header.append(" ✓", style="green")
        elif r.cached:
            header.append(" ↻", style="dim")
        header.append("  ·  ", style="bright_black")
        header.append(r.category, style="dim")
        header.append("  ·  ", style="bright_black")
        header.append_text(_confidence_text(r.confidence))
        _print(console, header, width=width, overflow="fold")
        details = Text(detail_text(r))
        _append_source(details, r)
        _print(console, _indent(details, 2), width=width, overflow="fold")


def _unknown_table(results: list[CheckResult], width: int = 100) -> Table:
    table = Table(
        box=box.SIMPLE_HEAD,
        expand=True,
        show_lines=False,
        padding=(0, 1),
        header_style="bold",
        border_style=_PANEL_BORDER,
        width=width,
    )
    table.add_column("Site", style="yellow", no_wrap=True)
    table.add_column("Reason", no_wrap=True)
    table.add_column("Details", overflow="fold", ratio=1)
    for r in results:
        details = Text(detail_text(r))
        _append_source(details, r)
        table.add_row(
            Text(r.site, style="yellow"),
            Text(reason_label(r.reason), style="yellow"),
            details,
        )
    return table


def _render_unknown(console: Console, results: list[CheckResult], width: int) -> None:
    if width >= 80:
        _print(console, _unknown_table(results, width), width=width)
        return
    for idx, r in enumerate(results):
        if idx:
            _print(console, "", width=width)
        header = Text()
        header.append(r.site, style="bold yellow")
        header.append("  ·  ", style="bright_black")
        header.append(reason_label(r.reason), style="yellow")
        _print(console, header, width=width, overflow="fold")
        details = Text(detail_text(r))
        _append_source(details, r)
        _print(console, _indent(details, 2), width=width, overflow="fold")


def _negative_table(results: list[CheckResult], width: int = 100) -> Table:
    grouped: dict[str, list[str]] = {}
    for r in results:
        grouped.setdefault(r.category or "other", []).append(r.site)
    table = Table(
        box=box.SIMPLE_HEAD,
        expand=True,
        show_lines=False,
        padding=(0, 1),
        header_style="bold",
        border_style=_PANEL_BORDER,
        width=width,
    )
    table.add_column("Category", style="dim", no_wrap=True)
    table.add_column("Not registered sites", style="magenta", overflow="fold", ratio=1)
    for category, sites in sorted(grouped.items(), key=lambda x: (-len(x[1]), x[0])):
        table.add_row(Text(category), Text(", ".join(sorted(sites)), style="magenta"))
    return table


def _render_negative(console: Console, results: list[CheckResult], width: int) -> None:
    if width >= 58:
        _print(console, _negative_table(results, width), width=width)
        return
    grouped: dict[str, list[str]] = {}
    for r in results:
        grouped.setdefault(r.category or "other", []).append(r.site)
    for idx, (category, sites) in enumerate(sorted(grouped.items(), key=lambda x: (-len(x[1]), x[0]))):
        if idx:
            _print(console, "", width=width)
        heading = Text()
        heading.append(category, style="bold magenta")
        heading.append(f"  ({len(sites)})", style="dim")
        _print(console, heading, width=width, overflow="fold")
        _print(console, _indent(Text(", ".join(sorted(sites)), style="magenta"), 2),
               width=width, overflow="fold")


def _aligned_panel(console: Console, title: str, rows: list[tuple[str, Text | list[Text]]]) -> Panel:
    if not rows:
        rows = [("", Text(""))]
    width = _content_width(console)
    narrow = width < NARROW_WIDTH
    body = Text()
    if narrow:
        first = True
        for label, value in rows:
            lines = value if isinstance(value, list) else [value]
            if not first:
                body.append("\n")
            first = False
            if label:
                body.append(label, style=_ACCENT)
                body.append("\n")
            for line_value in lines:
                body.append("  ")
                body.append_text(line_value)
                body.append("\n")
        if body.plain.endswith("\n"):
            body.right_crop(1)
    else:
        label_width = max(len(label) for label, _ in rows)
        first = True
        for label, value in rows:
            lines = value if isinstance(value, list) else [value]
            for idx, line_value in enumerate(lines):
                if not first:
                    body.append("\n")
                first = False
                if label and idx == 0:
                    body.append(label.ljust(label_width), style=_ACCENT)
                    body.append("  ")
                else:
                    body.append(" " * (label_width + 2))
                body.append_text(line_value)
    return Panel(
        body,
        title=f"[{_ACCENT}]{rich_escape(title)}[/{_ACCENT}]",
        box=box.ROUNDED,
        border_style=_PANEL_BORDER,
        padding=(0, 1),
        width=width,
    )


def _section(console: Console, label: str, count: int, style: str, *, note: str | None = None) -> None:
    width = _content_width(console)
    line = Text()
    line.append("▸ ", style=style)
    line.append(f"{label} ({count})", style=f"bold {style}")
    _print(console, "", width=width)
    if note and len(line.plain) + 2 + len(note) <= width:
        line.append(f"  {note}", style="dim")
        _print(console, line, width=width, overflow="fold")
    else:
        _print(console, line, width=width, overflow="fold")
        if note:
            _print(console, Text("  " + note, style="dim"), width=width, overflow="fold")


def print_findings(console: Console, findings: dict[str, Any], *, max_per_group: int | None = None) -> None:
    if not findings:
        return
    rows: list[tuple[str, Text]] = []
    for group, label in GROUP_LABELS.items():
        items = findings.get(group) or []
        if not items:
            continue
        shown = items if not max_per_group else items[:max_per_group]
        value = Text()
        for idx, item in enumerate(shown):
            if idx:
                value.append("  ·  ", style="bright_black")
            value.append(str(item.get("value", "")))
            sources = item.get("sources") or []
            if sources:
                value.append(f" ({', '.join(map(str, sources[:6]))})", style="dim")
        if max_per_group and len(items) > max_per_group:
            value.append(f"  … +{len(items) - max_per_group} more", style="dim")
        rows.append((label, value))
    if rows:
        width = _content_width(console)
        _print(console, _aligned_panel(console, "Discovered details", rows), width=width)


def _username_table(results: list[CheckResult], width: int = 100) -> Table:
    table = Table(
        box=box.SIMPLE_HEAD,
        expand=True,
        show_lines=False,
        padding=(0, 1),
        header_style="bold",
        border_style=_PANEL_BORDER,
        width=width,
    )
    table.add_column("Site", style="bold cyan", no_wrap=True)
    table.add_column("Handle", style="green", no_wrap=True)
    table.add_column("Category", style="dim", no_wrap=True)
    table.add_column("Profile / Details", overflow="fold", ratio=1)
    for r in results:
        handle = str((r.extra or {}).get("username", ""))
        table.add_row(
            Text(r.site, style="bold cyan"),
            Text("@" + handle, style="green"),
            Text(r.category),
            Text(detail_text(r)),
        )
    return table


def print_username_section(
    console: Console,
    results: list[CheckResult],
    meta: dict[str, Any],
) -> None:
    if not results and not meta:
        return
    width = _content_width(console)
    handles = meta.get("usernames") or []
    checked = meta.get("checked", 0)
    sites = meta.get("sites", 0)
    errors = meta.get("errors") or {}
    handle_label = ", ".join("@" + str(h) for h in handles)
    _section(
        console,
        "Username-derived profiles",
        len(results),
        "cyan",
        note=f"{checked} probes across {sites} sites for {handle_label}",
    )
    if results:
        if width >= 84:
            _print(console, _username_table(results, width), width=width)
        else:
            for idx, r in enumerate(results):
                if idx:
                    _print(console, "", width=width)
                handle = str((r.extra or {}).get("username", ""))
                header = Text()
                header.append(r.site, style="bold cyan")
                header.append("  ·  ", style="bright_black")
                header.append("@" + handle, style="green")
                header.append("  ·  ", style="bright_black")
                header.append(r.category, style="dim")
                _print(console, header, width=width, overflow="fold")
                _print(console, _indent(Text(detail_text(r)), 2), width=width, overflow="fold")
        _print(
            console,
            _indent(
                Text(
                    "Indirect signal: a handle may belong to someone else; kept separate from e-mail-confirmed results.",
                    style="dim",
                ),
                0,
            ),
            width=width,
        )
    if errors:
        summary = ", ".join(
            f"{reason_label(k)} {v}" for k, v in sorted(errors.items(), key=lambda x: -x[1])[:4]
        )
        _print(console, Text(f"Unavailable username probes: {summary}", style="dim"),
               width=width, overflow="fold")


def print_assessment(console: Console, assessment: dict[str, Any]) -> None:
    if not assessment:
        return
    risk = assessment.get("risk") or {}
    level = str(risk.get("level", "?")).upper()
    level_style = {
        "LOW": "bold green",
        "MODERATE": "bold yellow",
        "ELEVATED": "bold dark_orange",
        "HIGH": "bold red",
    }.get(level, "bold")
    exposure = Text()
    exposure.append(level, style=level_style)
    exposure.append(f"  {risk.get('score', 0)}/100", style="bold")
    exposure.append(
        f"  ·  {assessment.get('registered', 0)} confirmed · "
        f"identity link: {assessment.get('identity_link', 'none')} · "
        f"confidence: {risk.get('confidence', 'high')}",
        style="dim",
    )
    rows: list[tuple[str, Text]] = [("Exposure heuristic", exposure)]

    correlations = assessment.get("correlations") or []
    if correlations:
        labels = {
            "usernames": "username",
            "display_names": "name",
            "phones": "phone",
            "avatars": "avatar",
            "linked_accounts": "linked",
        }
        corr_lines: list[Text] = []
        for corr in correlations[:4]:
            label = labels.get(str(corr.get("type")), str(corr.get("type")))
            sites = ", ".join(map(str, (corr.get("sites") or [])[:4]))
            line = Text()
            line.append("• ", style="bright_black")
            line.append(f"{label} {corr.get('value')} on {corr.get('site_count')} sites")
            line.append(f"  ({sites})", style="dim")
            corr_lines.append(line)
        rows.append(("Correlations", corr_lines))

    factors = risk.get("factors") or []
    if factors:
        factor_lines: list[Text] = []
        for factor in factors:
            line = Text()
            line.append("• ", style="bright_black")
            line.append(f"{factor.get('label')} +{factor.get('points')}")
            line.append(f"  ({factor.get('detail')})", style="dim")
            factor_lines.append(line)
        rows.append(("Score factors", factor_lines))

    recommendations = assessment.get("recommendations") or []
    if recommendations:
        rec_lines: list[Text] = []
        for idx, text in enumerate(recommendations[:4]):
            rec_lines.append(Text(f"{idx + 1}) {text}"))
        rows.append(("Recommendations", rec_lines))

    width = _content_width(console)
    _print(console, _aligned_panel(console, "Assessment", rows), width=width)


def print_report(
    console: Console,
    report: ScanReport,
    *,
    show_all: bool = False,
    show_unknown: bool = False,
    only_used: bool = False,
    min_confidence: float = 0.0,
) -> None:
    width = _content_width(console)
    print_scan_header(console, report)
    print_intel(console, report.intel)

    mode = report.options.get("mode") == "username"
    results = report.results
    if min_confidence > 0:
        results = [r for r in results if r.status != Status.REGISTERED or r.confidence >= min_confidence]

    registered = [r for r in results if r.status == Status.REGISTERED]
    unknown = [r for r in results if r.status == Status.UNKNOWN]
    errors = [r for r in results if r.status == Status.ERROR]
    negative = [r for r in results if r.status == Status.NOT_REGISTERED]

    reg_label = "Found profiles" if mode else "Registered"
    if registered:
        _section(console, reg_label, len(registered), "green")
        _render_registered(console, registered, width)
    else:
        _section(
            console,
            reg_label,
            0,
            "green",
            note="no profiles matched" if mode else "no confirmed accounts found",
        )

    findings = report.findings()
    if findings:
        _print(console, "", width=width)
        print_findings(console, findings)

    if report.username_results or report.username_meta:
        if not mode:
            print_username_section(console, report.username_results, report.username_meta)

    if not mode:
        assessment = report.assessment()
        if assessment.get("registered") or assessment.get("recommendations"):
            _print(console, "", width=width)
            print_assessment(console, assessment)

    if not only_used and not mode:
        pending = unknown + errors
        if pending:
            from collections import Counter

            breakdown = Counter(reason_label(r.reason) for r in pending)
            _section(console, "Unknown / not verifiable", len(pending), "yellow")
            reason_tokens = [
                Text(f"{label} {count}", style="dim") for label, count in breakdown.most_common()
            ]
            _wrap_styled(
                console, reason_tokens, width=width,
                prefix=Text("  Reasons  ", style="dim"), sep="  ·  ",
            )
            if show_unknown:
                _print(console, "", width=width)
                _render_unknown(console, pending, width)
            else:
                names = ", ".join(r.site for r in pending)
                _print(console, Text(f"  Sites: {names}", style="dim"), width=width, overflow="fold")
                _print(
                    console,
                    Text("  (use --show-unknown for details or --proxy for blocked hosts)", style="dim"),
                    width=width, overflow="fold",
                )

        if show_all and negative:
            _section(console, "Not registered", len(negative), "magenta")
            _render_negative(console, negative, width)
        elif negative:
            _section(
                console,
                "Not registered",
                len(negative),
                "magenta",
                note="use --all to list them",
            )

    counts = report.counts()
    _print(console, "", width=width)
    _print(console, Text("─" * width, style="bright_black"), width=width)
    summary_tokens: list[Text] = []
    if mode:
        umeta = report.username_meta or {}
        summary_tokens.append(Text(f"✓ found profiles {counts.get('registered', 0)}", style="green"))
        summary_tokens.append(Text(f"{umeta.get('checked', 0)} probes", style="dim"))
        err_total = sum((umeta.get("errors") or {}).values())
        if err_total:
            summary_tokens.append(Text(f"! unavailable {err_total}", style="yellow"))
    else:
        summary_tokens.append(Text(f"✓ registered {counts.get('registered', 0)}", style="green"))
        summary_tokens.append(Text(f"✗ not registered {counts.get('not_registered', 0)}", style="magenta"))
        summary_tokens.append(Text(f"? unknown {counts.get('unknown', 0)}", style="yellow"))
        if counts.get("error", 0):
            summary_tokens.append(Text(f"! errors {counts['error']}", style="red"))
        if report.username_results:
            summary_tokens.append(Text(f"username hits {len(report.username_results)}", style="cyan"))
    _wrap_styled(console, summary_tokens, width=width,
                 prefix=Text("Summary  ", style="bold"), sep="  ·  ")
    footer = Text()
    footer.append(f"Passenger v{__version__}", style="dim")
    footer.append("  ·  by ", style="dim")
    footer.append(__developer__, style="bold magenta")
    _print(console, footer, width=width, overflow="fold")


def print_modules(console: Console, entries: Iterable[Any], *, show_all: bool = False) -> None:
    width = _content_width(console)
    rows: list[Any] = []
    count = 0
    for entry in entries:
        spec = entry.spec
        if spec.adult and not show_all:
            continue
        count += 1
        rows.append(spec)
    if width >= 100:
        table = Table(
            box=box.SIMPLE_HEAD,
            expand=True,
            show_lines=False,
            header_style="bold",
            border_style=_PANEL_BORDER,
            width=width,
        )
        table.add_column("Site", style="bold cyan", no_wrap=True)
        table.add_column("Domain", no_wrap=True)
        table.add_column("Category", no_wrap=True)
        table.add_column("Source", no_wrap=True)
        table.add_column("Method", no_wrap=True)
        table.add_column("Description", overflow="fold", ratio=1)
        for spec in rows:
            table.add_row(
                rich_escape(spec.name),
                rich_escape(spec.domain),
                rich_escape(spec.category),
                rich_escape(spec.source),
                rich_escape(spec.method),
                rich_escape(spec.description),
            )
        _print(console, table, width=width)
    elif width >= 68:
        table = Table(
            box=box.SIMPLE_HEAD,
            expand=True,
            show_lines=False,
            header_style="bold",
            border_style=_PANEL_BORDER,
            width=width,
        )
        table.add_column("Site", style="bold cyan", no_wrap=True)
        table.add_column("Category", no_wrap=True)
        table.add_column("Source", no_wrap=True)
        table.add_column("Description", overflow="fold", ratio=1)
        for spec in rows:
            table.add_row(
                rich_escape(spec.name),
                rich_escape(spec.category),
                rich_escape(spec.source),
                rich_escape(spec.description),
            )
        _print(console, table, width=width)
    else:
        for idx, spec in enumerate(rows):
            if idx:
                _print(console, "", width=width)
            head = Text()
            head.append(spec.name, style="bold cyan")
            if spec.domain:
                head.append("  ·  ", style="bright_black")
                head.append(spec.domain, style="dim")
            _print(console, head, width=width, overflow="fold")
            meta = Text(
                f"{spec.category} · {spec.source} · {spec.method}", style="dim"
            )
            _print(console, _indent(meta, 2), width=width, overflow="fold")
            if spec.description:
                _print(console, _indent(Text(spec.description), 2), width=width, overflow="fold")
    _print(console, Text(f"{count} modules", style="dim"), width=width)


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------


def write_json(report: ScanReport, path: str | Path) -> None:
    Path(path).expanduser().write_text(
        json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def _csv_row(result: CheckResult, kind: str = "email") -> dict[str, Any]:
    data = result.to_dict()
    data.pop("extra", None)
    data["extra_json"] = json.dumps(result.extra, ensure_ascii=False) if result.extra else ""
    data["kind"] = kind
    return data


def write_csv(report: ScanReport, path: str | Path) -> None:
    rows = [_csv_row(r, "email") for r in report.results]
    rows += [_csv_row(r, "username") for r in report.username_results]
    fields = [
        "site", "domain", "category", "status", "confidence", "confidence_label",
        "verified", "cached", "control", "source", "method", "detail", "evidence",
        "profile_url", "reason", "error", "elapsed_ms", "adult", "extra_json", "kind",
    ]
    with Path(path).expanduser().open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow(row)


def _md_escape(text: Any) -> str:
    return str(text or "").replace("|", "\\|").replace("\n", " ")


def write_markdown(report: ScanReport, path: str | Path) -> None:
    data = report.to_dict()
    counts = data["counts"]
    lines: list[str] = []
    lines.append(f"# Passenger report — {report.email}")
    lines.append("")
    lines.append(f"_Passenger v{__version__} · by {__developer__}_")
    lines.append(f"- Scanned: {report.started_at}")
    lines.append(f"- Duration: {report.duration_s:.1f}s")
    lines.append(f"- Sites checked: {len(report.results)}")
    lines.append(
        f"- Registered: {counts.get('registered', 0)} · Unknown/error: "
        f"{counts.get('unknown', 0) + counts.get('error', 0)} · Not registered: {counts.get('not_registered', 0)}"
    )
    if report.canonical != report.email.lower():
        lines.append(f"- Canonical alias: `{report.canonical}`")
    intel = report.intel or {}
    if intel.get("provider"):
        lines.append(f"- Mail provider: {intel['provider']}")
    if intel.get("disposable"):
        lines.append("- ⚠️ Disposable e-mail domain")
    if isinstance(intel.get("breaches"), dict) and intel["breaches"].get("checked"):
        lines.append(f"- Breaches (HIBP): {intel['breaches'].get('count', 0)}")
    findings = report.findings()
    if findings:
        lines.append("")
        lines.append("## Discovered details")
        lines.append("")
        for group, label in GROUP_LABELS.items():
            items = findings.get(group) or []
            if not items:
                continue
            rendered = []
            for item in items:
                sources = ", ".join(map(str, item.get("sources") or []))
                rendered.append(f"`{_md_escape(item.get('value'))}`" + (f" ({_md_escape(sources)})" if sources else ""))
            lines.append(f"- **{label}:** " + " · ".join(rendered))
    rdap = intel.get("rdap")
    if isinstance(rdap, dict):
        if rdap.get("created"):
            age = rdap.get("age_days")
            age_txt = f" ({age / 365.25:.1f}y ago)" if isinstance(age, int) else ""
            lines.append(f"- Domain registered: {str(rdap.get('created'))[:10]}{age_txt}")
        if rdap.get("registrar"):
            lines.append(f"- Registrar: {rdap.get('registrar')}")
        if rdap.get("dnssec") is not None:
            lines.append(f"- DNSSEC: {'yes' if rdap.get('dnssec') else 'no'}")
    dns = intel.get("dns")
    if isinstance(dns, dict):
        dmarc_state = (
            "yes" + (f" (p={dns.get('dmarc_policy')})" if dns.get("dmarc_policy") else "")
            if dns.get("dmarc")
            else "no"
        )
        lines.append(f"- SPF: {'yes' if dns.get('spf') else 'no'} · DMARC: {dmarc_state}")
    mode = report.options.get("mode") == "username"
    if not mode:
        assessment = report.assessment()
        risk = assessment.get("risk") or {}
        lines.append("")
        lines.append("## Assessment")
        lines.append("")
        lines.append(
            f"- Exposure heuristic: **{str(risk.get('level', '?')).upper()}** "
            f"({risk.get('score', 0)}/100) · identity link: {assessment.get('identity_link')} · "
            f"confidence: {risk.get('confidence')}"
        )
        for corr in (assessment.get("correlations") or [])[:8]:
            sources = ", ".join(map(str, corr.get("sites") or []))
            lines.append(
                f"- Correlation ({corr.get('type')}): `{_md_escape(corr.get('value'))}` on "
                f"{corr.get('site_count')} sites ({_md_escape(sources)})"
            )
        for factor in risk.get("factors") or []:
            lines.append(
                f"- Factor: {factor.get('label')} (+{factor.get('points')}) — {_md_escape(factor.get('detail'))}"
            )
        for rec in assessment.get("recommendations") or []:
            lines.append(f"- Recommendation: {_md_escape(rec)}")
    lines.append("")
    lines.append("## Found profiles" if mode else "## Registered accounts")
    lines.append("")
    registered = [r for r in report.results if r.status == Status.REGISTERED]
    if registered:
        lines.append("| Site | Category | Confidence | Verified | Source | Details |")
        lines.append("|---|---|---:|:---:|---|---|")
        for r in registered:
            lines.append(
                f"| {_md_escape(r.site)} | {r.category} | {int(round(r.confidence * 100))}% | "
                f"{'✔' if r.verified else '–'} | {r.source} | {_md_escape(detail_text(r))} |"
            )
    else:
        lines.append("_No confirmed accounts found._")
    unknown = [r for r in report.results if r.status in (Status.UNKNOWN, Status.ERROR)]
    if unknown:
        from collections import Counter

        reason_counts = Counter(reason_label(r.reason) for r in unknown)
        lines.append("")
        lines.append(f"## Unknown / not verifiable ({len(unknown)})")
        lines.append("")
        lines.append(
            "Reasons: " + " · ".join(f"{label} {count}" for label, count in reason_counts.most_common())
        )
        lines.append("")
        lines.append("| Site | Category | Reason | Source | Details |")
        lines.append("|---|---|---|---|---|")
        for r in unknown:
            lines.append(
                f"| {_md_escape(r.site)} | {r.category} | {reason_label(r.reason)} | {r.source} | {_md_escape(detail_text(r))} |"
            )
    negative = [r for r in report.results if r.status == Status.NOT_REGISTERED]
    if negative:
        lines.append("")
        lines.append(f"## Not registered ({len(negative)})")
        lines.append("")
        lines.append("| Site | Category | Confidence | Source |")
        lines.append("|---|---|---:|---|")
        for r in negative:
            lines.append(
                f"| {_md_escape(r.site)} | {r.category} | {int(round(r.confidence * 100))}% | {r.source} |"
            )
    if report.username_results or report.username_meta:
        umeta = report.username_meta or {}
        lines.append("")
        lines.append(f"## Username-derived profiles ({len(report.username_results)})")
        lines.append("")
        lines.append(
            f"_Indirect signals: {umeta.get('checked', 0)} probes across {umeta.get('sites', 0)} sites for "
            + ", ".join("@" + str(h) for h in (umeta.get("usernames") or []))
            + "._"
        )
        lines.append("")
        if report.username_results:
            lines.append("| Site | Handle | Category | Profile / Details |")
            lines.append("|---|---|---|---|")
            for r in report.username_results:
                handle = "@" + str((r.extra or {}).get("username", ""))
                lines.append(
                    f"| {_md_escape(r.site)} | {_md_escape(handle)} | {_md_escape(r.category)} | {_md_escape(detail_text(r))} |"
                )
        else:
            lines.append("_No username-derived profiles matched._")
    Path(path).expanduser().write_text("\n".join(lines) + "\n", encoding="utf-8")


_HTML_STYLE = """
:root { color-scheme: dark; --bg:#0d1117; --panel:#161b22; --border:#30363d; --text:#e6edf3;
  --dim:#8b949e; --green:#3fb950; --yellow:#d29922; --red:#f85149; --magenta:#bc8cff; --accent:#58a6ff; }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text);
  font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
.wrap { max-width: 1180px; margin: 0 auto; padding: 28px 20px 60px; }
header h1 { margin:0 0 4px; font-size: 26px; letter-spacing:-.02em; }
header h1 span { color: var(--accent); }
.sub { color: var(--dim); font-size: 14px; word-break: break-all; }
.cards { display:grid; grid-template-columns: repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin:22px 0; }
.card { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:14px 16px; }
.card .n { font-size: 26px; font-weight: 700; }
.card .l { color: var(--dim); font-size: 12px; text-transform: uppercase; letter-spacing:.06em; }
.card.green .n { color: var(--green); } .card.magenta .n { color: var(--magenta); }
.card.yellow .n { color: var(--yellow); } .card.red .n { color: var(--red); }
.card.cyan .n { color: var(--accent); }
.panel { background:var(--panel); border:1px solid var(--border); border-radius:10px; padding:14px 16px; margin:14px 0; }
.panel h2 { margin:0 0 8px; font-size: 14px; color: var(--dim); text-transform:uppercase; letter-spacing:.06em; }
.kv { display:grid; grid-template-columns: 170px 1fr; gap:4px 14px; font-size:14px; }
.kv dt { color: var(--dim); } .kv dd { margin:0; word-break: break-word; }
.toolbar { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin:18px 0 10px; }
.toolbar input { flex:1 1 240px; background:var(--panel); color:var(--text);
  border:1px solid var(--border); border-radius:8px; padding:9px 12px; font-size:14px; }
button.tab { background:var(--panel); color:var(--text); border:1px solid var(--border);
  border-radius:8px; padding:8px 12px; cursor:pointer; font-size:13px; }
button.tab.active { border-color: var(--accent); color: var(--accent); }
table { width:100%; border-collapse:collapse; font-size:13.5px; margin-top:6px; }
th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); vertical-align:top; }
th { color:var(--dim); font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:.05em; }
tr.registered td.site { color:var(--green); font-weight:600; }
tr.unknown td.site { color:var(--yellow); } tr.negative td.site { color:var(--magenta); }
tr.error td.site { color:var(--red); }
.badge { display:inline-block; padding:1px 7px; border-radius:999px; font-size:11px; border:1px solid var(--border); color:var(--dim); }
.badge.ok { color:var(--green); border-color:rgba(63,185,80,.4); }
.badge.warn { color:var(--yellow); border-color:rgba(210,153,34,.4); }
.badge.bad { color:var(--red); border-color:rgba(248,81,73,.4); }
.site { white-space:nowrap; } .cat, .src, .reason { color:var(--dim); white-space:nowrap; }
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12.5px; }
.muted { color:var(--dim); }
footer { margin-top:26px; color:var(--dim); font-size:12px; }
.hidden { display:none; }
@media (max-width:720px){ .cat, .src, .reason, .conf { display:none; } .kv{grid-template-columns:1fr;} }
"""

_HTML_SCRIPT = """
const q = document.getElementById('q');
const tabs = [...document.querySelectorAll('button.tab')];
const rows = [...document.querySelectorAll('tbody tr')];
let active = 'all';
function apply() {
  const needle = (q.value || '').toLowerCase();
  rows.forEach(tr => {
    const st = tr.dataset.status;
    const text = tr.innerText.toLowerCase();
    const okTab = active === 'all' || (active === 'registered' && st === 'registered')
      || (active === 'unknown' && (st === 'unknown' || st === 'error'))
      || (active === 'not_registered' && st === 'not_registered');
    tr.classList.toggle('hidden', !(okTab && text.includes(needle)));
  });
}
tabs.forEach(t => t.addEventListener('click', () => {
  active = t.dataset.filter; tabs.forEach(x => x.classList.toggle('active', x === t)); apply();
}));
q.addEventListener('input', apply);
document.querySelectorAll('[data-count]').forEach(el => {
  const key = el.dataset.count;
  el.textContent = rows.filter(r => key === 'all' || (key === 'unknown' ? ['unknown','error'].includes(r.dataset.status) : r.dataset.status === key)).length;
});
"""


def _status_class(result: CheckResult) -> str:
    return {
        Status.REGISTERED: "registered",
        Status.UNKNOWN: "unknown",
        Status.ERROR: "error",
        Status.NOT_REGISTERED: "negative",
    }.get(result.status, "unknown")


def _status_label(result: CheckResult) -> str:
    return {
        Status.REGISTERED: "registered",
        Status.UNKNOWN: "unknown",
        Status.ERROR: "error",
        Status.NOT_REGISTERED: "not registered",
    }.get(result.status, result.status.value)


def _e(value: Any) -> str:
    return html.escape(str(value), quote=True)


def write_html(report: ScanReport, path: str | Path) -> None:
    counts = report.counts()
    intel = report.intel or {}
    rows: list[str] = []
    for r in report.results:
        verified = '<span class="badge ok">verified ✔</span>' if r.verified else (
            '<span class="badge">cached</span>' if r.cached else '<span class="muted">–</span>'
        )
        badges: list[str] = []
        if r.control == "passed":
            badges.append('<span class="badge ok">control ✔</span>')
        if r.control == "failed":
            badges.append('<span class="badge bad">control failed</span>')
        details = detail_text(r)
        if badges:
            details += " " + " ".join(badges)
        rows.append(
            f'<tr class="{_status_class(r)}" data-status="{_e(r.status.value)}">'
            f'<td class="site">{_e(r.site)}</td>'
            f'<td class="cat">{_e(r.category)}</td>'
            f'<td>{_e(_status_label(r))}</td>'
            f'<td class="conf">{int(round(r.confidence * 100))}%</td>'
            f'<td>{verified}</td>'
            f'<td class="reason">{_e(reason_label(r.reason) if r.status in (Status.UNKNOWN, Status.ERROR) else "-")}</td>'
            f'<td class="src">{_e(r.source)}</td>'
            f'<td>{_e(details)}</td>'
            f"</tr>"
        )

    intel_rows: list[str] = []
    if intel.get("provider"):
        intel_rows.append(f"<dt>Mail provider</dt><dd>{_e(intel['provider'])}</dd>")
    mx = intel.get("mx")
    if isinstance(mx, dict) and mx.get("mx"):
        hosts = ", ".join(str(m.get("host")) for m in mx["mx"][:4])
        intel_rows.append(f"<dt>MX records</dt><dd class='mono'>{_e(hosts)}</dd>")
    rdap = intel.get("rdap")
    if isinstance(rdap, dict) and (rdap.get("created") or rdap.get("registrar")):
        parts: list[str] = []
        if rdap.get("created"):
            age = rdap.get("age_days")
            parts.append(
                f"registered {_e(str(rdap.get('created'))[:10])}"
                + (f" ({age / 365.25:.1f}y ago)" if isinstance(age, int) else "")
            )
        if rdap.get("registrar"):
            parts.append(f"registrar {_e(rdap.get('registrar'))}")
        if rdap.get("expires"):
            parts.append(f"expires {_e(str(rdap.get('expires'))[:10])}")
        intel_rows.append(f"<dt>Domain</dt><dd>{' · '.join(parts)}</dd>")
    dns = intel.get("dns")
    if isinstance(dns, dict):
        dns_bits = [f"SPF {'✓' if dns.get('spf') else '✗'}"]
        if dns.get("dmarc"):
            policy = dns.get("dmarc_policy")
            dns_bits.append("DMARC ✓" + (f" {_e(policy)}" if policy else ""))
        else:
            dns_bits.append("DMARC ✗")
        if isinstance(rdap, dict) and rdap.get("dnssec") is not None:
            dns_bits.append(f"DNSSEC {'✓' if rdap.get('dnssec') else '✗'}")
        if dns.get("ns"):
            dns_bits.append(f"NS {_e(dns['ns'][0])}" + (f" (+{len(dns['ns']) - 1})" if len(dns["ns"]) > 1 else ""))
        intel_rows.append(f"<dt>DNS security</dt><dd>{' · '.join(dns_bits)}</dd>")
    if intel.get("canonical") and intel.get("canonical") != report.email.lower():
        intel_rows.append(f"<dt>Canonical alias</dt><dd>{_e(intel['canonical'])}</dd>")
    flags = []
    if intel.get("disposable"):
        flags.append("disposable e-mail domain")
    if intel.get("role_account"):
        flags.append("role / shared mailbox")
    if intel.get("typo_suggestion"):
        flags.append(f"possible typo — did you mean @{intel['typo_suggestion']}?")
    if flags:
        intel_rows.append(f"<dt>Warnings</dt><dd>{_e(' · '.join(flags))}</dd>")
    grav = intel.get("gravatar")
    if isinstance(grav, dict) and grav.get("exists"):
        profile = _e(grav.get("profile_url") or "")
        name = _e(grav.get("display_name") or grav.get("username") or "exists")
        if profile:
            link = '<a href="' + profile + '" style="color:var(--accent)">' + profile + "</a>"
        else:
            link = ""
        intel_rows.append(f"<dt>Gravatar</dt><dd>{name} {link}</dd>")
    breaches = intel.get("breaches")
    if isinstance(breaches, dict) and breaches.get("checked"):
        if breaches.get("error"):
            intel_rows.append(f"<dt>Breaches (HIBP)</dt><dd>{_e(breaches['error'])}</dd>")
        elif breaches.get("breaches"):
            items = "".join(
                f"<li><strong>{_e(b.get('name'))}</strong> — {_e(b.get('title'))} ({_e(b.get('date'))})"
                f"<span class='muted'> · {_e(', '.join(map(str, b.get('data_classes', [])[:6])))}</span></li>"
                for b in breaches["breaches"]
            )
            intel_rows.append(f"<dt>Breaches (HIBP)</dt><dd>{breaches.get('count')} breach(es)<ul>{items}</ul></dd>")
        else:
            intel_rows.append("<dt>Breaches (HIBP)</dt><dd>none found</dd>")

    intel_html = (
        f"<div class='panel'><h2>Preflight intel</h2><dl class='kv'>{''.join(intel_rows)}</dl></div>"
        if intel_rows
        else ""
    )

    findings = report.findings()
    finding_rows: list[str] = []
    for group, label in GROUP_LABELS.items():
        items = findings.get(group) or []
        if not items:
            continue
        chips: list[str] = []
        for item in items[:40]:
            value = _e(item.get("value"))
            sources = _e(", ".join(map(str, item.get("sources") or [])))
            suffix = f' <span class="muted">· {sources}</span>' if sources else ""
            chips.append(f'<span class="badge" style="white-space:normal">{value}{suffix}</span>')
        if len(items) > 40:
            chips.append(f'<span class="muted">+{len(items) - 40} more</span>')
        finding_rows.append(f"<dt>{_e(label)}</dt><dd>{' '.join(chips)}</dd>")
    findings_html = (
        f"<div class='panel'><h2>Discovered details</h2><dl class='kv'>{''.join(finding_rows)}</dl></div>"
        if finding_rows
        else ""
    )

    assessment_html = ""
    if report.options.get("mode") != "username":
        assessment = report.assessment()
        risk = assessment.get("risk") or {}
        level = str(risk.get("level", "low")).lower()
        badge_class = {"low": "ok", "moderate": "warn", "elevated": "warn", "high": "bad"}.get(level, "warn")
        arows: list[str] = []
        arows.append(
            f"<dt>Exposure heuristic</dt><dd><span class='badge {badge_class}'>{_e(level.upper())} "
            f"{risk.get('score', 0)}/100</span> <span class='muted'>· {assessment.get('registered', 0)} confirmed "
            f"account(s) · identity link: {_e(assessment.get('identity_link'))} · confidence: "
            f"{_e(risk.get('confidence'))}</span></dd>"
        )
        corr_rows = []
        for corr in (assessment.get("correlations") or [])[:12]:
            sites_text = ", ".join(map(str, corr.get("sites") or []))
            corr_rows.append(
                f"<li><strong>{_e(corr.get('value'))}</strong> <span class='muted'>"
                f"({_e(corr.get('type'))}, {corr.get('site_count')} sites: {_e(sites_text)})</span></li>"
            )
        if corr_rows:
            arows.append(f"<dt>Correlations</dt><dd><ul>{''.join(corr_rows)}</ul></dd>")
        factor_rows = []
        for factor in risk.get("factors") or []:
            factor_rows.append(
                f"<li><strong>{_e(factor.get('label'))}</strong> <span class='badge warn'>+{factor.get('points')}</span> "
                f"<span class='muted'>{_e(factor.get('detail'))}</span></li>"
            )
        if factor_rows:
            arows.append(f"<dt>Score factors</dt><dd><ul>{''.join(factor_rows)}</ul></dd>")
        rec_rows = [
            f"<li>{_e(rec)}</li>" for rec in (assessment.get("recommendations") or [])
        ]
        if rec_rows:
            arows.append(f"<dt>Recommendations</dt><dd><ul>{''.join(rec_rows)}</ul></dd>")
        arows.append(f"<dt>Note</dt><dd class='muted'>{_e(risk.get('note', ''))}</dd>")
        assessment_html = (
            f"<div class='panel'><h2>Assessment</h2><dl class='kv'>{''.join(arows)}</dl></div>"
        )

    username_html = ""
    if report.username_results or report.username_meta:
        umeta = report.username_meta or {}
        handle_text = ", ".join("@" + str(h) for h in (umeta.get("usernames") or []))
        note = (
            f"{umeta.get('checked', 0)} probes across {umeta.get('sites', 0)} sites for {handle_text} "
            "· indirect signals, not e-mail-confirmed"
        )
        urows: list[str] = []
        for r in report.username_results:
            handle = "@" + str((r.extra or {}).get("username", ""))
            urows.append(
                '<tr class="registered" data-status="registered">'
                f'<td class="site">{_e(r.site)}</td>'
                f"<td>{_e(handle)}</td>"
                f'<td class="cat">{_e(r.category)}</td>'
                f"<td>{_e(detail_text(r))}</td>"
                "</tr>"
            )
        table_html = (
            "<div style='overflow-x:auto'><table><thead><tr><th>Site</th><th>Handle</th>"
            "<th>Category</th><th>Profile / Details</th></tr></thead><tbody>"
            + "".join(urows)
            + "</tbody></table></div>"
            if urows
            else "<div class='muted'>No username-derived profiles matched.</div>"
        )
        username_html = (
            f"<div class='panel'><h2>Username-derived profiles ({len(report.username_results)})</h2>"
            f"<div class='sub'>{_e(note)}</div>{table_html}</div>"
        )

    user_card = (
        f'<div class="card cyan"><div class="n">{len(report.username_results)}</div>'
        '<div class="l">Username hits</div></div>'
        if report.username_results
        else ""
    )
    generated = report.started_at
    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Passenger report — {_e(report.email)}</title>
<style>{_HTML_STYLE}</style>
</head>
<body>
<div class="wrap">
<header>
  <h1><span>Passenger</span> report</h1>
  <div class="sub">{_e(report.email)} · generated {_e(generated)} · {len(report.results)} sites in {report.duration_s:.1f}s</div>
</header>
<div class="cards">
  <div class="card green"><div class="n">{counts.get('registered', 0)}</div><div class="l">Registered</div></div>
  <div class="card yellow"><div class="n">{counts.get('unknown', 0)}</div><div class="l">Unknown</div></div>
  <div class="card red"><div class="n">{counts.get('error', 0)}</div><div class="l">Errors</div></div>
  <div class="card magenta"><div class="n">{counts.get('not_registered', 0)}</div><div class="l">Not registered</div></div>
  {user_card}
</div>
{intel_html}
{assessment_html}
{findings_html}
{username_html}
<div class="toolbar">
  <button class="tab active" data-filter="all">All</button>
  <button class="tab" data-filter="registered">Registered</button>
  <button class="tab" data-filter="unknown">Unknown / errors</button>
  <button class="tab" data-filter="not_registered">Not registered</button>
  <input id="q" type="search" placeholder="Filter by site, category, detail…">
</div>
<div class="panel" style="padding:0; overflow-x:auto;">
<table>
<thead><tr><th>Site</th><th>Category</th><th>Status</th><th>Confidence</th><th>Verified</th><th>Reason</th><th>Source</th><th>Details</th></tr></thead>
<tbody>
{''.join(rows)}
</tbody>
</table>
</div>
<footer>Passenger v{__version__} · by {__developer__} · precision-first OSINT: “unknown” results were blocked, rate limited, ambiguous or failed verification and are never counted as negatives. Username-derived profiles are indirect handle matches and are not e-mail-confirmed. Only scan addresses you are authorised to investigate.</footer>
</div>
<script>{_HTML_SCRIPT}</script>
</body>
</html>
"""
    Path(path).expanduser().write_text(doc, encoding="utf-8")


def export_report(report: ScanReport, path: str | Path, fmt: str | None = None) -> str:
    """Write a report in a format inferred from the extension (or explicit)."""

    target = Path(path).expanduser()
    chosen = (fmt or target.suffix.lstrip(".") or "json").lower()
    if chosen in ("json",):
        write_json(report, target)
    elif chosen in ("csv",):
        write_csv(report, target)
    elif chosen in ("md", "markdown"):
        write_markdown(report, target)
    elif chosen in ("html", "htm"):
        write_html(report, target)
    else:
        raise ValueError(f"unsupported report format: {chosen}")
    return chosen
