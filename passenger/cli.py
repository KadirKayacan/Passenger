"""Command-line interface for Passenger."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.markup import escape as rich_escape

from . import __developer__, __version__
from . import impersonate, output
from .bridge_holehe import holehe_available, load_holehe_entries
from .bridge_mailaccess import load_mailaccess_entries
from .bridge_userscanner import (
    configure_userscanner,
    load_userscanner_entries,
    userscanner_available,
)
from .bridge_usernames import (
    derive_usernames,
    filter_username_entries,
    load_username_entries,
    scan_usernames,
    username_scanner_available,
)
from .cache import Cache, default_cache_path
from .declarative import load_declarative_dirs
from .engine import ScanConfig, scan
from .intel import gather_intel
from .models import CheckResult, ScanReport
from .preflight import alias_variants, normalize_email, validate_syntax
from .registry import (
    CATEGORIES,
    SiteEntry,
    compose_fallback_entry,
    load_python_plugins,
    native_entries,
)

COMMANDS = {"scan", "modules", "intel", "cache", "version", "help", "username"}

EPILOG = """\
examples:
  passenger scan user@example.com
  passenger user@example.com --only-used --show-unknown
  passenger user@example.com --deep -o report.html
  passenger user@example.com -o report.json --html report.html --csv report.csv
  passenger user@example.com --breaches --aliases
  passenger user@example.com --usernames --only-used
  passenger username johndoe --categories development,social
  passenger modules --category social,development
  passenger intel user@example.com --breaches

exit codes: 0 ok · 1 error/invalid target · 2 --fail-on-registered matched · 130 interrupted

Authorised use only. Only scan addresses that you own or have explicit permission
to investigate. Passenger performs non-intrusive existence probes and never logs in
or uses credentials.
"""


def _split_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [part.strip() for part in str(value).split(",") if part.strip()]


def _add_display_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    p.add_argument("--quiet", action="store_true", help="suppress banner, progress and table output")
    p.add_argument("--no-progress", action="store_true", help="disable the live progress bar")


def _add_network_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--concurrency", type=int, default=16, help="global concurrent site checks (default: 16)")
    p.add_argument("--per-host", type=int, default=1, help="max concurrent requests per hostname (default: 1)")
    p.add_argument("--host-delay", type=float, default=0.15, help="minimum seconds between requests to one host (default: 0.15)")
    p.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds (default: 10)")
    p.add_argument("--retries", type=int, default=1, help="retries on transient network errors (default: 1)")
    p.add_argument("--proxy", default=None, help="HTTP(S)/SOCKS proxy URL, e.g. http://127.0.0.1:8080")
    p.add_argument("--user-agent", default=None, help="custom User-Agent for all requests")
    p.add_argument("--no-http2", action="store_true", help="disable HTTP/2 (some checks such as Mozilla need it)")
    p.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")


def _add_accuracy_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--verify", action=argparse.BooleanOptionalAction, default=True,
                   help="independently re-check every positive finding (default: on)")
    p.add_argument("--verify-negatives", action="store_true",
                   help="also re-check negative findings (slower, higher precision)")
    p.add_argument("--control", action="store_true",
                   help="send a random control address to each site (positives and negatives) to detect wildcard endpoints")
    p.add_argument("--control-positives", action=argparse.BooleanOptionalAction, default=True,
                   help="automatically run the wildcard control probe for every positive result (default: on)")
    p.add_argument("--paranoid", action="store_true",
                   help="shorthand for --verify --verify-negatives --control and 2 retries")
    p.add_argument("--deep", action="store_true", help="alias for --paranoid")
    p.add_argument("--include-intrusive", action="store_true",
                   help="enable intrusive checks (e.g. password-reset probes that send an e-mail to existing accounts)")


def _add_cache_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--cache", action=argparse.BooleanOptionalAction, default=True,
                   help="use the local SQLite result cache (default: on)")
    p.add_argument("--cache-ttl", type=float, default=24.0, help="cache lifetime in hours (default: 24)")
    p.add_argument("--refresh", action="store_true", help="ignore cached results and re-scan")
    p.add_argument("--clear-cache", action="store_true", help="empty the cache before scanning")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="passenger",
        description="Passenger — precision-first e-mail account footprint scanner.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"Passenger {__version__} · by {__developer__}")
    sub = parser.add_subparsers(dest="command")

    # --- scan ---------------------------------------------------------
    p = sub.add_parser("scan", help="scan an e-mail address across sites", epilog=EPILOG,
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("email", nargs="+", metavar="EMAIL", help="target e-mail address(es)")
    _add_display_args(p)
    _add_network_args(p)
    _add_accuracy_args(p)
    _add_cache_args(p)
    p.add_argument("--only-used", action="store_true", help="show only registered accounts")
    p.add_argument("--show-unknown", action=argparse.BooleanOptionalAction, default=True,
                   help="list unknown/error probes with reasons (default: on)")
    p.add_argument("--all", dest="show_all", action=argparse.BooleanOptionalAction, default=True,
                   help="also list negative results (default: on)")
    p.add_argument("--min-confidence", type=float, default=0.0,
                   help="hide registered results below this confidence (0-1)")
    p.add_argument("--sites", default=None, help="comma-separated site names to include")
    p.add_argument("--skip", default=None, help="comma-separated site names to exclude")
    p.add_argument("--categories", default=None, help="comma-separated categories to include")
    p.add_argument("--exclude-categories", default=None, help="comma-separated categories to exclude")
    p.add_argument("--include-adult", action="store_true", help="include adult sites (excluded by default)")
    p.add_argument("--source", default="all",
                   help="comma-separated sources: all,native,declarative,mailaccess,plugin,userscanner,holehe (default: all)")
    p.add_argument("--no-mailaccess", action="store_true",
                   help="do not load the bundled MailAccess declarative e-mail specs")
    p.add_argument("--no-userscanner", action="store_true",
                   help="do not load the optional user-scanner community module pack")
    p.add_argument("--no-holehe", action="store_true", help="do not load the optional holehe legacy module pack")
    p.add_argument("--sites-dir", action="append", default=[], metavar="DIR",
                   help="additional directory with declarative *.json site definitions (repeatable)")
    p.add_argument("--plugins", action="append", default=[], metavar="PATH",
                   help="Python plugin file or directory using the @site decorator (repeatable)")
    p.add_argument("--aliases", action="store_true", help="also scan canonical aliases (Gmail dots / plus addressing)")
    p.add_argument("--usernames", action="store_true",
                   help="also run an indirect username pivot scan across 5,800+ sites (handles derived from local part / discovered usernames)")
    p.add_argument("--username-categories", default=None, help="limit username pivot scan to these categories")
    p.add_argument("--username-concurrency", type=int, default=40, help="threads for username pivot scan (default: 40)")
    p.add_argument("--no-mx-check", action="store_true", help="skip the MX/deliverability preflight")
    p.add_argument("--force", action="store_true", help="proceed even if the domain cannot receive mail")
    p.add_argument("--breaches", action="store_true", help="query Have I Been Pwned (needs HIBP_API_KEY or --hibp-key)")
    p.add_argument("--hibp-key", default=None, help="Have I Been Pwned API key (or set HIBP_API_KEY)")
    p.add_argument("--fail-on-registered", action="store_true", help="exit with code 2 if any account is confirmed")
    p.add_argument("-o", "--output", default=None, metavar="FILE",
                   help="write report; format inferred from extension (.json .csv .md .html) or --format")
    p.add_argument("--format", default=None, choices=["json", "csv", "md", "html"], help="force output format for -o")
    p.add_argument("--json", action="store_true", help="print the full report as JSON to stdout")
    p.add_argument("--html", default=None, metavar="FILE", help="also write a standalone HTML report")
    p.add_argument("--csv", default=None, metavar="FILE", help="also write a CSV report")
    p.add_argument("--md", default=None, metavar="FILE", help="also write a Markdown report")

    # --- modules ------------------------------------------------------
    m = sub.add_parser("modules", help="list available site checks")
    m.add_argument("--category", default=None, help="comma-separated categories")
    m.add_argument("--kind", choices=["email", "username", "all"], default="email",
                   help="which catalogue to list: email (default), username, or all")
    m.add_argument("--source", default="all",
                   help="comma-separated sources: all,native,declarative,mailaccess,plugin,userscanner,holehe")
    m.add_argument("--include-adult", action="store_true", help="include adult sites")
    m.add_argument("--include-intrusive", action="store_true", help="include intrusive checks (e.g. password-reset probes)")
    m.add_argument("--no-mailaccess", action="store_true", help="do not load the MailAccess declarative specs")
    m.add_argument("--no-userscanner", action="store_true", help="do not load the user-scanner community pack")
    m.add_argument("--no-holehe", action="store_true", help="do not load the holehe legacy pack")
    m.add_argument("--sites-dir", action="append", default=[], metavar="DIR")
    m.add_argument("--plugins", action="append", default=[], metavar="PATH")
    m.add_argument("--json", action="store_true", help="print machine-readable JSON")
    _add_display_args(m)

    # --- intel --------------------------------------------------------
    i = sub.add_parser("intel", help="preflight intelligence without site scanning")
    i.add_argument("email", help="target e-mail address")
    i.add_argument("--no-mx-check", action="store_true", help="skip MX/DNS lookup")
    i.add_argument("--breaches", action="store_true", help="query Have I Been Pwned")
    i.add_argument("--hibp-key", default=None, help="Have I Been Pwned API key (or set HIBP_API_KEY)")
    i.add_argument("--timeout", type=float, default=10.0)
    i.add_argument("--proxy", default=None)
    i.add_argument("--insecure", action="store_true")
    i.add_argument("--json", action="store_true", help="print JSON to stdout")
    i.add_argument("-o", "--output", default=None, metavar="FILE", help="write intel JSON to file")
    _add_display_args(i)

    # --- username -----------------------------------------------------
    u = sub.add_parser("username", help="scan username(s) across 5,800+ username-based sites (indirect pivot)")
    u.add_argument("username", nargs="+", metavar="USERNAME", help="username / handle(s) (leading @ is optional)")
    u.add_argument("--categories", "--category", dest="categories", default=None,
                   help="comma-separated categories to include")
    u.add_argument("--sites", default=None, help="comma-separated site names to include")
    u.add_argument("--skip", default=None, help="comma-separated site names to exclude")
    u.add_argument("--include-adult", action="store_true", help="include adult sites (excluded by default)")
    u.add_argument("--concurrency", type=int, default=40, help="concurrent username checks (default: 40)")
    u.add_argument("--timeout", type=float, default=10.0, help="per-site timeout in seconds (default: 10)")
    u.add_argument("--proxy", default=None, help="HTTP(S)/SOCKS proxy URL")
    u.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    u.add_argument("--json", action="store_true", help="print the full report as JSON to stdout")
    u.add_argument("-o", "--output", default=None, metavar="FILE",
                   help="write report; format inferred from extension (.json .csv .md .html) or --format")
    u.add_argument("--format", default=None, choices=["json", "csv", "md", "html"], help="force output format for -o")
    _add_display_args(u)

    # --- cache --------------------------------------------------------
    c = sub.add_parser("cache", help="inspect or clear the local result cache")
    c.add_argument("action", choices=["path", "clear"], help="show the cache path or empty the cache")
    _add_display_args(c)

    # --- version ------------------------------------------------------
    sub.add_parser("version", help="print version")
    return parser


# ---------------------------------------------------------------------------
# Entry discovery
# ---------------------------------------------------------------------------


def _discover_entries(args: argparse.Namespace, err_console: Console) -> list[SiteEntry]:
    sources_raw = _split_csv(getattr(args, "source", "all"))
    sources = None if (not sources_raw or "all" in sources_raw) else set(sources_raw)

    groups: dict[str, list[SiteEntry]] = {}

    def add(entry: SiteEntry, origin: str) -> None:
        groups.setdefault(entry.spec.name, []).append(entry)

    want = lambda name: sources is None or name in sources  # noqa: E731

    if want("native"):
        for entry in native_entries():
            add(entry, "native")

    if want("plugin"):
        plugin_paths = list(getattr(args, "plugins", []) or [])
        if plugin_paths:
            try:
                for entry in load_python_plugins(plugin_paths):
                    add(entry, "plugin")
            except Exception as exc:
                err_console.print(f"[yellow]warning:[/yellow] plugin loading failed: {exc}")

    if want("declarative"):
        dirs = [
            str(Path.home() / ".config" / "passenger" / "sites.d"),
            str(Path.cwd() / "sites.d"),
        ] + list(getattr(args, "sites_dir", []) or [])
        declarative, errors = load_declarative_dirs(dirs)
        for message in errors:
            err_console.print(f"[yellow]warning:[/yellow] declarative site skipped: {message}")
        for entry in declarative:
            add(entry, "declarative")

    if want("userscanner") and not getattr(args, "no_userscanner", False):
        try:
            for entry in load_userscanner_entries():
                add(entry, "userscanner")
        except Exception as exc:
            err_console.print(f"[yellow]warning:[/yellow] user-scanner pack failed to load: {exc}")

    if want("mailaccess") and not getattr(args, "no_mailaccess", False):
        try:
            for entry in load_mailaccess_entries():
                add(entry, "mailaccess")
        except Exception as exc:
            err_console.print(f"[yellow]warning:[/yellow] MailAccess specs failed to load: {exc}")

    if want("holehe") and not getattr(args, "no_holehe", False):
        for entry in load_holehe_entries():
            add(entry, "holehe")

    return [compose_fallback_entry(group) for group in groups.values()]


def _select_entries(entries: list[SiteEntry], args: argparse.Namespace, err_console: Console) -> list[SiteEntry]:
    include_sites = set(_split_csv(getattr(args, "sites", None)))
    skip_sites = set(_split_csv(getattr(args, "skip", None)))
    categories = set(_split_csv(getattr(args, "categories", None) or getattr(args, "category", None)))
    exclude_categories = set(_split_csv(getattr(args, "exclude_categories", None)))
    include_adult = bool(getattr(args, "include_adult", False)) or "adult" in categories
    include_intrusive = bool(getattr(args, "include_intrusive", False))

    known = {e.spec.name for e in entries}
    missing = sorted(include_sites - known)
    if missing:
        err_console.print(f"[yellow]warning:[/yellow] unknown site name(s) ignored: {', '.join(missing)}")

    unknown_cats = sorted(c for c in (categories | exclude_categories) if c not in CATEGORIES)
    if unknown_cats:
        err_console.print(
            f"[yellow]warning:[/yellow] unknown categor(y/ies): {', '.join(unknown_cats)} "
            f"(valid: {', '.join(CATEGORIES)})"
        )

    selected: list[SiteEntry] = []
    for entry in entries:
        spec = entry.spec
        if include_sites and spec.name not in include_sites:
            continue
        if spec.name in skip_sites:
            continue
        if spec.adult and not include_adult:
            continue
        if "intrusive" in spec.tags and not include_intrusive:
            if spec.name in include_sites:
                err_console.print(
                    f"[yellow]warning:[/yellow] {spec.name} is an intrusive check; add --include-intrusive to enable it"
                )
            continue
        if categories and spec.category not in categories:
            continue
        if spec.category in exclude_categories:
            continue
        selected.append(entry)
    return selected


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def _export_path(base: str, target: str, multiple: bool) -> Path:
    path = Path(base).expanduser()
    if not multiple:
        return path
    local = target.split("@", 1)[0]
    return path.with_name(f"{path.stem}_{local}{path.suffix}")


def _resolve_hibp_key(args: argparse.Namespace) -> str | None:
    if getattr(args, "hibp_key", None):
        return args.hibp_key
    if getattr(args, "breaches", False):
        return os.environ.get("HIBP_API_KEY") or os.environ.get("PASSENGER_HIBP_KEY")
    return None


async def _run_scan(args: argparse.Namespace, console: Console, err_console: Console) -> int:
    # validate inputs
    targets: list[str] = []
    for raw in args.email:
        clean = normalize_email(raw)
        valid, error = validate_syntax(clean)
        if not valid:
            err_console.print(f"[red]error:[/red] invalid e-mail address {raw!r}: {error}")
            return 1
        variants = alias_variants(clean) if args.aliases else [clean]
        for variant in variants:
            if variant.lower() not in {t.lower() for t in targets}:
                targets.append(variant)

    all_entries = _discover_entries(args, err_console)
    entries = _select_entries(all_entries, args, err_console)
    if not entries:
        err_console.print("[red]error:[/red] no site checks selected (try `passenger modules`).")
        return 1

    cache: Cache | None = None
    if args.cache:
        cache = Cache()
        if args.clear_cache:
            cache.clear()
        if not cache.enabled:
            err_console.print("[yellow]warning:[/yellow] cache unavailable; continuing without it")
            cache = None

    paranoid = bool(args.paranoid or args.deep)
    config = ScanConfig(
        concurrency=max(1, args.concurrency),
        per_host=max(1, args.per_host),
        host_delay=max(0.0, args.host_delay),
        timeout=max(1.0, args.timeout),
        retries=max(0, args.retries) if not paranoid else max(2, args.retries),
        verify=True if paranoid else args.verify,
        verify_negatives=True if paranoid else args.verify_negatives,
        control=True if paranoid else args.control,
        control_positives=True if paranoid else args.control_positives,
        proxy=args.proxy,
        user_agent=args.user_agent,
        http2=not args.no_http2,
        verify_tls=not args.insecure,
        cache=cache,
        cache_ttl=max(0.0, args.cache_ttl) * 3600,
        refresh=args.refresh,
        allow_intrusive=bool(getattr(args, "include_intrusive", False)),
    )

    # Propagate proxy / timeout / TLS settings to optional transports.
    impersonate.configure(
        proxy=args.proxy,
        timeout=args.timeout,
        insecure=args.insecure,
    )
    configure_userscanner(proxy=args.proxy, timeout=args.timeout)

    hibp_key = _resolve_hibp_key(args)
    multiple = len(targets) > 1
    reports: list[ScanReport] = []
    exit_code = 0
    pretty = not args.json and not args.quiet

    if pretty:
        output.print_header(console)

    try:
        for target in targets:
            intel = await gather_intel(
                target,
                check_mx=not args.no_mx_check,
                hibp_key=hibp_key,
                timeout=args.timeout,
                proxy=args.proxy,
                insecure=args.insecure,
            )
            if not intel.get("valid_syntax"):
                err_console.print(f"[red]error:[/red] invalid e-mail address {target!r}: {intel.get('syntax_error')}")
                exit_code = 1
                continue
            if not args.no_mx_check and not args.force and intel.get("deliverable") is False:
                mx = intel.get("mx") or {}
                err_console.print(
                    f"[red]error:[/red] {target}: {mx.get('error') or 'domain cannot receive mail'} "
                    "— use --force to scan anyway"
                )
                exit_code = 1
                continue
            if intel.get("disposable") and pretty:
                err_console.print(
                    f"[yellow]warning:[/yellow] {target} uses a disposable e-mail domain; results may be noisy"
                )

            show_progress = (
                pretty
                and not args.no_progress
                and console.is_terminal
                and len(entries) > 0
            )
            progress = Progress(
                SpinnerColumn(style="cyan"),
                TextColumn("[cyan]Scanning[/cyan] [dim]{task.fields[site]}[/dim]"),
                BarColumn(bar_width=None),
                MofNCompleteColumn(),
                TimeElapsedColumn(),
                console=console,
                transient=True,
                disable=not show_progress,
            )

            if show_progress:
                with progress:
                    task_id = progress.add_task("scan", total=len(entries), site="")

                    def on_result(result: CheckResult, done: int, total: int, _tid: int = task_id) -> None:
                        progress.update(_tid, advance=1, site=result.site)

                    report = await scan(target, entries, config, intel=intel, on_result=on_result)
            else:
                report = await scan(target, entries, config, intel=intel, on_result=None)

            if args.usernames:
                if not username_scanner_available():
                    err_console.print(
                        "[yellow]warning:[/yellow] username pivot scan unavailable: "
                        "no username catalogue entries could be loaded"
                    )
                else:
                    discovered = [
                        str(item.get("value"))
                        for item in report.findings().get("usernames", [])
                    ]
                    handles = derive_usernames(target, discovered, limit=3)
                    u_entries = filter_username_entries(
                        load_username_entries(include_adult=args.include_adult),
                        categories=set(_split_csv(args.username_categories)),
                        include_adult=args.include_adult,
                    )
                    if not handles or not u_entries:
                        if pretty:
                            console.print("[yellow]username pivot scan skipped: no candidate handles or sites[/yellow]")
                    else:
                        if pretty:
                            console.print(
                                f"\n[cyan]Username pivot scan:[/cyan] "
                                f"{', '.join('@' + h for h in handles)} × {len(u_entries)} sites "
                                "[dim](indirect; may take a while)[/dim]"
                            )
                        show_pivot_progress = (
                            pretty
                            and not args.no_progress
                            and console.is_terminal
                        )
                        uprogress = Progress(
                            SpinnerColumn(style="cyan"),
                            TextColumn("[cyan]Usernames[/cyan] [dim]{task.fields[site]}[/dim]"),
                            BarColumn(bar_width=None),
                            MofNCompleteColumn(),
                            TimeElapsedColumn(),
                            console=console,
                            transient=True,
                            disable=not show_pivot_progress,
                        )
                        if show_pivot_progress:
                            with uprogress:
                                uid = uprogress.add_task(
                                    "usernames", total=len(u_entries) * len(handles), site=""
                                )
                                ures = await scan_usernames(
                                    handles,
                                    u_entries,
                                    concurrency=max(1, args.username_concurrency),
                                    timeout=max(1.0, args.timeout),
                                    include_adult=args.include_adult,
                                    proxy=args.proxy,
                                    on_progress=lambda done, total, site, _tid=uid: uprogress.update(
                                        _tid, advance=1, site=site
                                    ),
                                )
                        else:
                            ures = await scan_usernames(
                                handles,
                                u_entries,
                                concurrency=max(1, args.username_concurrency),
                                timeout=max(1.0, args.timeout),
                                include_adult=args.include_adult,
                                proxy=args.proxy,
                            )
                        report.username_results = ures["hits"]
                        report.username_meta = {
                            "usernames": ures["usernames"],
                            "checked": ures["checked"],
                            "sites": ures["sites"],
                            "available": ures["available"],
                            "skipped": ures["skipped"],
                            "errors": ures["errors"],
                            "duration_s": round(ures["duration_s"], 2),
                            "concurrency": args.username_concurrency,
                        }

            reports.append(report)

            if pretty:
                output.print_report(
                    console,
                    report,
                    show_all=args.show_all,
                    show_unknown=args.show_unknown,
                    only_used=args.only_used,
                    min_confidence=args.min_confidence,
                )

            # exports
            export_jobs: list[tuple[str, str | None]] = []
            if args.output:
                export_jobs.append((args.output, args.format))
            if args.html:
                export_jobs.append((args.html, "html"))
            if args.csv:
                export_jobs.append((args.csv, "csv"))
            if args.md:
                export_jobs.append((args.md, "md"))
            for base, fmt in export_jobs:
                try:
                    saved = output.export_report(report, _export_path(base, target, multiple), fmt)
                    if pretty:
                        console.print(f"[dim]saved {saved} report →[/dim] {_export_path(base, target, multiple)}")
                except Exception as exc:
                    err_console.print(f"[red]error:[/red] could not write report {base}: {exc}")
                    exit_code = 1

            if args.fail_on_registered and report.registered():
                exit_code = 2
    finally:
        if cache is not None:
            cache.close()

    if args.json:
        payload: Any = reports[0].to_dict() if len(reports) == 1 else [r.to_dict() for r in reports]
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")

    return exit_code


async def _run_intel(args: argparse.Namespace, console: Console, err_console: Console) -> int:
    clean = normalize_email(args.email)
    valid, error = validate_syntax(clean)
    if not valid:
        err_console.print(f"[red]error:[/red] invalid e-mail address {args.email!r}: {error}")
        return 1
    intel = await gather_intel(
        clean,
        check_mx=not args.no_mx_check,
        hibp_key=_resolve_hibp_key(args),
        timeout=args.timeout,
        proxy=args.proxy,
        insecure=args.insecure,
    )
    if args.output:
        Path(args.output).expanduser().write_text(
            json.dumps(intel, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
    if args.json:
        sys.stdout.write(json.dumps(intel, ensure_ascii=False, indent=2) + "\n")
    elif not args.quiet:
        output.print_header(console)
        console.print()
        console.print(f"[bold]{rich_escape(clean)}[/bold]")
        if intel.get("has_alias"):
            console.print(f"[dim]canonical alias: {intel.get('canonical')}[/dim]")
        output.print_intel(console, intel)
    return 0


async def _run_username(args: argparse.Namespace, console: Console, err_console: Console) -> int:
    if not username_scanner_available():
        err_console.print(
            "[red]error:[/red] username scanning is unavailable: "
            "no username catalogue entries could be loaded"
        )
        return 1
    handles: list[str] = []
    for raw in args.username:
        handle = str(raw).strip().lstrip("@").lower()
        if not handle or not re.fullmatch(r"[a-z0-9._-]{1,30}", handle):
            err_console.print(f"[red]error:[/red] invalid username {raw!r}")
            return 1
        if handle not in handles:
            handles.append(handle)

    all_entries = load_username_entries(include_adult=args.include_adult)
    entries = filter_username_entries(
        all_entries,
        categories=set(_split_csv(args.categories)),
        sites=set(_split_csv(args.sites)),
        skip=set(_split_csv(args.skip)),
        include_adult=args.include_adult,
    )
    if not entries:
        err_console.print("[red]error:[/red] no username sites selected")
        return 1

    pretty = not args.json and not args.quiet
    if pretty:
        output.print_header(console)
        console.print(
            f"\n[cyan]Username scan:[/cyan] {', '.join('@' + h for h in handles)} × {len(entries)} sites"
        )
    show_progress = pretty and not args.no_progress and console.is_terminal
    progress = Progress(
        SpinnerColumn(style="cyan"),
        TextColumn("[cyan]Usernames[/cyan] [dim]{task.fields[site]}[/dim]"),
        BarColumn(bar_width=None),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        console=console,
        transient=True,
        disable=not show_progress,
    )
    if show_progress:
        with progress:
            task_id = progress.add_task("usernames", total=len(entries) * len(handles), site="")
            result = await scan_usernames(
                handles,
                entries,
                concurrency=max(1, args.concurrency),
                timeout=max(1.0, args.timeout),
                include_adult=args.include_adult,
                proxy=args.proxy,
                on_progress=lambda done, total, site, _tid=task_id: progress.update(
                    _tid, advance=1, site=site
                ),
            )
    else:
        result = await scan_usernames(
            handles,
            entries,
            concurrency=max(1, args.concurrency),
            timeout=max(1.0, args.timeout),
            include_adult=args.include_adult,
            proxy=args.proxy,
        )

    report = ScanReport(
        email=" ".join("@" + h for h in handles),
        canonical=handles[0],
        results=result["hits"],
        started_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        duration_s=result["duration_s"],
        options={"mode": "username", "sites": result["sites"], "verify": False, "control": False},
        username_meta={
            "usernames": result["usernames"],
            "checked": result["checked"],
            "sites": result["sites"],
            "available": result["available"],
            "skipped": result["skipped"],
            "errors": result["errors"],
            "duration_s": round(result["duration_s"], 2),
            "concurrency": args.concurrency,
        },
    )
    if pretty:
        output.print_report(console, report)
    if args.output:
        try:
            saved = output.export_report(report, args.output, args.format)
            if pretty:
                console.print(f"[dim]saved {saved} report →[/dim] {args.output}")
        except Exception as exc:
            err_console.print(f"[red]error:[/red] could not write report {args.output}: {exc}")
            return 1
    if args.json:
        sys.stdout.write(json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n")
    return 0


def _run_modules(args: argparse.Namespace, console: Console, err_console: Console) -> int:
    kind = getattr(args, "kind", "email")
    entries: list[SiteEntry] = []
    if kind in ("email", "all"):
        entries.extend(_select_entries(_discover_entries(args, err_console), args, err_console))
    if kind in ("username", "all"):
        if username_scanner_available():
            try:
                u_entries = load_username_entries(include_adult=args.include_adult)
                entries.extend(_select_entries(u_entries, args, err_console))  # type: ignore[arg-type]
            except Exception as exc:
                err_console.print(f"[yellow]warning:[/yellow] username catalogue failed to load: {exc}")
        else:
            err_console.print("[yellow]warning:[/yellow] username catalogue unavailable")
    entries.sort(key=lambda e: (e.spec.category, e.spec.name))
    if args.json:
        payload = [
            {
                "name": e.spec.name,
                "domain": e.spec.domain,
                "category": e.spec.category,
                "method": e.spec.method,
                "description": e.spec.description,
                "source": e.spec.source,
                "adult": e.spec.adult,
                "kind": "username" if e.spec.source in ("username", "mailaccess-username", "maigret-username") else "email",
            }
            for e in entries
            if not e.spec.adult or args.include_adult
        ]
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
        return 0
    if not args.quiet:
        output.print_header(console)
        console.print()
        output.print_modules(console, entries, show_all=args.include_adult)
        if kind == "email" and username_scanner_available():
            try:
                u_count = len(load_username_entries(include_adult=args.include_adult))
                console.print(
                    f"[dim]+ {u_count:,} username platforms available "
                    "(list with: passenger modules --kind username)[/dim]"
                )
            except Exception:
                pass
        if not holehe_available() and not args.no_holehe:
            console.print("[dim]holehe is not installed — install with: pip install 'passenger[holehe]' for legacy modules[/dim]")
        if not userscanner_available() and not getattr(args, "no_userscanner", False):
            console.print("[dim]user-scanner is not installed — bundled MailAccess/Maigret username catalogues are still available; install 'passenger[userscanner]' for 2,200+ more username modules[/dim]")
    return 0


def _run_cache(args: argparse.Namespace, console: Console, err_console: Console) -> int:
    if args.action == "path":
        console.print(str(default_cache_path()))
        return 0
    cache = Cache()
    if not cache.enabled:
        err_console.print("[red]error:[/red] cache database could not be opened")
        return 1
    cache.clear()
    cache.close()
    if not args.quiet:
        console.print(f"[green]cache cleared[/green] ({default_cache_path()})")
    return 0


def _print_banner_and_help(parser: argparse.ArgumentParser) -> int:
    console = Console(highlight=False)
    output.print_banner(console)
    console.print()
    parser.print_help()
    return 0


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw:
        return _print_banner_and_help(_build_parser())
    if raw == ["-h"] or raw == ["--help"]:
        return _print_banner_and_help(_build_parser())
    if raw[0] not in COMMANDS and raw[0] not in ("-h", "--help", "--version") and (
        "@" in raw[0] or raw[0].startswith("-")
    ):
        raw = ["scan"] + raw

    parser = _build_parser()
    args = parser.parse_args(raw)

    if args.command in (None, "help"):
        parser.print_help()
        return 0
    if args.command == "version":
        print(f"Passenger {__version__} · by {__developer__}")
        return 0

    no_color = bool(getattr(args, "no_color", False))
    quiet = bool(getattr(args, "quiet", False))
    console = Console(no_color=no_color, highlight=False, quiet=quiet)
    err_console = Console(stderr=True, no_color=no_color, highlight=False)

    try:
        if args.command == "scan":
            return asyncio.run(_run_scan(args, console, err_console))
        if args.command == "intel":
            return asyncio.run(_run_intel(args, console, err_console))
        if args.command == "username":
            return asyncio.run(_run_username(args, console, err_console))
        if args.command == "modules":
            return _run_modules(args, console, err_console)
        if args.command == "cache":
            return _run_cache(args, console, err_console)
    except KeyboardInterrupt:
        err_console.print("\n[yellow]interrupted[/yellow]")
        return 130
    parser.print_help()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
