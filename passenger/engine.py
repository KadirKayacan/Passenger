"""Async scan engine: concurrency, retries, verification and control probes."""

from __future__ import annotations

import asyncio
import random
import time
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from typing import Any, Callable

import httpx

from .cache import Cache
from .context import CheckContext, CheckFn
from .http import build_client
from .models import (
    STATUS_PRIORITY,
    CheckResult,
    Outcome,
    ScanReport,
    Status,
)
from .preflight import canonical_email, normalize_email
from .registry import SiteEntry

NETWORK_EXCEPTIONS = (httpx.TimeoutException, httpx.TransportError, OSError)

TRANSIENT_REASONS = {
    "rate_limited",
    "blocked",
    "timeout",
    "network_error",
    "server_error",
    "module_error",
    "control_failed",
}


@dataclass(slots=True)
class ScanConfig:
    concurrency: int = 24
    per_host: int = 1
    host_delay: float = 0.15
    host_jitter: float = 0.15
    timeout: float = 10.0
    module_timeout: float = 0.0  # 0 -> timeout * 3
    retries: int = 1
    retry_backoff: float = 0.4
    verify: bool = True
    verify_negatives: bool = False
    control: bool = False
    control_positives: bool = True
    proxy: str | None = None
    user_agent: str | None = None
    http2: bool = True
    verify_tls: bool = True
    follow_redirects: bool = False
    cache: Cache | None = None
    cache_ttl: float = 24 * 3600
    refresh: bool = False
    allow_intrusive: bool = False
    transport: httpx.AsyncBaseTransport | None = None

    def cache_mode(self) -> str:
        return (
            f"v{int(self.verify)}"
            f"-vn{int(self.verify_negatives)}"
            f"-c{int(self.control)}"
            f"-cp{int(self.control_positives)}"
            f"-in{int(self.allow_intrusive)}"
        )


def _module_timeout(config: ScanConfig) -> float:
    return config.module_timeout if config.module_timeout > 0 else config.timeout * 3


def _error_reason(error: str | None) -> str:
    if not error:
        return "module_error"
    if error.startswith("timeout"):
        return "timeout"
    if "Connect" in error or "Read" in error or "Write" in error or "SSL" in error or "Proxy" in error:
        return "network_error"
    if error.startswith(("httpx.", "httpcore.", "OSError", "TimeoutError")):
        return "network_error"
    return "module_error"


async def _invoke(
    check_fn: CheckFn,
    email: str,
    entry: SiteEntry,
    client: httpx.AsyncClient,
    config: ScanConfig,
    rng: random.Random,
    *,
    is_control: bool = False,
    is_verification: bool = False,
) -> tuple[Outcome | None, int, str | None]:
    """Run a check with timeout + retries on transient network failures."""

    attempts = 1 + max(0, int(config.retries))
    timeout = _module_timeout(config)
    error: str | None = None
    for attempt in range(attempts):
        ctx = CheckContext(
            email,
            client,
            spec=entry.spec,
            timeout=config.timeout,
            rng=rng,
            is_control=is_control,
            is_verification=is_verification,
            proxy=config.proxy,
            verify_tls=config.verify_tls,
            allow_intrusive=config.allow_intrusive,
        )
        started = time.perf_counter()
        try:
            outcome = await asyncio.wait_for(check_fn(ctx), timeout=timeout)
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            if not isinstance(outcome, Outcome):
                return None, elapsed_ms, f"module returned {type(outcome).__name__}, expected Outcome"
            return outcome, elapsed_ms, None
        except asyncio.TimeoutError:
            error = f"timeout after {timeout:.1f}s"
        except NETWORK_EXCEPTIONS as exc:
            error = f"{type(exc).__name__}: {exc}"[:240]
        except Exception as exc:  # module bug - do not retry
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            return None, elapsed_ms, f"{type(exc).__name__}: {exc}"[:240]
        if attempt + 1 < attempts:
            backoff = config.retry_backoff * (2**attempt) + random.uniform(0, 0.25)
            await asyncio.sleep(backoff)
    return None, 0, error


def _result_from_outcome(entry: SiteEntry, outcome: Outcome, elapsed_ms: int) -> CheckResult:
    spec = entry.spec
    return CheckResult(
        site=spec.name,
        domain=spec.domain,
        category=spec.category,
        status=outcome.status,
        confidence=outcome.confidence,
        method=spec.method,
        description=spec.description,
        detail=outcome.detail,
        evidence=outcome.evidence,
        profile_url=outcome.profile_url,
        extra=outcome.extra,
        reason=outcome.reason,
        source=outcome.source or spec.source,
        adult=spec.adult,
        elapsed_ms=elapsed_ms,
    )


def _error_result(entry: SiteEntry, error: str | None, elapsed_ms: int) -> CheckResult:
    spec = entry.spec
    return CheckResult(
        site=spec.name,
        domain=spec.domain,
        category=spec.category,
        status=Status.ERROR,
        confidence=0.0,
        method=spec.method,
        description=spec.description,
        reason=_error_reason(error),
        error=error or "unknown error",
        source=spec.source,
        adult=spec.adult,
        elapsed_ms=elapsed_ms,
    )


async def _run_check(
    entry: SiteEntry,
    email: str,
    client: httpx.AsyncClient,
    config: ScanConfig,
    rng: random.Random,
    check_fn: CheckFn,
    *,
    is_control: bool = False,
    is_verification: bool = False,
) -> CheckResult:
    outcome, elapsed_ms, error = await _invoke(
        check_fn,
        email,
        entry,
        client,
        config,
        rng,
        is_control=is_control,
        is_verification=is_verification,
    )
    if outcome is None:
        return _error_result(entry, error, elapsed_ms)
    return _result_from_outcome(entry, outcome, elapsed_ms)


def _merge_extra(result: CheckResult, key: str, value: Any) -> None:
    extra = dict(result.extra or {})
    extra[key] = value
    result.extra = extra


def _control_email(email: str, rng: random.Random) -> str:
    """Random, almost-certainly-unregistered address at the target's domain."""

    local, _, domain = email.rpartition("@")
    token = f"{rng.getrandbits(64):016x}"
    control_local = f"psgrctl{token}"
    if control_local == local.lower():
        control_local += "x"
    return f"{control_local}@{domain.lower()}" if domain else f"{control_local}@example.com"


async def _process_entry(
    entry: SiteEntry,
    email: str,
    client: httpx.AsyncClient,
    config: ScanConfig,
    rng: random.Random,
) -> CheckResult:
    started = time.perf_counter()

    result = await _run_check(entry, email, client, config, rng, entry.check)

    # --- independent verification of positives (and optionally negatives) ---
    should_verify = (config.verify and result.status == Status.REGISTERED) or (
        config.verify_negatives and result.status == Status.NOT_REGISTERED
    )
    if should_verify:
        verify_fn = entry.verify or entry.check
        second = await _run_check(
            entry, email, client, config, rng, verify_fn, is_verification=True
        )
        if second.status == result.status:
            result.verified = True
            result.confidence = round(min(0.99, max(result.confidence, second.confidence) + 0.03), 2)
            _merge_extra(
                result,
                "verification",
                {
                    "result": "confirmed",
                    "method": "custom" if entry.verify else "repeat",
                    "evidence": second.evidence,
                },
            )
        elif second.status in (Status.REGISTERED, Status.NOT_REGISTERED):
            primary_hint = result.evidence or result.detail or "no evidence"
            second_hint = second.evidence or second.detail or "no evidence"
            if second.detail and second.evidence:
                second_hint = f"{second.evidence}; {second.detail}"
            conflict = (
                f"verification conflict: primary probe said {result.status.value}"
                f" ({primary_hint}); second probe said"
                f" {second.status.value} ({second_hint})"
            )
            _merge_extra(
                result,
                "verification",
                {
                    "result": "conflict",
                    "method": "custom" if entry.verify else "repeat",
                    "primary_status": result.status.value,
                    "second_status": second.status.value,
                    "second_detail": second.detail,
                    "second_evidence": second.evidence,
                },
            )
            result.status = Status.UNKNOWN
            result.reason = "verification_conflict"
            result.confidence = 0.0
            result.detail = conflict
            result.verified = False
        else:
            _merge_extra(
                result,
                "verification",
                {
                    "result": "inconclusive",
                    "method": "custom" if entry.verify else "repeat",
                    "reason": second.reason,
                    "detail": second.detail,
                    "error": second.error,
                },
            )
            result.verified = False
            result.confidence = round(result.confidence * 0.88, 2)

    # --- wildcard / control probe ------------------------------------------
    run_control = config.control or (
        config.control_positives and result.status == Status.REGISTERED
    )
    if run_control and result.status in (Status.REGISTERED, Status.NOT_REGISTERED):
        control_address = _control_email(email, rng)
        control = await _run_check(
            entry, control_address, client, config, rng, entry.check, is_control=True
        )
        if control.status == Status.REGISTERED:
            result.control = "failed"
            _merge_extra(
                result,
                "control",
                {
                    "result": "failed",
                    "control_email": control_address,
                    "detail": control.detail,
                    "evidence": control.evidence,
                },
            )
            primary_status = result.status.value
            result.status = Status.UNKNOWN
            result.reason = "control_failed"
            result.detail = (
                "wildcard response: a random, unregistered control address was also"
                f" reported as registered ({control.evidence or control.detail or 'no evidence'});"
                f" primary probe said {primary_status}"
            )
            result.confidence = 0.0
            result.verified = False
        elif control.status == Status.NOT_REGISTERED:
            result.control = "passed"
            if result.status == Status.REGISTERED:
                result.confidence = round(min(0.99, result.confidence + 0.02), 2)
        else:
            result.control = "unavailable"
            _merge_extra(
                result,
                "control",
                {
                    "result": "unavailable",
                    "control_email": control_address,
                    "reason": control.reason,
                    "error": control.error,
                },
            )
            if result.status == Status.REGISTERED:
                result.confidence = round(result.confidence * 0.9, 2)

    result.elapsed_ms = int((time.perf_counter() - started) * 1000)
    return result


# Community packs sometimes use a different module name for the same platform
# as a native module. Merge those aliases so a platform is never reported twice.
_PLATFORM_ALIASES = {
    "chess_com": "chess",
    "x": "twitter",
}
_MERGE_PRIORITY = {
    Status.REGISTERED: 0,
    Status.NOT_REGISTERED: 1,
    Status.UNKNOWN: 2,
    Status.ERROR: 3,
}


def _merge_alias_results(results: list[CheckResult]) -> list[CheckResult]:
    by_name = {r.site: r for r in results}
    replaced: dict[str, CheckResult] = {}
    removed: set[str] = set()
    for alias, canonical in _PLATFORM_ALIASES.items():
        if alias not in by_name or canonical not in by_name:
            continue
        group = [by_name[canonical], by_name[alias]]
        best = sorted(
            group,
            key=lambda r: (
                _MERGE_PRIORITY.get(r.status, 9),
                0 if r.verified else 1,
                -r.confidence,
                0 if r.source == "native" else 1,
            ),
        )[0]
        extras = dict(best.extra or {})
        extras["merged_from"] = [
            {
                "site": r.site,
                "source": r.source,
                "status": r.status.value,
                "confidence": r.confidence,
                "verified": r.verified,
                "detail": r.detail,
                "error": r.error,
            }
            for r in group
        ]
        replaced[canonical] = replace(best, site=canonical, extra=extras)
        removed.add(alias)
        removed.add(canonical)
    output: list[CheckResult] = []
    for name, result in by_name.items():
        if name in replaced:
            output.append(replaced[name])
        elif name not in removed:
            output.append(result)
    return output


def sort_results(results: list[CheckResult]) -> list[CheckResult]:
    return sorted(
        results,
        key=lambda r: (
            STATUS_PRIORITY.get(r.status, 9),
            -r.confidence,
            r.category,
            r.site,
        ),
    )


def _entry_applies(entry: SiteEntry, email: str) -> bool:
    domains = entry.spec.domains
    if not domains:
        return True
    _, _, domain = email.rpartition("@")
    return domain.lower() in domains


async def scan(
    email: str,
    entries: list[SiteEntry],
    config: ScanConfig | None = None,
    *,
    intel: dict[str, Any] | None = None,
    on_result: Callable[[CheckResult, int, int], None] | None = None,
) -> ScanReport:
    """Scan one e-mail address against the given site entries."""

    config = config or ScanConfig()
    clean = normalize_email(email)
    rng = random.Random()
    applicable = [e for e in entries if _entry_applies(e, clean)]
    total = len(applicable)
    started_wall = datetime.now(timezone.utc)
    started = time.perf_counter()

    report = ScanReport(
        email=clean,
        canonical=canonical_email(clean),
        started_at=started_wall.isoformat(timespec="seconds"),
        intel=dict(intel or {}),
        options={
            "verify": config.verify,
            "verify_negatives": config.verify_negatives,
            "control": config.control or config.control_positives,
            "control_positives": config.control_positives,
            "allow_intrusive": config.allow_intrusive,
            "concurrency": config.concurrency,
            "per_host": config.per_host,
            "timeout": config.timeout,
            "retries": config.retries,
            "sites": total,
        },
    )
    if not applicable:
        report.duration_s = time.perf_counter() - started
        return report

    global_sem = asyncio.Semaphore(max(1, int(config.concurrency)))
    cache = config.cache if (config.cache and config.cache.enabled) else None
    cache_mode = config.cache_mode()
    done = 0
    done_lock = asyncio.Lock()

    async def notify(result: CheckResult) -> None:
        nonlocal done
        async with done_lock:
            done += 1
            current = done
        if on_result is not None:
            try:
                on_result(result, current, total)
            except Exception:
                pass

    client = build_client(
        timeout=config.timeout,
        proxy=config.proxy,
        user_agent=config.user_agent,
        verify_tls=config.verify_tls,
        http2=config.http2,
        host_delay=config.host_delay,
        host_jitter=config.host_jitter,
        per_host=config.per_host,
        transport=config.transport,
        follow_redirects=config.follow_redirects,
    )

    async def worker(entry: SiteEntry) -> CheckResult:
        cache_key = (
            Cache.make_key(clean, entry.spec.name, entry.spec.source, cache_mode)
            if cache is not None
            else None
        )
        if cache is not None and cache_key and not config.refresh:
            cached = cache.get(cache_key, config.cache_ttl)
            if cached is not None:
                cached.cached = True
                await notify(cached)
                return cached
        async with global_sem:
            result = await _process_entry(entry, clean, client, config, rng)
        if cache is not None and cache_key:
            # Do not cache transient failures / throttling for a whole day.
            if result.status != Status.ERROR and result.reason not in TRANSIENT_REASONS:
                cache.set(cache_key, result)
        await notify(result)
        return result

    try:
        gathered = await asyncio.gather(*(worker(entry) for entry in applicable))
    finally:
        await client.aclose()

    report.results = sort_results(_merge_alias_results(list(gathered)))
    report.duration_s = time.perf_counter() - started
    return report


async def shutdown_transport(client: httpx.AsyncClient) -> None:  # pragma: no cover
    await client.aclose()


__all__ = ["ScanConfig", "scan", "sort_results"]
