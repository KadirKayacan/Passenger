"""Site registry and module discovery."""

from __future__ import annotations

import importlib
import importlib.util
import pkgutil
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Callable

from .context import CheckContext, CheckFn
from .models import Outcome, SiteSpec, Status

CATEGORIES = (
    "identity",
    "social",
    "community",
    "development",
    "gaming",
    "music",
    "learning",
    "shopping",
    "events",
    "cms",
    "business",
    "jobs",
    "productivity",
    "creator",
    "entertainment",
    "news",
    "media",
    "finance",
    "fitness",
    "sports",
    "travel",
    "dating",
    "hosting",
    "forum",
    "adult",
    "other",
)


@dataclass(slots=True)
class SiteEntry:
    spec: SiteSpec
    check: CheckFn
    verify: CheckFn | None = None


_NATIVE: dict[str, SiteEntry] = {}
_PENDING_VERIFIERS: dict[str, CheckFn] = {}
_NATIVE_LOADED = False


def site(
    name: str,
    domain: str,
    category: str,
    method: str,
    description: str = "",
    *,
    domains: tuple[str, ...] = (),
    tags: tuple[str, ...] = (),
    adult: bool = False,
    base_confidence: float = 0.9,
) -> Callable[[CheckFn], CheckFn]:
    """Register a native site check."""

    if category not in CATEGORIES:
        raise ValueError(f"unknown category {category!r}; valid: {', '.join(CATEGORIES)}")

    def decorator(fn: CheckFn) -> CheckFn:
        spec = SiteSpec(
            name=name,
            domain=domain,
            category=category,
            method=method,
            description=description.strip(),
            source="native",
            adult=adult or category == "adult",
            tags=tuple(tags),
            domains=tuple(d.lower() for d in domains),
            base_confidence=base_confidence,
        )
        verify_fn = _PENDING_VERIFIERS.pop(name, None)
        _NATIVE[name] = SiteEntry(spec=spec, check=fn, verify=verify_fn)
        return fn

    return decorator


def verifier(name: str) -> Callable[[CheckFn], CheckFn]:
    """Attach an independent secondary probe used in verification mode."""

    def decorator(fn: CheckFn) -> CheckFn:
        entry = _NATIVE.get(name)
        if entry is not None:
            entry.verify = fn
        else:
            _PENDING_VERIFIERS[name] = fn
        return fn

    return decorator


async def _safe_call(check_fn: CheckFn, ctx: CheckContext) -> Outcome:
    try:
        outcome = await check_fn(ctx)
        if isinstance(outcome, Outcome):
            return outcome
        return ctx.unknown(
            f"module returned {type(outcome).__name__}, expected Outcome",
            reason="module_error",
        )
    except Exception as exc:
        return ctx.unknown(
            f"{type(exc).__name__}: {exc}"[:200], reason="module_error"
        )


def compose_fallback_entry(group: list[SiteEntry]) -> SiteEntry:
    """Combine same-name modules from several packs into a fallback chain.

    The first entry is the primary check. If it returns ``unknown`` or raises,
    the remaining entries are tried in order until one gives a conclusive
    ``registered`` / ``not_registered`` verdict.
    """

    if not group:
        raise ValueError("empty entry group")
    primary = group[0]
    alternates = group[1:]
    if not alternates:
        return primary

    async def composite(ctx: CheckContext) -> Outcome:
        outcome = await _safe_call(primary.check, ctx)
        informative_unknown: Outcome | None = outcome
        if outcome.status in (Status.REGISTERED, Status.NOT_REGISTERED):
            return outcome
        for alt in alternates:
            alt_ctx = CheckContext(
                ctx.email,
                ctx.client,
                spec=alt.spec,
                timeout=ctx.timeout,
                rng=ctx.rng,
                is_control=ctx.is_control,
                is_verification=ctx.is_verification,
                proxy=ctx.proxy,
                verify_tls=ctx.verify_tls,
                allow_intrusive=ctx.allow_intrusive,
            )
            alt_outcome = await _safe_call(alt.check, alt_ctx)
            accept_negative = (
                alt_outcome.status == Status.NOT_REGISTERED
                and alt.spec.source != "holehe"
            )
            if alt_outcome.status == Status.REGISTERED or accept_negative:
                extra = dict(alt_outcome.extra or {})
                extra["fallback"] = {
                    "primary_source": primary.spec.source,
                    "used_source": alt.spec.source,
                    "primary_status": outcome.status.value,
                    "primary_reason": outcome.reason,
                    "primary_detail": outcome.detail,
                }
                return Outcome(
                    status=alt_outcome.status,
                    confidence=alt_outcome.confidence,
                    detail=alt_outcome.detail,
                    evidence=alt_outcome.evidence,
                    profile_url=alt_outcome.profile_url,
                    extra=extra,
                    reason=None,
                    source=alt.spec.source,
                )
            if informative_unknown is None or (
                informative_unknown.status not in (Status.UNKNOWN,)
            ):
                informative_unknown = alt_outcome
        return informative_unknown or ctx.unknown(
            "all modules for this site were inconclusive", reason="module_error"
        )

    return SiteEntry(spec=primary.spec, check=composite, verify=primary.verify)


def register_entry(entry: SiteEntry, *, replace: bool = False) -> None:
    if not replace and entry.spec.name in _NATIVE:
        raise ValueError(f"site already registered: {entry.spec.name}")
    _NATIVE[entry.spec.name] = entry


def discover_native() -> list[SiteEntry]:
    """Import every module under ``passenger.modules`` once."""

    global _NATIVE_LOADED
    if _NATIVE_LOADED:
        return [_NATIVE[k] for k in sorted(_NATIVE)]
    from . import modules as modules_pkg

    for mod in pkgutil.iter_modules(modules_pkg.__path__):
        if mod.name.startswith("_"):
            continue
        importlib.import_module(f"{modules_pkg.__name__}.{mod.name}")
    # Attach verifiers that may have been declared before/after their check.
    for name, fn in list(_PENDING_VERIFIERS.items()):
        if name in _NATIVE:
            _NATIVE[name].verify = fn
            _PENDING_VERIFIERS.pop(name, None)
    _NATIVE_LOADED = True
    return [_NATIVE[k] for k in sorted(_NATIVE)]


def load_python_plugins(paths: list[str] | tuple[str, ...]) -> list[SiteEntry]:
    """Load user Python plugin files. Plugins use the same ``@site`` decorator."""

    loaded: list[SiteEntry] = []
    discover_native()
    for raw in paths:
        path = Path(raw).expanduser().resolve()
        files = sorted(path.glob("*.py")) if path.is_dir() else [path]
        for file in files:
            if not file.exists() or file.name.startswith("_"):
                continue
            mod_name = f"passenger_plugin_{file.stem}_{abs(hash(str(file))) & 0xFFFFFF:x}"
            spec = importlib.util.spec_from_file_location(mod_name, file)
            if spec is None or spec.loader is None:
                continue
            module = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = module
            before = set(_NATIVE)
            spec.loader.exec_module(module)
            for name in sorted(set(_NATIVE) - before):
                entry = _NATIVE[name]
                entry.spec = replace(entry.spec, source="plugin")
                loaded.append(entry)
    return loaded


def native_entries() -> list[SiteEntry]:
    return discover_native()


def clear_registry_cache() -> None:  # pragma: no cover - test helper
    global _NATIVE_LOADED
    _NATIVE.clear()
    _PENDING_VERIFIERS.clear()
    _NATIVE_LOADED = False


__all__ = [
    "CATEGORIES",
    "SiteEntry",
    "CheckContext",
    "CheckFn",
    "Outcome",
    "site",
    "verifier",
    "compose_fallback_entry",
    "register_entry",
    "discover_native",
    "load_python_plugins",
    "native_entries",
]
