"""Declarative HTTP site definitions (JSON) for adding sites without code."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import httpx

from .context import CheckContext
from .models import Outcome, SiteSpec
from .registry import CATEGORIES, SiteEntry
from .utils import md5, sha256, url_encode

_PLACEHOLDERS = ("email_lower", "email_url", "email", "local", "domain", "md5", "sha256")
_TOKEN_RE = re.compile(r"\{(" + "|".join(_PLACEHOLDERS) + r")\}")


def _substitute(value: Any, tokens: dict[str, str]) -> Any:
    if isinstance(value, str):
        return _TOKEN_RE.sub(lambda m: tokens[m.group(1)], value)
    if isinstance(value, list):
        return [_substitute(v, tokens) for v in value]
    if isinstance(value, dict):
        return {k: _substitute(v, tokens) for k, v in value.items()}
    return value


def _tokens_for(email: str) -> dict[str, str]:
    clean = email.strip()
    local, _, domain = clean.rpartition("@")
    lower = clean.lower()
    return {
        "email": clean,
        "email_lower": lower,
        "email_url": url_encode(clean),
        "local": local,
        "domain": domain.lower(),
        "md5": md5(clean),
        "sha256": sha256(clean),
    }


def _json_path(data: Any, path: str) -> tuple[bool, Any]:
    current = data
    for part in str(path).split("."):
        if part == "":
            continue
        if isinstance(current, list):
            try:
                current = current[int(part)]
            except (ValueError, IndexError):
                return False, None
            continue
        if isinstance(current, dict) and part in current:
            current = current[part]
            continue
        return False, None
    return True, current


def _condition_matches(cond: dict[str, Any], response: httpx.Response, data: Any) -> bool:
    status = cond.get("status")
    if status is not None:
        statuses = status if isinstance(status, list) else [status]
        if response.status_code not in statuses:
            return False

    body: str | None = None
    lower_body: str | None = None
    if any(k in cond for k in ("body_contains", "body_not_contains", "body_regex")):
        body = response.text
        lower_body = body.lower()

    if "body_contains" in cond:
        needle = cond["body_contains"]
        needles = needle if isinstance(needle, list) else [needle]
        if not any(str(n).lower() in lower_body for n in needles):  # type: ignore[operator]
            return False
    if "body_not_contains" in cond:
        needle = cond["body_not_contains"]
        needles = needle if isinstance(needle, list) else [needle]
        if any(str(n).lower() in lower_body for n in needles):  # type: ignore[operator]
            return False
    if "body_regex" in cond:
        if re.search(str(cond["body_regex"]), body or "", re.IGNORECASE | re.MULTILINE) is None:
            return False

    if "json_path" in cond:
        found, value = _json_path(data, str(cond["json_path"]))
        if not found:
            if cond.get("exists") is False:
                return True
            return False
        if cond.get("exists") is True and value is None:
            return False
        if "equals" in cond and value != cond["equals"]:
            return False
        if "not_equals" in cond and value == cond["not_equals"]:
            return False
        if "in" in cond:
            options = cond["in"]
            if not isinstance(options, list) or value not in options:
                return False
        if "contains" in cond:
            needle = cond["contains"]
            if isinstance(value, str):
                if str(needle).lower() not in value.lower():
                    return False
            elif isinstance(value, list):
                if needle not in value:
                    return False
            else:
                return False
        if "regex" in cond:
            if not isinstance(value, str) or re.search(str(cond["regex"]), value, re.IGNORECASE) is None:
                return False
        if "truthy" in cond:
            if bool(value) is not bool(cond["truthy"]):
                return False
    return True


def _rules_match(rules: Any, response: httpx.Response, data: Any) -> bool:
    """A rule set matches when ANY group matches; a group is a list of
    AND-ed conditions (or a single condition dict)."""

    if not rules:
        return False
    if isinstance(rules, dict):
        groups: list[Any] = [rules]
    elif isinstance(rules, list):
        if not rules:
            return False
        groups = rules if isinstance(rules[0], list) else [rules]
    else:
        return False
    for group in groups:
        conditions = group if isinstance(group, list) else [group]
        if all(isinstance(c, dict) and _condition_matches(c, response, data) for c in conditions):
            return True
    return False


def _parse_definition(definition: dict[str, Any], origin_label: str) -> SiteEntry:
    try:
        name = str(definition["name"]).strip()
        domain = str(definition["domain"]).strip()
        category = str(definition.get("category", "other")).strip()
        method = str(definition.get("method", "http_api")).strip()
        request_def = definition["request"]
        rules = definition.get("rules") or {}
    except KeyError as exc:
        raise ValueError(f"{origin_label}: missing required key {exc}") from exc
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", name):
        raise ValueError(f"{origin_label}: invalid site name {name!r}")
    if category not in CATEGORIES:
        raise ValueError(f"{origin_label}: unknown category {category!r}")
    if not isinstance(request_def, dict) or "url" not in request_def:
        raise ValueError(f"{origin_label}: request.url is required")
    if not isinstance(rules, dict) or not (rules.get("registered") or rules.get("not_registered")):
        raise ValueError(f"{origin_label}: rules.registered or rules.not_registered is required")

    confidence = float(definition.get("base_confidence", definition.get("confidence", 0.88)))
    base_confidence = max(0.0, min(1.0, confidence))
    spec = SiteSpec(
        name=name,
        domain=domain,
        category=category,
        method=method,
        description=str(definition.get("description", "Declarative site definition.")).strip(),
        source="declarative",
        adult=bool(definition.get("adult", False)) or category == "adult",
        tags=("declarative",),
        domains=tuple(str(d).lower() for d in definition.get("domains", []) or []),
        base_confidence=base_confidence,
    )

    def make_check(req_def: dict[str, Any], rule_def: dict[str, Any]):
        async def check(ctx: CheckContext) -> Outcome:
            tokens = _tokens_for(ctx.email)
            method_upper = str(req_def.get("method", "GET")).upper()
            url = _substitute(str(req_def["url"]), tokens)
            headers = _substitute(req_def.get("headers") or {}, tokens)
            kwargs: dict[str, Any] = {"headers": headers}
            if req_def.get("follow_redirects") is not None:
                kwargs["follow_redirects"] = bool(req_def["follow_redirects"])
            if "timeout" in req_def:
                try:
                    kwargs["timeout"] = float(req_def["timeout"])
                except (TypeError, ValueError):
                    pass
            if req_def.get("params") is not None:
                kwargs["params"] = _substitute(req_def["params"], tokens)
            if req_def.get("json") is not None:
                kwargs["json"] = _substitute(req_def["json"], tokens)
            elif req_def.get("data") is not None:
                kwargs["data"] = _substitute(req_def["data"], tokens)
            response = await ctx.client.request(method_upper, url, **kwargs)
            guarded = ctx.guard(response, what=name)
            if guarded:
                return guarded
            data = ctx.json(response)
            evidence = f"{name}:http:{response.status_code}"
            if _rules_match(rule_def.get("registered"), response, data):
                detail = _substitute(rule_def.get("registered_detail") or "declarative rule matched (registered)", tokens)
                return ctx.registered(str(detail), confidence=base_confidence, evidence=evidence + ":registered")
            if _rules_match(rule_def.get("not_registered"), response, data):
                detail = _substitute(rule_def.get("not_registered_detail") or "declarative rule matched (not registered)", tokens)
                return ctx.not_registered(str(detail), confidence=base_confidence, evidence=evidence + ":not_registered")
            return ctx.unknown(
                f"no declarative rule matched (HTTP {response.status_code})",
                reason="ambiguous",
                evidence=evidence,
            )

        return check

    return SiteEntry(spec=spec, check=make_check(request_def, rules))


def load_declarative_file(path: str | Path) -> list[SiteEntry]:
    file = Path(path).expanduser()
    raw = json.loads(file.read_text(encoding="utf-8"))
    definitions = raw if isinstance(raw, list) else raw.get("sites", [raw]) if isinstance(raw, dict) else None
    if not isinstance(definitions, list):
        raise ValueError(f"{file}: expected an object, list, or {{'sites': [...]}}")
    entries: list[SiteEntry] = []
    for idx, definition in enumerate(definitions):
        if not isinstance(definition, dict):
            raise ValueError(f"{file}[{idx}]: definition must be an object")
        entries.append(_parse_definition(definition, f"{file}[{idx}]"))
    return entries


def load_declarative_dirs(paths: list[str] | tuple[str, ...]) -> tuple[list[SiteEntry], list[str]]:
    entries: list[SiteEntry] = []
    errors: list[str] = []
    for raw in paths:
        path = Path(raw).expanduser()
        if not path.exists():
            continue
        files = sorted(path.glob("*.json")) if path.is_dir() else [path]
        for file in files:
            try:
                entries.extend(load_declarative_file(file))
            except Exception as exc:
                errors.append(f"{file}: {exc}")
    return entries, errors
