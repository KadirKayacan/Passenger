"""Data models shared by the engine, modules, cache and output layers."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Status(str, Enum):
    """Tri-state verdict, plus an explicit error state.

    Precision-first rule: a site is only reported as ``registered`` or
    ``not_registered`` when the module received an authoritative signal.
    Everything else (blocks, captchas, ambiguous HTML, network failures) is
    ``unknown`` / ``error`` and is never silently folded into a negative.
    """

    REGISTERED = "registered"
    NOT_REGISTERED = "not_registered"
    UNKNOWN = "unknown"
    ERROR = "error"


STATUS_PRIORITY = {
    Status.REGISTERED: 0,
    Status.UNKNOWN: 1,
    Status.ERROR: 2,
    Status.NOT_REGISTERED: 3,
}


def confidence_label(value: float) -> str:
    if value >= 0.8:
        return "high"
    if value >= 0.55:
        return "medium"
    return "low"


@dataclass(slots=True)
class Outcome:
    """What a site module returns for one probe."""

    status: Status
    confidence: float = 0.85
    detail: str | None = None
    evidence: str | None = None
    profile_url: str | None = None
    extra: dict[str, Any] | None = None
    reason: str | None = None
    source: str | None = None

    def __post_init__(self) -> None:
        self.confidence = max(0.0, min(1.0, float(self.confidence)))


@dataclass(frozen=True, slots=True)
class SiteSpec:
    """Static metadata describing a site check."""

    name: str
    domain: str
    category: str
    method: str
    description: str = ""
    source: str = "native"
    adult: bool = False
    tags: tuple[str, ...] = ()
    domains: tuple[str, ...] = ()
    base_confidence: float = 0.9


@dataclass(slots=True)
class CheckResult:
    """Final, enriched result for one site."""

    site: str
    domain: str
    category: str
    status: Status
    confidence: float
    method: str = ""
    description: str = ""
    detail: str | None = None
    evidence: str | None = None
    profile_url: str | None = None
    extra: dict[str, Any] | None = None
    reason: str | None = None
    source: str = "native"
    verified: bool = False
    cached: bool = False
    control: str | None = None
    elapsed_ms: int = 0
    error: str | None = None
    adult: bool = False

    @property
    def confidence_label(self) -> str:
        return confidence_label(self.confidence)

    @property
    def found(self) -> bool:
        return self.status == Status.REGISTERED

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        data["confidence_label"] = self.confidence_label
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CheckResult":
        payload = dict(data)
        payload.pop("confidence_label", None)
        status = payload.get("status", Status.UNKNOWN.value)
        if isinstance(status, Status):
            payload["status"] = status
        else:
            payload["status"] = Status(str(status))
        allowed = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        payload = {k: v for k, v in payload.items() if k in allowed}
        return cls(**payload)


@dataclass(slots=True)
class ScanReport:
    """Aggregate result of scanning one e-mail address."""

    email: str
    canonical: str
    results: list[CheckResult] = field(default_factory=list)
    started_at: str = ""
    duration_s: float = 0.0
    intel: dict[str, Any] = field(default_factory=dict)
    options: dict[str, Any] = field(default_factory=dict)
    username_results: list[CheckResult] = field(default_factory=list)
    username_meta: dict[str, Any] = field(default_factory=dict)

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in Status}
        for r in self.results:
            out[r.status.value] += 1
        return out

    def registered(self) -> list[CheckResult]:
        return [r for r in self.results if r.status == Status.REGISTERED]

    def findings(self) -> dict[str, Any]:
        from .findings import extract_findings

        return extract_findings(
            list(self.results) + list(self.username_results),
            exclude_values={self.email.lower()},
        )

    def assessment(self) -> dict[str, Any]:
        from .analysis import analyze

        return analyze(
            self.results,
            intel=self.intel,
            findings=self.findings(),
            username_hits=len(self.username_results),
        )

    def to_dict(self) -> dict[str, Any]:
        from .analysis import analyze
        from .findings import extract_findings

        findings = extract_findings(
            list(self.results) + list(self.username_results),
            exclude_values={self.email.lower()},
        )
        assessment = analyze(
            self.results,
            intel=self.intel,
            findings=findings,
            username_hits=len(self.username_results),
        )
        data: dict[str, Any] = {
            "tool": "Passenger",
            "email": self.email,
            "canonical": self.canonical,
            "started_at": self.started_at,
            "duration_s": round(self.duration_s, 2),
            "counts": self.counts(),
            "intel": self.intel,
            "options": self.options,
            "results": [r.to_dict() for r in self.results],
            "findings": findings,
            "assessment": assessment,
        }
        reason_counts: dict[str, int] = {}
        for result in self.results:
            if result.status in (Status.UNKNOWN, Status.ERROR) and result.reason:
                reason_counts[result.reason] = reason_counts.get(result.reason, 0) + 1
        data["unknown_reasons"] = dict(sorted(reason_counts.items(), key=lambda kv: (-kv[1], kv[0])))
        if self.username_results or self.username_meta:
            data["username_meta"] = self.username_meta
            data["username_results"] = [r.to_dict() for r in self.username_results]
        return data
