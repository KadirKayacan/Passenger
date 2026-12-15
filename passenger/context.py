"""Execution context handed to every site check."""

from __future__ import annotations

import random
from typing import Any, Awaitable, Callable

import httpx

from .models import Outcome, SiteSpec, Status, confidence_label
from .utils import is_challenge_response, snippet


class CheckContext:
    """Per-invocation context.

    A module receives a ``CheckContext`` and returns an :class:`Outcome` using
    the helper methods below. The context never exposes engine internals, which
    keeps third-party modules simple and side-effect free.
    """

    def __init__(
        self,
        email: str,
        client: httpx.AsyncClient,
        *,
        spec: SiteSpec | None = None,
        timeout: float = 10.0,
        rng: random.Random | None = None,
        is_control: bool = False,
        is_verification: bool = False,
        proxy: str | None = None,
        verify_tls: bool = True,
        allow_intrusive: bool = False,
    ) -> None:
        self.email = email.strip()
        self.client = client
        self.spec = spec
        self.timeout = timeout
        self.proxy = proxy
        self.verify_tls = verify_tls
        self.allow_intrusive = allow_intrusive
        self.rng = rng or random.Random()
        self.is_control = is_control
        self.is_verification = is_verification
        local, sep, domain = self.email.rpartition("@")
        self.local_part = local if sep else ""
        self.domain = domain.lower() if sep else ""

    # -- outcome builders -------------------------------------------------
    def _build(
        self,
        status: Status,
        confidence: float,
        detail: str | None,
        evidence: str | None,
        profile_url: str | None,
        extra: dict[str, Any] | None,
        reason: str | None,
    ) -> Outcome:
        if self.spec is not None and status in (Status.REGISTERED, Status.NOT_REGISTERED):
            confidence = min(confidence, self.spec.base_confidence)
        if status == Status.UNKNOWN:
            # Unknown is not a probability statement; confidence stays 0.
            confidence = 0.0
        return Outcome(
            status=status,
            confidence=round(max(0.0, min(1.0, confidence)), 2),
            detail=detail,
            evidence=evidence,
            profile_url=profile_url,
            extra=extra,
            reason=reason,
        )

    def registered(
        self,
        detail: str | None = None,
        *,
        confidence: float = 0.92,
        evidence: str | None = None,
        profile_url: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> Outcome:
        return self._build(Status.REGISTERED, confidence, detail, evidence, profile_url, extra, None)

    def not_registered(
        self,
        detail: str | None = None,
        *,
        confidence: float = 0.90,
        evidence: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> Outcome:
        return self._build(Status.NOT_REGISTERED, confidence, detail, evidence, None, extra, None)

    def unknown(
        self,
        detail: str | None = None,
        *,
        reason: str = "ambiguous",
        evidence: str | None = None,
    ) -> Outcome:
        return self._build(Status.UNKNOWN, 0.0, detail, evidence, None, None, reason)

    # -- HTTP helpers -----------------------------------------------------
    def guard_raw(
        self,
        status_code: int,
        text: str = "",
        headers: object | None = None,
        *,
        what: str | None = None,
    ) -> Outcome | None:
        """Like :meth:`guard` but for non-httpx responses (e.g. curl_cffi)."""

        label = f"{what}: " if what else ""
        if status_code == 429:
            return self.unknown(
                f"{label}rate limited (HTTP 429)",
                reason="rate_limited",
                evidence=f"http:{status_code}",
            )
        if is_challenge_response(status_code, text, headers):
            return self.unknown(
                f"{label}bot challenge / block page (HTTP {status_code})",
                reason="blocked",
                evidence=f"http:{status_code}:challenge",
            )
        if status_code in (500, 502, 503, 504):
            return self.unknown(
                f"{label}server error (HTTP {status_code})",
                reason="server_error",
                evidence=f"http:{status_code}",
            )
        return None

    def guard(self, response: httpx.Response, *, what: str | None = None) -> Outcome | None:
        """Convert rate-limits, bot walls and server errors into ``unknown``.

        Returns ``None`` when the response looks usable so the module can keep
        parsing. Modules should call this right after their primary request.
        """

        try:
            text = response.text
        except Exception:
            text = ""
        return self.guard_raw(response.status_code, text, response.headers, what=what)

    @staticmethod
    def json(response: httpx.Response) -> Any | None:
        try:
            return response.json()
        except Exception:
            return None

    def blocked(self, response: httpx.Response, *, what: str | None = None) -> Outcome:
        label = f"{what}: " if what else ""
        return self.unknown(
            f"{label}blocked (HTTP {response.status_code}): {snippet(response.text)}",
            reason="blocked",
            evidence=f"http:{response.status_code}",
        )

    def describe(self) -> str:
        return f"{self.email} → {self.spec.domain if self.spec else 'unknown'}"

    def confidence_for(self, source: str) -> str:  # pragma: no cover - convenience
        return confidence_label(0.5)


CheckFn = Callable[[CheckContext], Awaitable[Outcome]]
