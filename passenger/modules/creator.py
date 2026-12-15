"""Creator-platform account checks."""

from __future__ import annotations

import json

from ..context import CheckContext
from ..registry import site


@site(
    "flickr",
    "flickr.com",
    "creator",
    "password_reset_api",
    "Flickr (AWS Cognito) account check via ForgotPassword. INTRUSIVE: sends a reset code to existing accounts; enable with --include-intrusive.",
    tags=("password-reset", "loud"),
    base_confidence=0.9,
)
async def flickr(ctx: CheckContext):
    if not ctx.allow_intrusive:
        return ctx.unknown(
            "intrusive password-reset check disabled; re-run with --include-intrusive to enable (sends a reset code to existing Flickr accounts)",
            reason="unsupported",
            evidence="flickr:intrusive_disabled",
        )
    if ctx.is_verification:
        return ctx.unknown(
            "verification skipped for intrusive password-reset probe",
            reason="unsupported",
        )
    payload = {
        "ClientId": "3ck15a1ov4f0d3o97vs3tbjb52",
        "Username": ctx.email,
    }
    r = await ctx.client.post(
        "https://cognito-idp.us-east-1.amazonaws.com",
        content=json.dumps(payload),
        headers={
            "x-amz-target": "AWSCognitoIdentityProviderService.ForgotPassword",
            "content-type": "application/x-amz-json-1.1",
            "Origin": "https://identity.flickr.com",
            "Referer": "https://identity.flickr.com/forgot-password",
            "Accept": "application/json",
        },
    )
    guarded = ctx.guard(r, what="Flickr")
    if guarded:
        return guarded
    data = ctx.json(r)
    error_type = str(data.get("__type", "")) if isinstance(data, dict) else ""
    if r.status_code == 200:
        if "CodeDeliveryDetails" in r.text:
            return ctx.registered(
                "Flickr account exists (Cognito accepted password reset; code dispatched)",
                confidence=0.9,
                evidence="flickr:cognito:200:CodeDeliveryDetails",
            )
        return ctx.registered(
            "Cognito accepted the password reset request for this address",
            confidence=0.85,
            evidence="flickr:cognito:200",
        )
    if "UserNotFoundException" in error_type or "UserNotFoundException" in r.text:
        return ctx.not_registered(
            "no Flickr account for this address",
            confidence=0.9,
            evidence="flickr:cognito:UserNotFoundException",
        )
    if "LimitExceededException" in error_type or "TooManyRequestsException" in error_type or r.status_code == 429:
        return ctx.unknown(
            "AWS Cognito throttled the password-reset probe",
            reason="rate_limited",
        )
    return ctx.unknown(
        f"unexpected Cognito response (HTTP {r.status_code})",
        reason="ambiguous",
    )
