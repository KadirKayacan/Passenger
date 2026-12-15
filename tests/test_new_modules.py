from __future__ import annotations

import asyncio
import json

import httpx

from passenger.cli import main
from passenger.context import CheckContext
from passenger.models import Status
from passenger.registry import native_entries

ENTRIES = {e.spec.name: e for e in native_entries()}


def _ctx(entry, email, handler):
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return CheckContext(email, client, spec=entry.spec)


def test_flickr_intrusive_module():
    entry = ENTRIES["flickr"]
    assert entry.spec.source == "native"
    assert "password-reset" in entry.spec.tags

    state = {"body": {"__type": "UserNotFoundException", "message": "Username/client id combination not found."}, "status": 400}

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "cognito-idp.us-east-1.amazonaws.com"
        assert request.headers["x-amz-target"] == "AWSCognitoIdentityProviderService.ForgotPassword"
        return httpx.Response(state["status"], json=state["body"])

    async def run(email="user@example.com", verification=False, allow_intrusive=True):
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            ctx = CheckContext(
                email, client, spec=entry.spec, is_verification=verification,
                allow_intrusive=allow_intrusive,
            )
            return await entry.check(ctx)

    disabled = asyncio.run(run(allow_intrusive=False))
    assert disabled.status == Status.UNKNOWN and disabled.reason == "unsupported"

    assert asyncio.run(run()).status == Status.NOT_REGISTERED
    state["body"] = {"CodeDeliveryDetails": {"Destination": "u***@e***", "DeliveryMedium": "EMAIL"}}
    state["status"] = 200
    assert asyncio.run(run()).status == Status.REGISTERED
    # verification must not resend a reset code
    assert asyncio.run(run(verification=True)).status == Status.UNKNOWN
    state["body"] = {"__type": "LimitExceededException", "message": "Attempt limit exceeded"}
    state["status"] = 400
    outcome = asyncio.run(run())
    assert outcome.status == Status.UNKNOWN and outcome.reason == "rate_limited"


def test_flickr_is_listed_and_gated(capsys):
    assert main(["modules", "--no-holehe", "--no-userscanner", "--no-mailaccess", "--json"]) == 0
    names = {m["name"] for m in json.loads(capsys.readouterr().out)}
    assert "flickr" in names


async def test_bandlab_native_module():
    entry = ENTRIES["bandlab"]
    assert entry.spec.source == "native"
    state = {"body": {"isValid": True, "isAvailable": False}, "status": 200}

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1.3/validation/user"
        assert request.url.params["email"] == "user@example.com"
        return httpx.Response(state["status"], json=state["body"])

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            ctx = CheckContext("user@example.com", client, spec=entry.spec)
            return await entry.check(ctx)

    assert (await run()).status == Status.REGISTERED
    state["body"] = {"isValid": True, "isAvailable": True}
    free = await run()
    assert free.status == Status.NOT_REGISTERED
    state["body"] = {"isValid": False, "isAvailable": True}
    assert (await run()).status == Status.UNKNOWN
    state["body"] = {"unexpected": True}
    assert (await run()).status == Status.UNKNOWN
    state["body"] = {}
    state["status"] = 429
    limited = await run()
    assert limited.status == Status.UNKNOWN and limited.reason == "rate_limited"
