from __future__ import annotations

from enum import Enum

import httpx
import pytest

from passenger.bridge_userscanner import (
    _format_outcome,
    load_userscanner_entries,
    userscanner_available,
)
from passenger.context import CheckContext
from passenger.models import SiteSpec, Status
from passenger.registry import native_entries

ENTRIES = {e.spec.name: e for e in native_entries()}


class FakeStatus(Enum):
    TAKEN = 0
    AVAILABLE = 1
    ERROR = 2
    SKIPPED = 3


class FakeResult:
    def __init__(self, status, reason=None, extra=None, media=None, url=None):
        self.status = status
        self.reason = reason
        self.extra = extra or {}
        self.media = media or {}
        self.url = url

    def get_reason(self):
        return self.reason or ""


def _ctx():
    spec = SiteSpec(name="demo", domain="demo.example", category="other", method="community", source="userscanner")
    return CheckContext("user@example.com", None, spec=spec)  # type: ignore[arg-type]


def test_userscanner_outcome_mapping():
    reg = _format_outcome(
        _ctx(),
        FakeResult(FakeStatus.TAKEN, extra={"phone": "+91****", "login_method": "password"},
                   media={"avatar": "https://x/a.png"}, url="https://site.example/profile/u"),
        "demo",
    )
    assert reg.status == Status.REGISTERED
    assert reg.confidence == 0.8
    assert "phone: +91****" in (reg.detail or "")
    assert reg.profile_url == "https://site.example/profile/u"
    assert reg.extra and reg.extra["media"]["avatar"] == "https://x/a.png"

    avail = _format_outcome(_ctx(), FakeResult(FakeStatus.AVAILABLE), "demo")
    assert avail.status == Status.NOT_REGISTERED
    assert avail.confidence == 0.66

    rl = _format_outcome(_ctx(), FakeResult(FakeStatus.ERROR, "Rate limited (429)"), "demo")
    assert rl.status == Status.UNKNOWN and rl.reason == "rate_limited"

    blocked = _format_outcome(_ctx(), FakeResult(FakeStatus.ERROR, "Caught by WAF (403)"), "demo")
    assert blocked.status == Status.UNKNOWN and blocked.reason == "blocked"

    net = _format_outcome(_ctx(), FakeResult(FakeStatus.ERROR, "Connection timed out"), "demo")
    assert net.status == Status.UNKNOWN and net.reason == "network_error"

    skipped = _format_outcome(_ctx(), FakeResult(FakeStatus.SKIPPED, None), "demo")
    assert skipped.status == Status.UNKNOWN and skipped.reason == "unsupported"

    generic = _format_outcome(_ctx(), FakeResult(FakeStatus.ERROR, "Unexpected response pattern"), "demo")
    assert generic.status == Status.UNKNOWN and generic.reason == "module_error"

    weird = _format_outcome(_ctx(), FakeResult("nonsense"), "demo")
    assert weird.status == Status.UNKNOWN and weird.reason == "module_error"


def test_userscanner_loader_contents():
    if not userscanner_available():
        pytest.skip("user-scanner is not installed")
    entries = load_userscanner_entries()
    names = {e.spec.name for e in entries}
    assert len(entries) >= 180
    assert len(names) == len(entries)  # no duplicate site names
    assert {"canva", "quora", "quizlet", "dropbox", "netflix"} <= names
    assert "office365" not in names  # unreliable oracle is blocklisted
    assert all(e.spec.source == "userscanner" for e in entries)
    by_name = {e.spec.name: e for e in entries}
    assert by_name["quora"].spec.domain == "quora.com"
    assert by_name["canva"].spec.domain == "canva.com"
    assert by_name["canva"].spec.category == "creator"
    adult = [e for e in entries if e.spec.adult]
    assert adult and all(e.spec.category == "adult" for e in adult)


def test_native_module_count_and_new_sites():
    assert len(ENTRIES) >= 35
    expected = {
        "atlassian", "hubspot", "insightly", "freelancer", "hackerrank", "huggingface",
        "devrant", "myfitnesspal", "neocities", "disney", "stremio", "nextdoor",
        "coursera", "anydo", "plurk", "instagram", "pinterest", "envato", "codepen",
        "github", "soundcloud", "behance",
    }
    assert expected <= set(ENTRIES)
    # native modules always win over community packs with the same name
    assert all(ENTRIES[name].spec.source == "native" for name in expected)


async def _run_native(name: str, handler):
    entry = ENTRIES[name]
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        ctx = CheckContext("user@example.com", client, spec=entry.spec)
        return await entry.check(ctx)


@pytest.mark.parametrize(
    "name, path, taken_body, free_body",
    [
        ("atlassian", "/rest/check-username", {"action": "no_action"}, {"action": "signup"}),
        ("hackerrank", "/auth/valid_email",
         {"errors": "Already registered.", "status": False, "internal_status_code": "already_registered"},
         {"errors": "", "status": True, "internal_status_code": None}),
        ("myfitnesspal", "/api/idm/user-exists", {"emailExists": True}, {"emailExists": False}),
        ("neocities", "/create_validate", {"error": "This email address already exists on Neocities."}, {"result": "ok"}),
        ("huggingface", "/api/check-user-email",
         {"error": "A user with this email address already exists."},
         {"success": "This email address is available."}),
        ("anydo", "/check_email", {"user_exists": True}, {"user_exists": False}),
        ("freelancer", "/api/users/0.1/users/check",
         {"status": "error", "error": {"code": "EMAIL_ALREADY_IN_USE"}},
         {"status": "success"}),
        ("insightly", "/signup/isemailvalid",
         {"Status": "error", "Message": "An account exists for this address."}, True),
        ("disney", "/jgc/v8/client/ESPN-ONESITE.WEB-PROD/guest-flow", {"data": {"guestFlow": "RECOVERY_FLOW"}}, {"data": {"guestFlow": "REGISTRATION_FLOW"}}),
        ("stremio", "/api/login",
         {"error": {"code": 3, "message": "Wrong passphrase", "wrongPass": True}},
         {"error": {"code": 2, "message": "User not found", "wrongEmail": True}}),
        ("nextdoor", "/v2/token",
         {"error": "invalid_grant", "error_causes": [{"error_description": "authentication failed"}]},
         {"error": "not_found"}),
        ("coursera", "/api/userAccounts.v1", {"loginMethods": ["password"]}, {"loginMethods": []}),
    ],
)
async def test_new_native_modules_parse_registered_and_free(name, path, taken_body, free_body):
    state = {"body": taken_body, "status": 200}

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == path, (name, request.url.path)
        status = state["status"]
        if name == "freelancer" and state["body"] is taken_body:
            status = 409
        return httpx.Response(status, json=state["body"])

    taken = await _run_native(name, handler)
    assert taken.status == Status.REGISTERED, (name, taken)

    state["body"] = free_body
    state["status"] = 400 if name in ("nextdoor", "freelancer") and free_body == taken_body else 200
    # nextdoor uses a 404 for not_found and 400 for invalid_grant
    if name == "nextdoor":
        state["status"] = 404
    free = await _run_native(name, handler)
    assert free.status == Status.NOT_REGISTERED, (name, free)


async def test_plurk_and_devrant_text_parsing():
    state = {"text": "True"}
    headers = {"content-type": "text/plain"}

    def plurk_handler(request):
        return httpx.Response(200, text=state["text"], headers=headers)

    assert (await _run_native("plurk", plurk_handler)).status == Status.REGISTERED
    state["text"] = "False"
    assert (await _run_native("plurk", plurk_handler)).status == Status.NOT_REGISTERED

    state = {"body": {"success": False, "error": "The email specified is already registered to an account."}}

    def devrant_handler(request):
        return httpx.Response(200, json=state["body"])

    assert (await _run_native("devrant", devrant_handler)).status == Status.REGISTERED
    state["body"] = {"success": False, "error": "You must enter a username."}
    assert (await _run_native("devrant", devrant_handler)).status == Status.NOT_REGISTERED


async def test_hubspot_rate_limit_is_unknown():
    def handler(request):
        assert request.url.path == "/login-api/v1/login"
        return httpx.Response(400, json={"status": "LOGIN_IP_RATE_EXCEEDED"})

    outcome = await _run_native("hubspot", handler)
    assert outcome.status == Status.UNKNOWN
    assert outcome.reason == "rate_limited"


def test_cli_modules_all_sources_unique_and_hundreds(capsys):
    import json

    from passenger.bridge_holehe import holehe_available
    from passenger.cli import main

    if not (userscanner_available() and holehe_available()):
        pytest.skip("community packs are not installed")
    assert main(["modules", "--include-adult", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    names = [m["name"] for m in payload]
    assert len(names) == len(set(names))
    assert len(payload) >= 290
    sources = {m["source"] for m in payload}
    assert {"native", "userscanner", "holehe"} <= sources
