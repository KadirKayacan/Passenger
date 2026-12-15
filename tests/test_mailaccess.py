from __future__ import annotations

import asyncio

import httpx
import pytest

from passenger.bridge_mailaccess import (
    _run_spec,
    load_mailaccess_entries,
    mailaccess_available,
)
from passenger.context import CheckContext
from passenger.models import SiteSpec, Status


async def _run(definition, email, handler):
    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        ctx = CheckContext(email, client, spec=SiteSpec(
            name="spec_test", domain="spec.example", category="forum",
            method="declarative_spec", source="mailaccess", base_confidence=0.86,
        ))
        return await _run_spec(ctx, definition)


def test_mailaccess_specs_load_and_cover_new_platforms():
    if not mailaccess_available():
        pytest.skip("MailAccess specs data file is missing")
    entries = load_mailaccess_entries()
    assert len(entries) == 229
    names = {e.spec.name for e in entries}
    assert len(names) == len(entries)
    assert {"steam", "edx", "evernote", "femometer", "myperiodtracker"} <= names
    assert all(e.spec.source == "mailaccess" for e in entries)
    # XenForo forum batch is included
    assert sum(1 for name in names if name.startswith("xf_")) == 131
    by_name = {e.spec.name: e for e in entries}
    assert by_name["steam"].spec.category == "gaming"
    assert by_name["edx"].spec.category == "learning"
    assert by_name["xf_forum_beyond3d_com"].spec.category == "forum"


def test_mailaccess_spec_prefetch_form_and_rules():
    definition = {
        "id": "demo_xf",
        "flow": "login",
        "spec": {
            "prefetch": {
                "method": "GET",
                "url": "https://forum.example/login/",
                "headers": {"User-Agent": "test"},
                "extract": {"tok": {"regex": r'name="_xfToken"\s+value="([^"]+)"'}},
            },
            "method": "POST",
            "url": "https://forum.example/login/login",
            "headers": {"X-Requested-With": "XMLHttpRequest"},
            "form": {"login": "{email}", "password": "wrong", "_xfToken": "{tok}", "_xfResponseType": "json"},
            "rules": [
                {"when": {"text_contains": "could not be found"}, "verdict": "absent"},
                {"when": {"text_contains": "password you entered is incorrect"}, "verdict": "exists"},
            ],
            "default": "inconclusive",
        },
    }
    state = {"reply": "The password you entered is incorrect."}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, text='<input name="_xfToken" value="abc123" />')
        assert request.method == "POST"
        body = request.content.decode()
        assert "login=user%40example.com" in body
        assert "_xfToken=abc123" in body
        return httpx.Response(200, text=state["reply"])

    taken = asyncio.run(_run(definition, "user@example.com", handler))
    assert taken.status == Status.REGISTERED
    assert taken.confidence == 0.86
    state["reply"] = '{"errors":["The requested user could not be found."]}'
    free = asyncio.run(_run(definition, "user@example.com", handler))
    assert free.status == Status.NOT_REGISTERED
    state["reply"] = "<html>unexpected captcha page</html>"
    unknown = asyncio.run(_run(definition, "user@example.com", handler))
    assert unknown.status == Status.UNKNOWN
    assert unknown.reason == "ambiguous"


def test_mailaccess_missing_csrf_token_is_unknown_not_negative():
    definition = {
        "id": "demo_missing",
        "flow": "login",
        "spec": {
            "prefetch": {
                "method": "GET",
                "url": "https://forum.example/login/",
                "extract": {"tok": {"regex": r'name="_xfToken" value="([^"]+)"'}},
            },
            "method": "POST",
            "url": "https://forum.example/login/login",
            "form": {"login": "{email}", "_xfToken": "{tok}"},
            "rules": [{"when": {"text_contains": "could not be found"}, "verdict": "absent"}],
            "default": "inconclusive",
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text="Just a moment... challenge")

    outcome = asyncio.run(_run(definition, "user@example.com", handler))
    assert outcome.status == Status.UNKNOWN
    assert outcome.reason in ("blocked", "unsupported")


def test_mailaccess_json_rules_and_rate_limit():
    definition = {
        "id": "demo_json",
        "flow": "signup-validation",
        "spec": {
            "method": "POST",
            "url": "https://api.example/register",
            "form": {"email": "{email}"},
            "rules": [
                {"when": {"status": 200, "json_eq": {"path": ["validation_decisions", "email"], "value": ""}}, "verdict": "absent"},
                {"when": {"status": 200, "json_contains": {"path": ["validation_decisions", "email"], "sub": "associated"}}, "verdict": "exists"},
            ],
            "default": "rate_limited",
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        email = request.content.decode().split("=", 1)[1]
        if email.startswith("taken"):
            return httpx.Response(200, json={"validation_decisions": {"email": "already associated with an account"}})
        if email.startswith("free"):
            return httpx.Response(200, json={"validation_decisions": {"email": ""}})
        return httpx.Response(200, json={"unexpected": True})

    assert asyncio.run(_run(definition, "taken@example.com", handler)).status == Status.REGISTERED
    assert asyncio.run(_run(definition, "free@example.com", handler)).status == Status.NOT_REGISTERED
    rate = asyncio.run(_run(definition, "other@example.com", handler))
    assert rate.status == Status.UNKNOWN and rate.reason == "rate_limited"


def test_femometer_and_myperiodtracker_rules():
    entries = {e.spec.name: e for e in load_mailaccess_entries()}

    def handler(request: httpx.Request) -> httpx.Response:
        if "femometer" in str(request.url):
            email = request.url.params.get("email", "")
            user_id = 322296825 if email == "test@gmail.com" else 0
            return httpx.Response(200, json={"userLocation": 2, "userId": user_id})
        body = request.content.decode()
        status = "Success" if "test%40gmail.com" in body else "NoAccount"
        return httpx.Response(200, json={"status": status})

    taken_ctx = CheckContext(
        "test@gmail.com", httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        spec=entries["femometer"].spec,
    )
    assert asyncio.run(entries["femometer"].check(taken_ctx)).status == Status.REGISTERED
    free_ctx = CheckContext(
        "probe@example.com", httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        spec=entries["femometer"].spec,
    )
    assert asyncio.run(entries["femometer"].check(free_ctx)).status == Status.NOT_REGISTERED
    period_ctx = CheckContext(
        "test@gmail.com", httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        spec=entries["myperiodtracker"].spec,
    )
    assert asyncio.run(entries["myperiodtracker"].check(period_ctx)).status == Status.REGISTERED


def test_mailaccess_localized_xenforo_oracle():
    definition = {
        "id": "demo_xf23",
        "flow": "login",
        "spec": {
            "method": "POST",
            "url": "https://forum.example/login/login",
            "form": {"login": "{email}", "password": "wrong"},
            "rules": [
                {"when": {"text_contains": "could not be found"}, "verdict": "absent"},
            ],
            "default": "inconclusive",
        },
    }
    state = {
        "content": '<div class="blockMessage blockMessage--error">Запрашиваемый пользователь не найден.</div>'
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"status": "ok", "html": {"content": state["content"]}},
        )

    absent = asyncio.run(_run(definition, "user@example.com", handler))
    assert absent.status == Status.NOT_REGISTERED
    assert "localised" in (absent.detail or "")

    state["content"] = '<div class="blockMessage blockMessage--error">Введенный пароль неверен.</div>'
    exists = asyncio.run(_run(definition, "user@example.com", handler))
    assert exists.status == Status.REGISTERED
    assert exists.evidence == "mailaccess:login_oracle:exists"


def test_mailaccess_empty_xftoken_and_redirect_retry():
    definition = {
        "id": "demo_legacy_xf",
        "flow": "login",
        "spec": {
            "prefetch": {
                "method": "GET",
                "url": "https://forum.example/login/",
                "extract": {"tok": {"regex": r'<input[^>]*name="_xfToken"[^>]*value="([^"]+)"'}},
            },
            "method": "POST",
            "url": "https://forum.example/login/login",
            "form": {"login": "{email}", "password": "wrong", "_xfToken": "{tok}"},
            "rules": [
                {"when": {"text_contains": "could not be found"}, "verdict": "absent"},
                {"when": {"text_contains": "password you entered is incorrect"}, "verdict": "exists"},
            ],
            "default": "inconclusive",
        },
    }
    state = {"mode": "empty_token"}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "GET":
            return httpx.Response(200, text='<input type="hidden" name="_xfToken" value="" />')
        if state["mode"] == "redirect" and request.url.host == "forum.example":
            return httpx.Response(301, headers={"location": "https://www.forum.example/login/login"})
        body = request.content.decode()
        if state["mode"] == "empty_token":
            assert "_xfToken=" in body
            return httpx.Response(
                200,
                json={"templateHtml": '<div class="errorPanel">The requested user could not be found.</div>'},
            )
        return httpx.Response(200, text="The password you entered is incorrect.")

    state["mode"] = "empty_token"
    absent = asyncio.run(_run(definition, "user@example.com", handler))
    assert absent.status == Status.NOT_REGISTERED

    state["mode"] = "redirect"
    exists = asyncio.run(_run(definition, "user@example.com", handler))
    assert exists.status == Status.REGISTERED
