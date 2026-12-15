from __future__ import annotations

import json

import httpx
import pytest

from passenger.declarative import load_declarative_dirs, load_declarative_file
from passenger.engine import ScanConfig, scan
from passenger.models import Status
from passenger.utils import md5


DEFINITION = {
    "name": "demo_site",
    "domain": "demo.test",
    "category": "social",
    "method": "availability_api",
    "description": "Demo declarative endpoint",
    "confidence": 0.93,
    "request": {
        "method": "GET",
        "url": "https://demo.test/check/{email_url}",
        "params": {"email": "{email}", "hash": "{md5}"},
        "headers": {"Accept": "application/json", "X-Email": "{email}"},
    },
    "rules": {
        "registered": [{"status": 200, "json_path": "data.taken", "equals": True}],
        "not_registered": [{"status": 200, "json_path": "data.taken", "equals": False}],
    },
}


def _write(tmp_path, content):
    path = tmp_path / "demo.json"
    path.write_text(json.dumps(content), encoding="utf-8")
    return path


def test_load_declarative_file_metadata(tmp_path):
    path = _write(tmp_path, DEFINITION)
    entries = load_declarative_file(path)
    assert len(entries) == 1
    entry = entries[0]
    assert entry.spec.name == "demo_site"
    assert entry.spec.category == "social"
    assert entry.spec.source == "declarative"
    assert entry.spec.base_confidence == 0.93


def test_declarative_rules_and_templating_end_to_end(tmp_path):
    path = _write(tmp_path, DEFINITION)
    entry = load_declarative_file(path)[0]
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        email = request.url.params["email"]
        return httpx.Response(200, json={"data": {"taken": email.startswith("taken")}})

    async def run(email):
        return await scan(
            email,
            [entry],
            ScanConfig(cache=None, retries=0, timeout=2, transport=httpx.MockTransport(handler)),
        )

    import asyncio

    registered = asyncio.run(run("taken+tag@example.com"))
    result = registered.results[0]
    assert result.status == Status.REGISTERED
    assert result.verified is True
    assert result.source == "declarative"
    assert result.control == "passed"
    assert result.confidence == pytest.approx(0.98)

    first_request = seen[0]
    assert first_request.url.raw_path.split(b"?")[0] == b"/check/taken%2Btag%40example.com"
    assert first_request.url.params["hash"] == md5("taken+tag@example.com")
    assert first_request.headers["X-Email"] == "taken+tag@example.com"

    free = asyncio.run(run("free@example.com"))
    assert free.results[0].status == Status.NOT_REGISTERED


def test_declarative_unmatched_returns_unknown(tmp_path):
    entry = load_declarative_file(_write(tmp_path, DEFINITION))[0]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": {"taken": "maybe"}})

    import asyncio

    report = asyncio.run(
        scan(
            "user@example.com",
            [entry],
            ScanConfig(cache=None, retries=0, timeout=2, verify=False, transport=httpx.MockTransport(handler)),
        )
    )
    result = report.results[0]
    assert result.status == Status.UNKNOWN
    assert result.reason == "ambiguous"


def test_declarative_body_contains_and_post_json(tmp_path):
    definition = {
        "name": "post_site",
        "domain": "post.test",
        "category": "development",
        "request": {
            "method": "POST",
            "url": "https://post.test/api",
            "json": {"email": "{email}", "local": "{local}", "domain": "{domain}"},
        },
        "rules": {
            "registered": [{"status": [200, 409], "body_contains": ["already registered", "in use"]}],
            "not_registered": [{"status": 200, "json_path": "available", "equals": True}],
        },
    }
    entry = load_declarative_file(_write(tmp_path, definition))[0]

    def handler(request: httpx.Request) -> httpx.Response:
        import json as _json

        body = _json.loads(request.content)
        assert body == {"email": "a@b.com", "local": "a", "domain": "b.com"}
        return httpx.Response(409, text="Email is already registered")

    import asyncio

    report = asyncio.run(
        scan(
            "a@b.com", [entry],
            ScanConfig(cache=None, retries=0, timeout=2, verify=False, transport=httpx.MockTransport(handler)),
        )
    )
    assert report.results[0].status == Status.REGISTERED


def test_declarative_validation_errors(tmp_path):
    bad = dict(DEFINITION)
    bad.pop("request")
    with pytest.raises(ValueError):
        load_declarative_file(_write(tmp_path, bad))

    bad_cat = dict(DEFINITION, category="not-a-category")
    with pytest.raises(ValueError):
        load_declarative_file(_write(tmp_path, bad_cat))

    bad_rules = dict(DEFINITION, rules={})
    with pytest.raises(ValueError):
        load_declarative_file(_write(tmp_path, bad_rules))


def test_load_declarative_dirs_collects_errors(tmp_path):
    (tmp_path / "broken.json").write_text("{not json", encoding="utf-8")
    entries, errors = load_declarative_dirs([str(tmp_path)])
    assert entries == []
    assert len(errors) == 1
