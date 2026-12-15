from __future__ import annotations

import collections
from types import SimpleNamespace

import httpx

from passenger.bridge_maigret_usernames import load_maigret_username_entries
from passenger.bridge_mailaccess_usernames import (
    classify_response,
    load_mailaccess_username_entries,
    probe_site,
)
from passenger.bridge_usernames import load_username_entries


def test_username_catalogue_includes_bundled_packs():
    entries = load_username_entries(include_adult=False)
    assert len(entries) >= 5700
    sources = collections.Counter(e.spec.source for e in entries)
    assert sources["username"] >= 2200
    assert sources["mailaccess-username"] >= 1200
    assert sources["maigret-username"] >= 2100
    all_entries = load_username_entries(include_adult=True)
    assert len(all_entries) >= len(entries)
    bundled = [e for e in all_entries if e.spec.source != "username"]
    other = {e.spec.domain for e in all_entries if e.spec.source == "username"}
    bundled_domains = [e.spec.domain for e in bundled]
    assert len(bundled_domains) == len(set(bundled_domains))
    assert not (set(bundled_domains) & other)
    assert all(not e.spec.adult for e in entries)
    by_name = {e.spec.name: e for e in entries}
    assert "ma_cod_dex" in by_name
    assert by_name["ma_cod_dex"].spec.domain == "codedex.io"
    assert "mg_zenodo" in by_name
    assert by_name["mg_zenodo"].spec.domain == "zenodo.org"
    assert by_name["mg_zenodo"].spec.source == "maigret-username"
    assert by_name["mg_zenodo"].spec.category == "learning"


def test_mailaccess_username_loading_direct():
    entries = load_mailaccess_username_entries(include_adult=True)
    assert len(entries) >= 1300
    assert all(e.spec.source == "mailaccess-username" for e in entries)
    assert all(e.spec.domain for e in entries)


def test_maigret_username_loading_direct():
    entries = load_maigret_username_entries(include_adult=True)
    assert len(entries) >= 2200
    assert all(e.spec.source == "maigret-username" for e in entries)
    assert all(e.spec.domain for e in entries)
    adult = [e for e in entries if e.spec.adult]
    assert adult and all(e.spec.category == "adult" for e in adult)
    assert all(not e.spec.adult for e in load_maigret_username_entries(include_adult=False))


def test_probe_site_status_code_and_message(tmp_path):
    def handler_message(request: httpx.Request) -> httpx.Response:
        user = request.url.path.strip("/")
        if user == "taken":
            return httpx.Response(200, text="<html>profile-marker for taken</html>")
        if user == "unknown_layout":
            return httpx.Response(200, text="some completely different page")
        return httpx.Response(200, text="<html>User not found</html>")

    message_site = {
        "uri_check": "https://example.test/{username}",
        "checkType": "message",
        "presenseStrs": ["profile-marker"],
        "absenceStrs": ["User not found"],
    }
    with httpx.Client(transport=httpx.MockTransport(handler_message)) as client:
        hit = probe_site(message_site, "taken", client=client)
        miss = probe_site(message_site, "missing", client=client)
        ambiguous = probe_site(message_site, "unknown_layout", client=client)
    assert hit.status.name == "TAKEN"
    assert miss.status.name == "AVAILABLE"
    assert ambiguous.status.name == "AVAILABLE"  # presence marker absent -> not a hit

    def handler_status(request: httpx.Request) -> httpx.Response:
        user = request.url.path.strip("/")
        if user == "taken":
            return httpx.Response(200, text="x" * 600)
        if user == "short":
            return httpx.Response(200, text="tiny")
        if user == "missing":
            return httpx.Response(404, text="not found")
        return httpx.Response(429, text="rate limited")

    status_site = {
        "uri_check": "https://example.test/{username}",
        "checkType": "status_code",
    }
    with httpx.Client(transport=httpx.MockTransport(handler_status)) as client:
        hit = probe_site(status_site, "taken", client=client)
        short = probe_site(status_site, "short", client=client)
        miss = probe_site(status_site, "missing", client=client)
        limited = probe_site(status_site, "limited", client=client)
    assert hit.status.name == "TAKEN"
    assert short.status.name == "ERROR"
    assert miss.status.name == "AVAILABLE"
    assert limited.status.name == "ERROR"

    def handler_blocked(request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, text="Access denied")

    with httpx.Client(transport=httpx.MockTransport(handler_blocked)) as client:
        blocked = probe_site(status_site, "taken", client=client)
    assert blocked.status.name == "ERROR"  # 403 is never converted into a negative


def test_probe_site_regex_skip_and_response_url():
    site = {
        "uri_check": "https://example.test/{username}",
        "regexCheck": "^[a-z0-9_]+$",
        "checkType": "response_url",
        "errorUrl": "https://example.test/login",
        "urlMain": "https://example.test",
    }
    with httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, text="x" * 600))) as client:
        skipped = probe_site(site, "bad-handle!", client=client)
    assert skipped.status.name == "SKIPPED"

    resp = SimpleNamespace(status_code=200, url="https://example.test/u/taken")
    assert classify_response(site, resp, "ok", "https://example.test/u/taken") == "hit"
    assert classify_response(site, resp, "ok", "https://example.test/login") == "miss"
    assert classify_response(site, resp, "ok", "https://example.test/") == "miss"
    assert classify_response(site, SimpleNamespace(status_code=404, url="x"), "", "https://example.test/u/x") == "miss"


def test_two_marker_collision_prefers_absence():
    site = {
        "uri_check": "https://example.test/{username}",
        "checkType": "status_code",
        "e_code": 200,
        "m_code": 200,
        "e_string": '"userId":',
        "m_string": '"userId":0',
    }
    resp = SimpleNamespace(status_code=200, url="https://example.test/x")
    assert classify_response(site, resp, '{"userId":0}', "https://example.test/x") == "miss"
    assert classify_response(site, resp, '{"userId":123}', "https://example.test/x") == "hit"
