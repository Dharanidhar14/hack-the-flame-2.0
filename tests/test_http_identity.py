"""Mocked unit tests for SEC Fair Access User-Agent isolation (http_identity.py)."""

from __future__ import annotations

import asyncio

import pytest
from yarl import URL

import extract
import http_identity
import official
import search


# Allow mocking with reserved RFC 2606 example domain ONLY inside unit tests.
@pytest.fixture
def allow_mock_example(monkeypatch):
    monkeypatch.setattr(http_identity, "_PLACEHOLDER_DOMAINS", frozenset({"localhost"}))
    monkeypatch.setattr(http_identity, "_PLACEHOLDER_SUFFIXES", (".invalid", ".test", ".localhost"))


def test_production_rejects_placeholders_crlf_and_malformed(monkeypatch):
    for bad in (
        "",
        "   ",
        "qa@example.org",
        "qa@example.com",
        "qa@example.net",
        "qa@sub.example",
        "qa@foo.invalid",
        "qa@foo.test",
        "noreply@real-company.org",
        "placeholder@real-company.org",
        "bad\r\nX-Injected: yes@real-company.org",
        "bad\n@real-company.org",
        "not-an-email",
        "Team <qa@real-company.org>",
        "a" * 250 + "@real-company.org",
    ):
        assert http_identity.validate_sec_contact(bad) is None, f"Should reject: {bad!r}"
        monkeypatch.setenv(http_identity.SEC_ENV_VAR, bad)
        assert http_identity.user_agent_for_url("https://www.sec.gov/files/company_tickers.json") == http_identity.DEFAULT_USER_AGENT


def test_strict_https_sec_host_and_lookalike_isolation(monkeypatch, allow_mock_example):
    monkeypatch.setenv(http_identity.SEC_ENV_VAR, "team-qa@example.org")
    expected_sec = "TrustSearch/1.0 (team-qa@example.org)"

    # Legitimate HTTPS exact and subdomains
    for ok_url in (
        "https://sec.gov/",
        "https://www.sec.gov/Archives/edgar/data/1/a.htm",
        "https://data.sec.gov/submissions/CIK0000000001.json",
    ):
        assert http_identity.is_sec_url(ok_url)
        assert http_identity.user_agent_for_url(ok_url) == expected_sec

    # HTTP, userinfo, trailing dot, lookalikes, and unrelated hosts MUST stay default.
    for blocked_url in (
        "http://www.sec.gov/Archives/edgar/data/1/a.htm",
        "https://user:pw@www.sec.gov/a.htm",
        "https://www.sec.gov./a.htm",
        "https://sec.gov.evil.example/a.htm",
        "https://mysec.gov/a.htm",
        "https://notsec.gov/a.htm",
        "https://evil-sec.gov/a.htm",
        "https://www.rfc-editor.org/rfc/rfc9110.html",
        "https://api.github.com/repos/a/b",
        "https://docs.python.org/3.12/",
    ):
        assert not http_identity.is_sec_url(blocked_url), f"Should reject: {blocked_url}"
        assert http_identity.user_agent_for_url(blocked_url) == http_identity.DEFAULT_USER_AGENT


def test_absent_contact_uses_default_user_agent(monkeypatch):
    monkeypatch.delenv(http_identity.SEC_ENV_VAR, raising=False)
    assert http_identity.user_agent_for_url("https://www.sec.gov/files/company_tickers.json") == http_identity.DEFAULT_USER_AGENT


def test_extract_redirect_recomputes_headers_and_never_forwards_contact(monkeypatch, allow_mock_example):
    monkeypatch.setenv(http_identity.SEC_ENV_VAR, "team-qa@example.org")
    seen: list[tuple[str, str]] = []

    class _FakeResp:
        def __init__(self, status, headers, body, ctype="text/html"):
            self.status = status
            self.headers = headers
            self.content_type = ctype
            self.charset = "utf-8"
            self.content = self
            self._body = body

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def iter_chunked(self, size):
            yield self._body

    class _FakeSession:
        def __init__(self):
            self.cookie_jar = __import__("aiohttp").DummyCookieJar()

        def get(self, url, *, headers, allow_redirects):
            assert allow_redirects is False
            seen.append((str(url), headers["User-Agent"]))
            if "sec.gov" in str(url):
                return _FakeResp(302, {"Location": "https://cdn.other.example/doc.html"}, b"")
            return _FakeResp(200, {}, b"<p>Hello</p>")

    monkeypatch.setattr(extract, "validate_url", lambda u, allow_private=False: URL(u))

    async def _run():
        await extract._follow_redirects_get(
            _FakeSession(),
            URL("https://www.sec.gov/Archives/edgar/test.htm"),
            account=None,
            allow_private=False,
        )

    asyncio.run(_run())
    assert seen == [
        ("https://www.sec.gov/Archives/edgar/test.htm", "TrustSearch/1.0 (team-qa@example.org)"),
        ("https://cdn.other.example/doc.html", extract.USER_AGENT),
    ]


def test_search_and_official_apply_sec_contact_only_to_sec(monkeypatch, allow_mock_example):
    monkeypatch.setenv(http_identity.SEC_ENV_VAR, "team-qa@example.org")
    monkeypatch.delenv("TRUSTSEARCH_USER_AGENT", raising=False)
    monkeypatch.delenv("TRUSTSEARCH_CONTACT", raising=False)

    sec_hdrs = search._request_headers(
        URL("https://www.sec.gov/Archives/edgar/a.htm"),
        URL("https://www.sec.gov"),
        None,
    )
    other_hdrs = search._request_headers(
        URL("https://www.rfc-editor.org/rfc/rfc9110.html"),
        URL("https://www.rfc-editor.org"),
        None,
    )
    assert sec_hdrs["User-Agent"] == "TrustSearch/1.0 (team-qa@example.org)"
    assert other_hdrs["User-Agent"] == http_identity.DEFAULT_USER_AGENT

    seen = []

    class _FakeResp:
        status = 200
        charset = "utf-8"

        def __init__(self):
            self.content = self

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        async def iter_chunked(self, size):
            yield b"{}"

    class _FakeSession:
        def get(self, url, *, headers, allow_redirects):
            assert allow_redirects is False
            seen.append((str(url), headers["User-Agent"]))
            return _FakeResp()

    official._reset_caches()
    asyncio.run(official._fetch_json(
        _FakeSession(), "https://data.sec.gov/submissions/CIK0000000001.json",
        adapter="sec", deadline=9999999999.0, user_agent=http_identity.DEFAULT_USER_AGENT,
    ))
    asyncio.run(official._fetch_json(
        _FakeSession(), "https://www.rfc-editor.org/rfc/rfc9110.json",
        adapter="rfc", deadline=9999999999.0, user_agent=http_identity.DEFAULT_USER_AGENT,
    ))
    assert seen == [
        ("https://data.sec.gov/submissions/CIK0000000001.json", "TrustSearch/1.0 (team-qa@example.org)"),
        ("https://www.rfc-editor.org/rfc/rfc9110.json", http_identity.DEFAULT_USER_AGENT),
    ]
