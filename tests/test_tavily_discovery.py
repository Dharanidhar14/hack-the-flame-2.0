"""Original offline regression tests for optional Tavily discovery, credit caps, privacy, RRF, and fallthrough."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import date

import aiohttp
import pytest
from yarl import URL

import diagnostics
import official
import search
import server
import tavily
import httpx


@pytest.fixture(autouse=True)
def clean_state(monkeypatch):
    monkeypatch.delenv("TRUSTSEARCH_ENABLE_TAVILY", raising=False)
    monkeypatch.delenv("TAVILY_API_KEY", raising=False)
    monkeypatch.delenv("TAVILY_MAX_CREDITS", raising=False)
    tavily._reset_state()
    official._reset_caches()
    search._reset_search_state()
    yield
    tavily._reset_state()
    official._reset_caches()
    search._reset_search_state()


class _FakeResp:
    def __init__(self, status: int, payload, charset: str = "utf-8"):
        self.status = status
        self.charset = charset
        self.content = self
        self._body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        pass

    async def iter_chunked(self, size: int):
        yield self._body


class _FakeSession:
    def __init__(self, handler):
        self._handler = handler
        self.calls: list[dict] = []

    def post(self, url, *, json=None, headers=None, allow_redirects=True):
        assert allow_redirects is False
        self.calls.append({"url": str(url), "json": json, "headers": dict(headers or {})})
        return self._handler(str(url), json, headers or {})

    def get(self, url, *, headers=None, allow_redirects=True):
        assert allow_redirects is False
        self.calls.append({"url": str(url), "method": "GET", "headers": dict(headers or {})})
        return self._handler(str(url), None, headers or {})


def test_disabled_by_default_and_missing_key(monkeypatch):
    session = _FakeSession(lambda *a: pytest.fail("Must not call Tavily"))
    assert tavily.is_enabled() is False
    resp = asyncio.run(tavily.search(session, "Example query", deadline=time.monotonic() + 5, user_agent="TS/1", as_date_fn=search.as_date))
    assert resp.reason == "disabled" and resp.rows == [] and session.calls == []

    # Enable flag alone without API key still stays disabled.
    monkeypatch.setenv("TRUSTSEARCH_ENABLE_TAVILY", "1")
    assert tavily.is_enabled() is False
    resp2 = asyncio.run(tavily.search(session, "Example query", deadline=time.monotonic() + 5, user_agent="TS/1", as_date_fn=search.as_date))
    assert resp2.reason == "disabled" and session.calls == []

    # Key alone without explicit enablement flag also stays disabled.
    monkeypatch.delenv("TRUSTSEARCH_ENABLE_TAVILY")
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-test-dummy-placeholder")
    assert tavily.is_enabled() is False


def test_exact_request_payload_auth_header_and_no_key_leak(monkeypatch):
    monkeypatch.setenv("TRUSTSEARCH_ENABLE_TAVILY", "true")
    secret = "tvly-never-leak-this-dummy-value"
    monkeypatch.setenv("TAVILY_API_KEY", secret)
    monkeypatch.setenv("TAVILY_MAX_CREDITS", "5")

    body = {
        "results": [
            {
                "title": "Marigold Protocol Spec",
                "url": "https://docs.marigold.example/spec",
                "content": "Marigold max frame size is 16384 bytes.",
                "published_date": "Tue, 11 Mar 2025 17:00:00 GMT",
            },
            {"title": "Bad entry"},  # missing url -> skipped
            "not-a-dict",
        ],
        "usage": {"credits": 1},
    }
    session = _FakeSession(lambda *a: _FakeResp(200, body))
    resp = asyncio.run(tavily.search(session, "Marigold protocol frame size", deadline=time.monotonic() + 5, user_agent="TS/1", as_date_fn=search.as_date))

    assert resp.reason == "ok" and resp.credits == 1
    assert tavily.credits_used() == 1 and tavily.credits_remaining() == 4
    assert len(resp.rows) == 1
    assert resp.rows[0]["url"] == "https://docs.marigold.example/spec"
    assert resp.rows[0]["date"] == date(2025, 3, 11)

    sent = session.calls[0]
    assert sent["url"] == tavily.TAVILY_SEARCH_URL
    assert sent["headers"]["Authorization"] == f"Bearer {secret}"
    assert sent["json"] == {
        "query": "Marigold protocol frame size",
        "search_depth": "basic",
        "max_results": 8,
        "include_answer": False,
        "include_raw_content": False,
        "auto_parameters": False,
        "include_usage": True,
    }
    assert secret not in str(resp)
    assert secret not in json.dumps(sent["json"])


def test_invalid_response_and_credit_quota_and_errors(monkeypatch):
    monkeypatch.setenv("TRUSTSEARCH_ENABLE_TAVILY", "1")
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dummy-quota-test")
    monkeypatch.setenv("TAVILY_MAX_CREDITS", "1")

    # Malformed payload consumes the 1 reserved credit safely and returns transport_error.
    s_bad = _FakeSession(lambda *a: _FakeResp(200, {"not_results": "oops"}))
    r_bad = asyncio.run(tavily.search(s_bad, "Orchid spec", deadline=time.monotonic() + 5, user_agent="TS/1", as_date_fn=search.as_date))
    assert r_bad.reason == "transport_error"
    assert tavily.credits_used() == 1

    # Next request must be blocked locally by quota cap without calling network.
    s_never = _FakeSession(lambda *a: pytest.fail("Should respect TAVILY_MAX_CREDITS"))
    r_cap = asyncio.run(tavily.search(s_never, "Orchid spec 2", deadline=time.monotonic() + 5, user_agent="TS/1", as_date_fn=search.as_date))
    assert r_cap.reason == "quota_exceeded" and s_never.calls == []

    # HTTP 429 refunds reserved credit and trips cooldown.
    tavily._reset_state()
    monkeypatch.setenv("TAVILY_MAX_CREDITS", "5")
    s_429 = _FakeSession(lambda *a: _FakeResp(429, {"error": "rate limit"}))
    r_429 = asyncio.run(tavily.search(s_429, "Orchid spec 3", deadline=time.monotonic() + 5, user_agent="TS/1", as_date_fn=search.as_date))
    assert r_429.reason == "rate_limited" and tavily.credits_used() == 0
    assert tavily._cooldown_reason() == "rate_limited"

    # HTTP 403 refunds credit, trips cooldown, never retries.
    tavily._reset_state()
    s_403 = _FakeSession(lambda *a: _FakeResp(403, {"error": "forbidden"}))
    r_403 = asyncio.run(tavily.search(s_403, "Orchid spec 4", deadline=time.monotonic() + 5, user_agent="TS/1", as_date_fn=search.as_date))
    assert r_403.reason == "access_denied" and tavily.credits_used() == 0 and len(s_403.calls) == 1

    # HTTP 432 refunds credit and marks quota_exceeded.
    tavily._reset_state()
    s_432 = _FakeSession(lambda *a: _FakeResp(432, {"error": "plan limit"}))
    r_432 = asyncio.run(tavily.search(s_432, "Orchid spec 5", deadline=time.monotonic() + 5, user_agent="TS/1", as_date_fn=search.as_date))
    assert r_432.reason == "quota_exceeded" and tavily.credits_used() == 0

    # HTTP 500 is uncertain; keep the reserved credit counted conservatively.
    tavily._reset_state()
    s_500 = _FakeSession(lambda *a: _FakeResp(500, {"error": "server error"}))
    r_500 = asyncio.run(tavily.search(s_500, "Orchid spec 5b", deadline=time.monotonic() + 5, user_agent="TS/1", as_date_fn=search.as_date))
    assert r_500.reason == "transport_error" and r_500.credits == 1 and tavily.credits_used() == 1

    # Timeout after sending request is uncertain; count reserved credit conservatively.
    tavily._reset_state()

    class _SlowResp:
        async def __aenter__(self):
            await asyncio.sleep(1.5)
            return self

        async def __aexit__(self, *args):
            pass

    s_slow = _FakeSession(lambda *a: _SlowResp())
    r_to = asyncio.run(tavily.search(s_slow, "Orchid spec 6", deadline=time.monotonic() + 0.6, user_agent="TS/1", as_date_fn=search.as_date))
    assert r_to.reason == "timeout" and r_to.credits == 1 and tavily.credits_used() == 1

    # Malformed TAVILY_MAX_CREDITS fails closed to 0.
    monkeypatch.setenv("TAVILY_MAX_CREDITS", "invalid")
    assert tavily.credits_remaining() == 0


def test_privacy_guards_block_private_queries_and_search_url(monkeypatch):
    monkeypatch.setenv("TRUSTSEARCH_ENABLE_TAVILY", "1")
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dummy-privacy-key")

    s_never = _FakeSession(lambda *a: pytest.fail("Must not leak private query to Tavily"))
    for private_q in (
        "fetch https://user:pass@internal.example/doc",
        "debug https://docs.example/page?token=abc123",
        "Authorization Bearer eyJhbGciOiJIUzI1NiJ9.payload",
    ):
        resp = asyncio.run(tavily.search(s_never, private_q, deadline=time.monotonic() + 5, user_agent="TS/1", as_date_fn=search.as_date))
        assert resp.reason == "privacy_skip" and s_never.calls == []

    # Supplied search_url completely bypasses Tavily and official resolver.
    async def fake_download(session, address, account=None):
        if address.startswith("https://priv.example/search"):
            return address, json.dumps([{"url": "https://priv.example/doc"}])
        return address, "<p>Internal Willow policy allows 4 days.</p>"

    monkeypatch.setattr(search, "download", fake_download)
    monkeypatch.setattr(tavily, "search", lambda *a, **k: pytest.fail("Must not call Tavily with search_url"))
    res = asyncio.run(search.find({
        "contract": "agent-search/1",
        "query": "Willow policy days",
        "role": "private-team-secret",
        "freshness": None,
        "source": {"search_url": "https://priv.example/search"},
        "account": {"username": "u", "password": "pw", "login_url": "https://priv.example/login", "cookie": "sid=xyz"},
    }))
    assert res["results"][0]["url"] == "https://priv.example/doc"


def test_tavily_falls_back_to_ddgs_and_fuses_with_weighted_rrf(monkeypatch):
    monkeypatch.setenv("TRUSTSEARCH_ENABLE_TAVILY", "1")
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dummy-fallback-key")

    ddgs_calls = []

    def fake_ddgs(q):
        ddgs_calls.append(q)
        return [
            {"url": "https://docs.larch.example/guide", "title": "Larch Protocol Guide"},
            {"url": "https://blog.example/larch", "title": "Larch Protocol Overview"},
        ]

    async def fail_tavily(*args, **kwargs):
        return tavily.TavilyResponse(reason="rate_limited", status=429)

    monkeypatch.setattr(tavily, "search", fail_tavily)
    monkeypatch.setattr(search, "web_search", fake_ddgs)

    session = _FakeSession(lambda *a: _FakeResp(500, {}))
    leads = asyncio.run(search.discover_public("Larch protocol guide", "", deadline=time.monotonic() + 6, session=session))
    assert ddgs_calls
    assert leads[0].url == "https://docs.larch.example/guide"

    # Weighted RRF ranks shared high-consensus canonical URL first (stripping utm_*).
    fused = search.rrf_fuse([
        (search.RRF_WEIGHTS["official"], [
            search.Candidate("https://docs.larch.example/spec?v=2&utm_source=x", "Spec v2", "Official spec.", date(2025, 1, 2)),
        ]),
        (search.RRF_WEIGHTS["tavily"], [
            search.Candidate("https://blog.example/post", "Blog"),
            search.Candidate("https://docs.larch.example/spec?v=2#top", "Spec v2", "Longer summary from tavily."),
        ]),
    ])
    assert fused[0].url.startswith("https://docs.larch.example/spec?v=2")
    assert fused[0].published == date(2025, 1, 2)
    assert "Longer summary" in fused[0].summary


def test_official_resolver_does_not_stop_early_when_page_lacks_evidence(monkeypatch):
    called_discovery = []

    async def fake_official(session, query, **kwargs):
        return [search.Candidate("https://official.example/stub", "Stub page", "No answer here")], ["rfc"]

    async def fake_discover(query, hint, *, deadline=None, session=None, official_leads=None, official_sources=0):
        called_discovery.append((query, len(official_leads or ())))
        return list(official_leads or []) + [search.Candidate("https://verified.example/full", "Full spec")]

    async def fake_download(session, address, account=None):
        if "stub" in address:
            # Lacks relevant supporting evidence for the query!
            return address, "<h1>Unrelated portal</h1><p>Welcome home.</p>"
        return address, "<h1>RFC 9999</h1><p>RFC 9999 window limit is 4096 octets.</p>"

    monkeypatch.setattr(official, "resolve", fake_official)
    monkeypatch.setattr(search, "discover_public", fake_discover)
    monkeypatch.setattr(search, "download", fake_download)

    res = asyncio.run(search.find({
        "contract": "agent-search/1",
        "query": "RFC 9999 window limit octets",
        "role": None,
        "freshness": None,
    }))
    assert called_discovery, "Must fall through to discovery when official page lacks supporting evidence"
    assert res["results"][0]["url"] == "https://verified.example/full"
    assert "4096 octets" in res["results"][0]["why"]


def test_snippet_never_becomes_evidence_and_table_excerpt_keeps_heading():
    today = date(2026, 12, 26)
    topic = search.Topic("Banyan tariff 2025")
    cand = search.Candidate("https://docs.banyan.example/rates", "Banyan tariff 2025", "Banyan tariff is 999 dollars.")
    page = search.Page(
        "Banyan tariff 2025",
        [search.Passage("Region North | 42 | 38", "Annual tariff schedule", "Region | 2025 | 2024")],
        today,
        False,
    )
    _, hit = search.rank(cand, page, topic, set(), today, None, query="Banyan tariff 2025")
    assert "999" not in hit["why"]
    assert "Annual tariff schedule" in hit["why"]
    assert "42" in hit["why"]
    assert len(hit["why"]) <= 300


def test_diagnostics_records_tavily_credits_without_key_leak(monkeypatch, tmp_path):
    run = "c" * 32
    secret = "tvly-top-secret-never-trace"
    monkeypatch.setenv("TRUSTSEARCH_TRACE", run)
    monkeypatch.setenv("TRUSTSEARCH_ENABLE_TAVILY", "1")
    monkeypatch.setenv("TAVILY_API_KEY", secret)
    monkeypatch.setattr(diagnostics.tempfile, "gettempdir", lambda: str(tmp_path))

    traced = server.FastAPI()
    traced.router.route_class = diagnostics.TraceRoute
    traced.post("/find")(server.find_sources)

    async def fake_find(req):
        diagnostics.search_outcome(
            reason="ok",
            tavily_attempted=1,
            tavily_credits=1,
            tavily_reason="ok",
            rrf_used=True,
        )
        return {"results": []}

    monkeypatch.setattr(server, "find", fake_find)

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=traced), base_url="http://127.0.0.1:8787") as client:
            r = await client.post("/find", json={"contract": "agent-search/1", "query": "public demo", "role": None, "freshness": None})
            assert r.status_code == 200

    asyncio.run(exercise())
    raw = (tmp_path / f"trustsearch-{run}.jsonl").read_text(encoding="utf-8")
    assert secret not in raw
    rec = json.loads(raw.strip())
    assert rec["tavily_attempted"] == 1
    assert rec["tavily_credits"] == 1
    assert rec["tavily_reason"] == "ok"
    assert rec["rrf_used"] is True
