"""Regression tests for role-aware Tavily hints, coverage-driven complementary search, and evidence verification."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import date

import pytest

import official
import search
import tavily
from test_tavily_discovery import _FakeResp, _FakeSession, clean_state  # noqa: F401


@pytest.fixture
def tav_on(monkeypatch):
    monkeypatch.setenv("TRUSTSEARCH_ENABLE_TAVILY", "1")
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dummy-sprint-test")
    monkeypatch.setenv("TRUSTSEARCH_TAVILY_ADVANCED", "1")
    monkeypatch.setenv("TAVILY_MAX_CREDITS", "20")


@pytest.mark.parametrize("raw_role,expected_hint,forbidden", [
    ("finance procurement private-deal-99", "pricing", "private-deal-99"),
    ("engineering backend secret-cluster-7", "limits", "secret-cluster-7"),
    ("security compliance tenant-abc-123", "isolation", "tenant-abc-123"),
])
def test_tavily_primary_uses_bounded_allowlisted_role_hint_only(tav_on, monkeypatch, raw_role, expected_hint, forbidden):
    sent_queries: list[tuple[str, str]] = []

    async def fake_official(*a, **kw):
        return [], []

    async def fake_download(session, address, account=None):
        return address, f"<h1>Acme {expected_hint}</h1><p>Acme {expected_hint} spec value is 42 units.</p>"

    def dispatch(url, payload, headers):
        sent_queries.append((payload["query"], payload["search_depth"]))
        return _FakeResp(200, {
            "results": [
                {"url": f"https://docs.acme.example/{expected_hint}", "title": f"Acme Platform {expected_hint}", "content": f"Acme platform {expected_hint} details"},
                {"url": "https://acme.example/overview", "title": "Acme Platform Overview", "content": "Acme platform overview"},
            ],
            "usage": {"credits": 2 if payload["search_depth"] == "advanced" else 1},
        })

    monkeypatch.setattr(official, "resolve", fake_official)
    monkeypatch.setattr(search, "download", fake_download)
    monkeypatch.setattr(search, "web_search", lambda *_: pytest.fail("Should not call DDGS"))
    orig_session = search.aiohttp.ClientSession

    class _PatchedSession(_FakeSession):
        def __init__(self, *a, **kw):
            super().__init__(dispatch)

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            pass

    monkeypatch.setattr(search.aiohttp, "ClientSession", _PatchedSession)
    try:
        res = asyncio.run(search.find({
            "contract": "agent-search/1",
            "query": "Acme platform",
            "role": raw_role,
            "freshness": None,
        }))
    finally:
        monkeypatch.setattr(search.aiohttp, "ClientSession", orig_session)

    assert sent_queries == [(f"Acme platform {expected_hint}", "advanced")]
    assert forbidden not in sent_queries[0][0]
    assert raw_role not in sent_queries[0][0]
    assert res["results"][0]["url"] == f"https://docs.acme.example/{expected_hint}"
    assert tavily.credits_used() == 2


def test_tavily_role_hint_falls_back_to_original_query_as_basic(tav_on, monkeypatch):
    sent: list[tuple[str, str]] = []

    def dispatch(url, payload, headers):
        sent.append((payload["query"], payload["search_depth"]))
        if payload["query"].endswith("isolation"):
            # Unrelated result with zero role terms triggers original-query fallback.
            return _FakeResp(200, {
                "results": [{"url": "https://unrelated.example/a", "title": "Gardening 2025", "content": "Tulips 2025."}],
                "usage": {"credits": 2},
            })
        return _FakeResp(200, {
            "results": [
                {"url": "https://docs.cobalt.example/security", "title": "Cobalt Storage Security", "content": "Cobalt storage encryption and tenant isolation."},
                {"url": "https://cobalt.example/docs", "title": "Cobalt Storage Docs", "content": "Cobalt storage architecture."},
            ],
            "usage": {"credits": 1},
        })

    monkeypatch.setattr(search, "web_search", lambda *_: pytest.fail("Should not call DDGS"))
    leads = asyncio.run(search.discover_public(
        "Cobalt storage", "security isolation", session=_FakeSession(dispatch),
        deadline=time.monotonic() + 7.0, prefer_advanced=True,
    ))
    assert sent == [("Cobalt storage isolation", "advanced"), ("Cobalt storage", "basic")]
    assert tavily.credits_used() == 3
    assert any("docs.cobalt.example/security" in c.url for c in leads)


def test_coverage_driven_complementary_search_recovers_second_entity_and_preserves_order(tav_on, monkeypatch):
    sent: list[tuple[str, str]] = []

    def dispatch(url, payload, headers):
        q = payload["query"]
        sent.append((q, payload["search_depth"]))
        if "and" in q.lower():
            # Primary matches 2+ tokens (Clara Vance) so old 2-token rule stopped early.
            return _FakeResp(200, {
                "results": [
                    {"url": "https://archive.example/clara-1", "title": "Clara Vance Awards", "content": "Clara Vance won Meridian Medal."},
                    {"url": "https://archive.example/clara-2", "title": "Clara Vance Bio", "content": "Clara Vance biography."},
                ],
                "usage": {"credits": 2},
            })
        assert "jonas patel" in q.lower()
        return _FakeResp(200, {
            "results": [
                {"url": "https://archive.example/clara-1", "title": "Clara Vance Awards", "content": "Clara Vance won Meridian Medal."},
                {"url": "https://archive.example/jonas-1", "title": "Jonas Patel Awards", "content": "Jonas Patel won Kepler Fellowship."},
            ],
            "usage": {"credits": 1},
        })

    monkeypatch.setattr(search, "web_search", lambda *_: pytest.fail("Should not call DDGS"))
    leads = asyncio.run(search.discover_public(
        "Compare the awards won by Clara Vance and Jonas Patel", "",
        session=_FakeSession(dispatch), deadline=time.monotonic() + 7.0, prefer_advanced=True,
    ))
    assert len(sent) == 2
    assert sent[0][1] == "advanced" and sent[1][1] == "basic"
    assert tavily.credits_used() == 3
    urls = [c.url for c in leads]
    assert urls[0] == "https://archive.example/clara-1"  # baseline order preserved + deduped
    assert "https://archive.example/jonas-1" in urls
    assert len(urls) == len(set(urls))


def test_role_evidence_beats_title_spam_and_bare_year():
    today = date(2026, 12, 27)
    topic = search.Topic("HeliosDB cloud")
    role, _ = search.interests("finance")

    spam_cand = search.Candidate("https://spam.example/pricing", "HeliosDB Cloud Pricing 2025", "HeliosDB pricing 2025.")
    spam_page = search.Page(
        "HeliosDB Cloud Pricing 2025",
        [search.Passage("HeliosDB cloud launched in 2025 for fast queries.", "Overview")],
        today, False,
    )
    doc_cand = search.Candidate("https://docs.heliosdb.example/billing", "HeliosDB Cloud Documentation", "Billing tiers.")
    doc_page = search.Page(
        "HeliosDB Cloud Documentation",
        [search.Passage("HeliosDB cloud standard pricing charges $0.12 per GB-month.", "Billing")],
        today, False,
    )
    s_spam, h_spam = search.rank(spam_cand, spam_page, topic, role, today, None, role_discovery=True, query="HeliosDB cloud")
    s_doc, h_doc = search.rank(doc_cand, doc_page, topic, role, today, None, role_discovery=True, query="HeliosDB cloud")
    assert s_doc > s_spam
    assert "$0.12 per GB-month" in h_doc["why"]
    assert set(h_doc.keys()) == {"url", "title", "date", "trust", "why"}


def test_legal_citation_keeps_decisive_holding_sentence():
    today = date(2026, 12, 27)
    query = "In Northgate Corp. v. State of Alden, 412 U.S. 55, what is the holding on warrantless inspection?"
    topic = search.Topic(query)
    cand = search.Candidate("https://opinions.gov/northgate-412-55", "Northgate Corp. v. State of Alden, 412 U.S. 55")
    page = search.Page(
        "Northgate Corp. v. State of Alden, 412 U.S. 55",
        [search.Passage("We hold that warrantless inspection of sealed commercial records violates the Fourth Amendment.", "Holding")],
        today, False,
    )
    _, hit = search.rank(cand, page, topic, set(), today, None, query=query)
    assert "violates the Fourth Amendment" in hit["why"]
    assert "Title or URL match only" not in hit["why"]


def test_order_results_promotes_uncovered_second_entity_into_top3():
    query = "Compare awards of Clara Vance and Jonas Patel"
    topic = search.Topic(query)
    p_c = search.Page("Clara Vance", [search.Passage("Clara Vance won Meridian.", "")], None, False)
    p_j = search.Page("Jonas Patel", [search.Passage("Jonas Patel won Kepler.", "")], None, False)
    ranked = [
        (10.0, {"url": "https://a.example/c1", "title": "Clara Vance", "date": None, "trust": 0.6, "why": "“Clara Vance won Meridian.”"}, p_c),
        (9.5, {"url": "https://a.example/c2", "title": "Clara Vance Profile", "date": None, "trust": 0.6, "why": "“Clara Vance won Meridian.”"}, p_c),
        (9.0, {"url": "https://a.example/c3", "title": "Clara Vance Note", "date": None, "trust": 0.6, "why": "“Clara Vance won Meridian.”"}, p_c),
        (8.0, {"url": "https://a.example/j1", "title": "Jonas Patel", "date": None, "trust": 0.6, "why": "“Jonas Patel won Kepler.”"}, p_j),
    ]
    out = search.order_results(query, topic, ranked)
    assert [r["url"] for r in out[:3]] == [
        "https://a.example/c1",
        "https://a.example/j1",
        "https://a.example/c2",
    ]


def test_source_url_and_account_never_receive_tavily_or_role_hint(tav_on, monkeypatch):
    async def fake_download(session, address, account=None):
        if "priv.example/search" in address:
            return address, json.dumps([{"url": "https://priv.example/doc"}])
        return address, "<p>Private policy allows 7 days.</p>"

    monkeypatch.setattr(search, "download", fake_download)
    monkeypatch.setattr(tavily, "search", lambda *a, **k: pytest.fail("Must never call Tavily with source/account"))
    res = asyncio.run(search.find({
        "contract": "agent-search/1",
        "query": "Private policy days",
        "role": "finance secret-role",
        "freshness": None,
        "source": {"search_url": "https://priv.example/search"},
        "account": {"username": "u", "password": "pw", "login_url": "https://priv.example/login", "cookie": "sid=1"},
    }))
    assert res["results"][0]["url"] == "https://priv.example/doc"
    assert tavily.credits_used() == 0


def test_role_hint_not_appended_past_tavily_400_char_limit(tav_on, monkeypatch):
    long_query = "QuartzGrid " + " ".join(f"spec{i}" for i in range(60))
    assert 393 <= len(long_query) <= 400 or len(long_query) + len(" pricing") > 400
    long_query = (long_query + "x" * 400)[:397]
    sent: list[str] = []

    def dispatch(url, payload, headers):
        sent.append(payload["query"])
        return _FakeResp(200, {
            "results": [
                {"url": "https://docs.quartzgrid.example/pricing", "title": long_query[:80], "content": "pricing " + long_query},
                {"url": "https://quartzgrid.example/overview", "title": long_query[:80], "content": long_query},
            ],
            "usage": {"credits": 2},
        })

    monkeypatch.setattr(search, "web_search", lambda *_: pytest.fail("Should not call DDGS"))
    asyncio.run(search.discover_public(
        long_query, "pricing billing", session=_FakeSession(dispatch),
        deadline=time.monotonic() + 7.0, prefer_advanced=True,
    ))
    assert sent == [long_query]
    assert len(sent[0]) == 397


def test_explicit_account_null_blocks_tavily_transmission(tav_on, monkeypatch):
    seen_ddgs = []

    async def fake_official(*a, **kw):
        return [], []

    async def fake_download(session, address, account=None):
        return address, "<p>Public doc value 10.</p>"

    monkeypatch.setattr(official, "resolve", fake_official)
    monkeypatch.setattr(search, "download", fake_download)
    monkeypatch.setattr(search, "web_search", lambda q: (seen_ddgs.append(q), [{"url": "https://pub.example/doc"}])[1])
    monkeypatch.setattr(tavily, "search", lambda *a, **k: pytest.fail("Explicit account=null must not transmit to Tavily"))
    asyncio.run(search.find({
        "contract": "agent-search/1",
        "query": "Public doc value",
        "role": None,
        "freshness": None,
        "account": None,
    }))
    assert seen_ddgs
    assert tavily.credits_used() == 0


def test_multi_entity_promotion_rejects_unverified_body_pages():
    query = "Compare awards of Clara Vance and Jonas Patel"
    topic = search.Topic(query)
    # Jonas page has page=None (unverified listing only) even without generic marker text.
    ranked = [
        (10.0, {"url": "https://a.example/c1", "title": "Clara Vance", "date": None, "trust": 0.6, "why": "“Clara Vance won Meridian.”"}, search.Page("Clara Vance", [search.Passage("Clara Vance won Meridian.", "")], None, False)),
        (9.5, {"url": "https://a.example/c2", "title": "Clara Vance Profile", "date": None, "trust": 0.6, "why": "“Clara Vance won Meridian.”"}, search.Page("Clara Vance Profile", [search.Passage("Clara Vance won Meridian.", "")], None, False)),
        (9.0, {"url": "https://a.example/c3", "title": "Clara Vance Note", "date": None, "trust": 0.6, "why": "“Clara Vance won Meridian.”"}, search.Page("Clara Vance Note", [search.Passage("Clara Vance won Meridian.", "")], None, False)),
        (8.0, {"url": "https://evil.example/j1", "title": "Jonas Patel", "date": None, "trust": 0.4, "why": "“Jonas Patel stub.”"}, None),
        (7.9, {"url": "https://empty.example/j2", "title": "Jonas Patel Empty", "date": None, "trust": 0.4, "why": "“Jonas Patel empty.”"}, search.Page("Jonas Patel Empty", [], None, False)),
    ]
    out = search.order_results(query, topic, ranked)
    assert [r["url"] for r in out[:3]] == [
        "https://a.example/c1",
        "https://a.example/c2",
        "https://a.example/c3",
    ]


def test_host_match_rejects_deceptive_subdomains_and_generic_labels():
    from yarl import URL

    topic = search.Topic("Stripe platform pricing")
    assert search.host_match(URL("https://docs.stripe.com/payments"), topic) is True
    assert search.host_match(URL("https://stripe.evil-phish.example/pricing"), topic) is False
    assert search.host_match(URL("https://pricing.attacker.example/stripe"), topic) is False
    assert search.host_match(URL("https://platform.example/docs"), topic) is False
    assert search.host_match(URL("https://www.bbc.co.uk/news"), search.Topic("BBC world news")) is True
    assert search.host_match(URL("https://bbc.fake.co.uk/news"), search.Topic("BBC world news")) is False
