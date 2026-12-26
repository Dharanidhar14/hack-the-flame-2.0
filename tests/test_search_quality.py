"""Original offline regression tests for search-quality: primary authority, role pairs, multi-doc, multi-hop, diversification."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import date

import pytest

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
    official._reset_caches()
    tavily._reset_state()
    search._reset_search_state()
    yield
    official._reset_caches()
    tavily._reset_state()
    search._reset_search_state()


def test_primary_document_beats_newer_derivative_summary():
    today = date(2026, 12, 26)
    query = "Alder Sync rate limit specification"
    topic = search.Topic(query)

    primary = search.Candidate("https://docs.alder.example/reference/rate-limits", "Alder Sync Rate Limit Specification")
    primary_page = search.Page(
        "Alder Sync Rate Limit Specification",
        [search.Passage("Alder Sync enforces a rate limit of 120 requests per minute.", "Limits")],
        date(2025, 2, 1),
        False,
    )

    blog = search.Candidate("https://news.example/blog/alder-sync-summary", "Alder Sync Rate Limit Explained Summary")
    blog_page = search.Page(
        "Alder Sync Rate Limit Explained Summary",
        [search.Passage("Alder Sync enforces a rate limit of 120 requests per minute.", "Summary")],
        today,
        False,
    )

    wiki = search.Candidate("https://stackoverflow.com/questions/999/alder-sync-rate-limit", "Alder Sync rate limit")
    wiki_page = search.Page(
        "Alder Sync rate limit",
        [search.Passage("Alder Sync enforces a rate limit of 120 requests per minute.", "Answer")],
        today,
        False,
    )

    assert search.priority(primary, topic, set(), query) > search.priority(blog, topic, set(), query)
    assert search.priority(primary, topic, set(), query) > search.priority(wiki, topic, set(), query)

    ranked = []
    for cand, pg in ((blog, blog_page), (wiki, wiki_page), (primary, primary_page)):
        res = search.rank(cand, pg, topic, set(), today, None, query=query)
        assert res is not None
        ranked.append((*res, pg))

    ordered = search.order_results(query, topic, ranked)
    assert ordered[0]["url"] == primary.url


@pytest.mark.parametrize("role,expected_path,fact", [
    ("finance", "/pricing", "costs $45 per seat"),
    ("engineering", "/limits", "CPU quota is 4 cores"),
])
def test_role_pairs_prefer_authoritative_primary_over_derivative_summary(role, expected_path, fact):
    today = date(2026, 12, 26)
    query = "Bramble Workspace"
    topic = search.Topic(query)
    role_terms, _ = search.interests(role)

    official_cand = search.Candidate(f"https://docs.bramble.example{expected_path}", "Bramble Workspace Documentation")
    official_page = search.Page(
        "Bramble Workspace Documentation",
        [search.Passage(f"Bramble Workspace pricing and billing {fact} with API memory limits.", "Details")],
        date(2025, 6, 1),
        False,
    )

    blog_cand = search.Candidate("https://techblog.example/blog/bramble-workspace-pricing-limits", "Bramble Workspace Pricing and API Limits Summary")
    blog_page = search.Page(
        "Bramble Workspace Pricing and API Limits Summary",
        [search.Passage("Bramble Workspace overview for teams evaluating tools.", "Summary")],
        today,
        False,
    )

    r_off = search.rank(official_cand, official_page, topic, role_terms, today, None, role_discovery=True, query=query)
    r_blog = search.rank(blog_cand, blog_page, topic, role_terms, today, None, role_discovery=True, query=query)
    assert r_off is not None and r_blog is not None
    assert r_off[0] > r_blog[0]
    assert fact in r_off[1]["why"]


def test_extract_aspects_handles_doc_ids_entities_and_multihop_clauses():
    # Multiple explicit document IDs.
    doc_aspects = search.extract_aspects("Compare RFC 8999 and RFC 9001 transport headers")
    doc_ids = set().union(*(a.doc_ids for a in doc_aspects))
    assert "rfc8999" in doc_ids and "rfc9001" in doc_ids

    # Multiple distinct entities.
    ent_aspects = search.extract_aspects("Compare Widgetex 2024 Form 10-K Globex 2024 Form 10-K revenue")
    assert len(ent_aspects) >= 2
    joined_labels = " ".join(a.label.lower() for a in ent_aspects)
    assert "widgetex" in joined_labels and "globex" in joined_labels

    # Natural-language multi-hop clauses.
    hop_aspects = search.extract_aspects("Find the founder of Project Cedar then identify the budget limit of Meridian Transit")
    assert len(hop_aspects) == 2
    assert "cedar" in hop_aspects[0].terms
    assert "meridian" in hop_aspects[1].terms

    # Single-aspect query produces zero unnecessary splits.
    assert search.extract_aspects("Orchid export quota") == []


def test_official_sec_resolves_two_companies_for_comparison():
    class _Resp:
        def __init__(self, status, data):
            self.status = status
            self.charset = "utf-8"
            self.content = self
            self._b = json.dumps(data).encode()

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            pass

        async def iter_chunked(self, size):
            yield self._b

    class _Session:
        def __init__(self, routes):
            self.routes = routes

        def get(self, url, *, headers, allow_redirects):
            assert not allow_redirects and "Cookie" not in headers
            return self.routes[str(url)]

    tickers = {
        "0": {"cik_str": 1111111, "ticker": "WGTX", "title": "Widgetex Systems Inc."},
        "1": {"cik_str": 2222222, "ticker": "GLBX", "title": "Globex Industries Corp."},
    }
    sub1 = {"name": "Widgetex Systems Inc.", "filings": {"recent": {
        "form": ["10-K"], "accessionNumber": ["0001111111-24-000001"],
        "filingDate": ["2024-08-01"], "reportDate": ["2024-06-30"], "primaryDocument": ["wgtx.htm"],
    }}}
    sub2 = {"name": "Globex Industries Corp.", "filings": {"recent": {
        "form": ["10-K"], "accessionNumber": ["0002222222-24-000002"],
        "filingDate": ["2024-08-15"], "reportDate": ["2024-06-30"], "primaryDocument": ["glbx.htm"],
    }}}
    session = _Session({
        official.SEC_TICKERS_URL: _Resp(200, tickers),
        official.SEC_SUBMISSIONS_TMPL.format(cik10="0001111111"): _Resp(200, sub1),
        official.SEC_SUBMISSIONS_TMPL.format(cik10="0002222222"): _Resp(200, sub2),
    })

    leads, used = asyncio.run(official.resolve(
        session,
        "Compare Widgetex FY2024 Form 10-K and Globex FY2024 Form 10-K revenue",
        deadline=time.monotonic() + 5.0,
        user_agent="TrustSearch/1.0 (+agent-search/1)",
        as_date_fn=search.as_date,
        candidate_cls=search.Candidate,
    ))
    assert used == ["sec"]
    assert len(leads) == 2
    urls = {c.url for c in leads}
    assert any("wgtx.htm" in u for u in urls) and any("glbx.htm" in u for u in urls)


def test_official_partial_coverage_continues_discovery_for_second_aspect(monkeypatch):
    """If official.resolve returns only page A on an A-and-B query, /find must NOT stop early."""
    pages = {
        "https://www.rfc-editor.org/rfc/rfc9101.html": "<h1>RFC 9101</h1><p>RFC 9101 frame limit is 16384 octets.</p>",
        "https://docs.harbor.example/storage": "<h1>Harbor Cloud Storage</h1><p>Harbor Cloud storage cap is 250 GB.</p>",
    }
    search_calls = []

    async def fake_official(session, query, **kwargs):
        return [search.Candidate("https://www.rfc-editor.org/rfc/rfc9101.html", "RFC 9101: Framing")], ["rfc"]

    def fake_web_search(q):
        search_calls.append(q)
        if "harbor" in q.lower():
            return [{"url": "https://docs.harbor.example/storage", "title": "Harbor Cloud Storage Cap"}]
        return [{"url": "https://www.rfc-editor.org/rfc/rfc9101.html", "title": "RFC 9101: Framing"}]

    async def fake_download(session, address, account=None):
        return address, pages[address]

    monkeypatch.setattr(official, "resolve", fake_official)
    monkeypatch.setattr(search, "web_search", fake_web_search)
    monkeypatch.setattr(search, "download", fake_download)

    res = asyncio.run(search.find({
        "contract": "agent-search/1",
        "query": "RFC 9101 frame limit and Harbor Cloud storage cap",
        "role": None,
        "freshness": None,
    }))
    assert search_calls, "Must run follow-up discovery for uncovered Harbor Cloud aspect"
    top_urls = [hit["url"] for hit in res["results"][:3]]
    assert "https://www.rfc-editor.org/rfc/rfc9101.html" in top_urls
    assert "https://docs.harbor.example/storage" in top_urls


def test_followup_searches_capped_at_two_and_preserve_tavily_credits(monkeypatch):
    monkeypatch.setenv("TRUSTSEARCH_ENABLE_TAVILY", "1")
    monkeypatch.setenv("TAVILY_API_KEY", "tvly-dummy-cap-test")
    monkeypatch.setenv("TAVILY_MAX_CREDITS", "10")
    tav_calls = []

    async def fake_tavily(session, query, **kwargs):
        tav_calls.append(query)
        tavily._reserve_credit()
        return tavily.TavilyResponse(
            rows=[{"url": "https://docs.alpha.example/spec", "title": "RFC 8100", "body": "Only covers RFC 8100."}],
            reason="ok",
            credits=1,
            status=200,
        )

    monkeypatch.setattr(tavily, "search", fake_tavily)
    monkeypatch.setattr(search, "web_search", lambda q: [])

    class _DummySession:
        pass

    leads = asyncio.run(search.discover_public(
        "Compare RFC 8100 and RFC 8200 and RFC 8300 and RFC 8400",
        "",
        deadline=time.monotonic() + 8.0,
        session=_DummySession(),
    ))
    # 1 initial Tavily query + AT MOST 2 follow-up queries = max 3 Tavily calls total.
    assert len(tav_calls) <= 3
    assert tavily.credits_used() == len(tav_calls)
    assert any("rfc8100" in c.url for c in leads) or leads


def test_order_results_diversifies_top_three_by_aspect_coverage():
    query = "Compare RFC 9101 frame limit and RFC 9202 retry timer"
    topic = search.Topic(query)
    aspects = search.extract_aspects(query)

    # Three redundant high-score pages about RFC 9101 + one competitive page about RFC 9202.
    def make_entry(url, title, body, sc):
        cand = search.Candidate(url, title)
        pg = search.Page(title, [search.Passage(body, "Spec")], date(2025, 1, 1), False)
        return sc, {"url": url, "title": title, "date": "2025-01-01", "trust": 0.8, "why": body}, pg, cand

    raw = [
        make_entry("https://rfc-editor.org/rfc/rfc9101.html", "RFC 9101", "RFC 9101 frame limit is 16 KB.", 9.5),
        make_entry("https://mirror1.example/rfc9101", "RFC 9101 copy", "RFC 9101 frame limit is 16 KB.", 9.0),
        make_entry("https://mirror2.example/rfc9101", "RFC 9101 notes", "RFC 9101 frame limit is 16 KB.", 8.8),
        make_entry("https://rfc-editor.org/rfc/rfc9202.html", "RFC 9202", "RFC 9202 retry timer is 30 seconds.", 7.2),
    ]
    ranked = [(sc, hit, pg) for sc, hit, pg, _ in raw]
    hit_map = {}
    for _, hit, pg, cand in raw:
        sk = search.source_key(search.URL(hit["url"]))
        hit_map[sk] = search._aspect_coverage_indices(aspects, cand, pg, hit["why"])

    ordered = search.order_results(query, topic, ranked, aspects=aspects, hit_aspect_map=hit_map)
    top3_urls = [h["url"] for h in ordered[:3]]
    assert top3_urls[0] == "https://rfc-editor.org/rfc/rfc9101.html"
    assert "https://rfc-editor.org/rfc/rfc9202.html" in top3_urls


def test_diagnostics_records_aspect_metrics_without_leaking_query(monkeypatch, tmp_path):
    run = "d" * 32
    monkeypatch.setenv("TRUSTSEARCH_TRACE", run)
    monkeypatch.setattr(diagnostics.tempfile, "gettempdir", lambda: str(tmp_path))

    traced = server.FastAPI()
    traced.router.route_class = diagnostics.TraceRoute
    traced.post("/find")(server.find_sources)

    async def fake_find(req):
        diagnostics.search_outcome(
            reason="ok",
            aspects_total=2,
            aspects_uncovered=0,
            followups_used=1,
            diversified=True,
        )
        return {"results": []}

    monkeypatch.setattr(server, "find", fake_find)

    async def run_req():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=traced), base_url="http://127.0.0.1:8787") as c:
            r = await c.post("/find", json={"contract": "agent-search/1", "query": "private-aspect-token-xyz", "role": None, "freshness": None})
            assert r.status_code == 200

    asyncio.run(run_req())
    raw = (tmp_path / f"trustsearch-{run}.jsonl").read_text(encoding="utf-8")
    assert "private-aspect-token-xyz" not in raw
    rec = json.loads(raw.strip())
    assert rec["aspects_total"] == 2
    assert rec["aspects_uncovered"] == 0
    assert rec["followups_used"] == 1
    assert rec["diversified"] is True


def test_multiaspect_rank_keeps_source_matching_one_short_aspect():
    today = date(2026, 12, 26)
    query = "Alpha Protocol beta gamma delta epsilon zeta eta theta and Orion CLI latest release"
    topic = search.Topic(query)
    aspects = search.extract_aspects(query)
    assert len(aspects) == 2

    cand = search.Candidate("https://github.com/orion-org/orion-cli/releases/tag/v3.0.0", "orion-org/orion-cli v3.0.0")
    page = search.Page("Release v3.0.0", [search.Passage("Orion CLI v3.0.0 stable release published.", "Notes")], today, False)
    res = search.rank(cand, page, topic, set(), today, None, query=query, is_official=True, aspects=aspects)
    assert res is not None, "Source covering 100% of one aspect must not be dropped by full-query coverage denominator"
    assert "Orion CLI v3.0.0" in res[1]["why"]
