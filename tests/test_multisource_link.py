"""Regression tests for bounded complementary canonical-link discovery on comparison queries."""

from __future__ import annotations

import asyncio
import json

import official
import search
from test_official_shortcut_coverage import clean_state  # noqa: F401


def test_comparison_clause_links_follow_canonical_same_domain_and_block_bad_links():
    specs = search._comparison_clause_specs("Compare PostgreSQL VACUUM and ANALYZE")
    assert len(specs) == 2
    html = (
        "<html><body><main>"
        "<a href='https://evil.other.example/sql-analyze.html'>ANALYZE</a>"
        "<a href='http://www.postgresql.org/docs/current/sql-analyze.html'>ANALYZE</a>"
        "<a href='https://postgresql.evil.example/docs/sql-analyze.html'>ANALYZE</a>"
        "<a href='/docs/current/sql-analyze.html' style='display:none'>ANALYZE</a>"
        "<a href='/docs/current/sql-analyze.html?action=edit'>ANALYZE edit</a>"
        "<a href='/docs/current/sql-analyze.html'>ANALYZE</a>"
        "</main></body></html>"
    )
    found = search._extract_clause_links(html, "https://www.postgresql.org/docs/current/sql-vacuum.html", specs)
    assert list(found.values())[0].url == "https://www.postgresql.org/docs/current/sql-analyze.html"


def test_find_discovers_second_source_preserving_original_and_discarding_off_domain_redirect(monkeypatch):
    pages = {
        "https://docs.example-db.org/vacuum": (
            "https://docs.example-db.org/vacuum",
            "<html><body><h1>VACUUM</h1><p>VACUUM reclaims storage occupied by dead tuples in ExampleDB.</p>"
            "<p>See also <a href='/analyze'>ANALYZE</a> and <a href='/bad-redirect'>ANALYZE bad</a>.</p></body></html>",
        ),
        "https://docs.example-db.org/analyze": (
            "https://docs.example-db.org/analyze",
            "<html><body><h1>ANALYZE</h1><p>ANALYZE collects statistics about the contents of tables in ExampleDB.</p></body></html>",
        ),
        "https://docs.example-db.org/bad-redirect": (
            "https://attacker.other.example/analyze",
            "<html><body><h1>ANALYZE</h1><p>Fake page.</p></body></html>",
        ),
    }

    async def fake_off(*a, **kw):
        return [], []

    async def fake_disc(*a, **kw):
        return [search.Candidate("https://docs.example-db.org/vacuum", "VACUUM")]

    async def fake_dl(session, address, account=None):
        return pages[address]

    monkeypatch.setattr(official, "resolve", fake_off)
    monkeypatch.setattr(search, "discover_public", fake_disc)
    monkeypatch.setattr(search, "download", fake_dl)

    res = asyncio.run(search.find({
        "contract": "agent-search/1",
        "query": "Compare ExampleDB VACUUM and ANALYZE",
        "role": None,
        "freshness": None,
    }))["results"]
    urls = [r["url"] for r in res[:2]]
    assert "https://docs.example-db.org/vacuum" in urls
    assert "https://docs.example-db.org/analyze" in urls
    assert all("attacker.other.example" not in r["url"] for r in res)


def test_multisource_link_respects_14_fetch_cap_and_blocks_source_or_account(monkeypatch):
    fetched = []

    async def fake_dl(session, address, account=None):
        fetched.append(address)
        if "priv.example/search" in address:
            return address, json.dumps([{"url": "https://priv.example/vacuum"}])
        return address, "<h1>VACUUM</h1><p>VACUUM reclaims space.</p><a href='/analyze'>ANALYZE</a>"

    monkeypatch.setattr(search, "download", fake_dl)
    asyncio.run(search.find({
        "contract": "agent-search/1", "query": "Compare VACUUM and ANALYZE", "role": None, "freshness": None,
        "source": {"search_url": "https://priv.example/search"},
        "account": {"username": "u", "password": "pw", "login_url": "https://priv.example/login", "cookie": "c=1"},
    }))
    assert "https://priv.example/analyze" not in fetched

    # With 14 initial leads already fetched, 0 extra complementary links may be fetched.
    fetched.clear()

    async def fake_off(*a, **kw):
        return [], []

    async def fake_disc(*a, **kw):
        return [
            search.Candidate("https://docs.example-db.org/vacuum", "VACUUM"),
            *[search.Candidate(f"https://docs.example-db.org/other-{i}", f"Other {i}") for i in range(13)],
        ]

    monkeypatch.setattr(official, "resolve", fake_off)
    monkeypatch.setattr(search, "discover_public", fake_disc)
    asyncio.run(search.find({
        "contract": "agent-search/1", "query": "Compare ExampleDB VACUUM and ANALYZE", "role": None, "freshness": None,
    }))
    assert len(fetched) == 14
    assert "https://docs.example-db.org/analyze" not in fetched


def test_multisource_link_caps_additional_links_at_two(monkeypatch):
    fetched = []

    async def fake_off(*a, **kw):
        return [], []

    async def fake_disc(*a, **kw):
        return [search.Candidate("https://docs.example-db.org/alpha", "ALPHA")]

    async def fake_dl(session, address, account=None):
        fetched.append(address)
        return address, (
            "<h1>ALPHA</h1><p>ALPHA primary doc.</p>"
            "<a href='/beta'>BETA</a><a href='/gamma'>GAMMA</a><a href='/delta'>DELTA</a>"
        )

    monkeypatch.setattr(official, "resolve", fake_off)
    monkeypatch.setattr(search, "discover_public", fake_disc)
    monkeypatch.setattr(search, "download", fake_dl)

    asyncio.run(search.find({
        "contract": "agent-search/1",
        "query": "Compare ExampleDB ALPHA, BETA, GAMMA and DELTA",
        "role": None,
        "freshness": None,
    }))
    # 1 initial + at most 2 complementary = 3 total fetches.
    assert len(fetched) == 3
