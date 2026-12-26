"""Offline unit & integration tests for official.py using original examples independent of the benchmark."""

from __future__ import annotations

import asyncio
import json
import time
from datetime import date, timedelta

import pytest
from yarl import URL

import official
import search


@pytest.fixture(autouse=True)
def clean_state():
    official._reset_caches()
    search._reset_search_state()
    yield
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
    def __init__(self, routes: dict[str, _FakeResp]):
        self.routes = routes
        self.calls: list[tuple[str, dict[str, str]]] = []

    def get(self, url, *, headers, allow_redirects):
        assert not allow_redirects
        s_url = str(url)
        self.calls.append((s_url, dict(headers)))
        resp = self.routes.get(s_url)
        if resp is None:
            return _FakeResp(404, {"error": "missing"})
        return resp


def test_sec_adapter_resolves_company_form_period_and_respects_auth_isolation():
    tickers = {
        "0": {"cik_str": 1234567, "ticker": "WGTX", "title": "Widgetex Systems Inc."},
        "1": {"cik_str": 9999999, "ticker": "OTHR", "title": "Other Holdings Corp."},
    }
    submissions = {
        "cik": "0001234567",
        "name": "Widgetex Systems Inc.",
        "filings": {
            "recent": {
                "form": ["10-Q", "10-K", "10-K"],
                "accessionNumber": [
                    "0001234567-25-000010",
                    "0001234567-24-000022",
                    "0001234567-23-000015",
                ],
                "filingDate": ["2025-05-01", "2024-08-05", "2023-08-04"],
                "reportDate": ["2025-03-31", "2024-06-30", "2023-06-30"],
                "primaryDocument": ["wgtx-20250331.htm", "wgtx-20240630.htm", "wgtx-20230630.htm"],
            }
        },
    }
    session = _FakeSession({
        official.SEC_TICKERS_URL: _FakeResp(200, tickers),
        official.SEC_SUBMISSIONS_TMPL.format(cik10="0001234567"): _FakeResp(200, submissions),
    })

    leads, used = asyncio.run(
        official.resolve(
            session,
            "Widgetex FY2024 Form 10-K total revenue",
            deadline=time.monotonic() + 5.0,
            user_agent="TrustSearch/1.0 (qa-contact@example.org)",
            as_date_fn=search.as_date,
            candidate_cls=search.Candidate,
        )
    )
    assert used == ["sec"]
    assert len(leads) == 1
    assert leads[0].url == "https://www.sec.gov/Archives/edgar/data/1234567/000123456724000022/wgtx-20240630.htm"
    assert leads[0].published == date(2024, 8, 5)
    assert all("Cookie" not in hdrs for _, hdrs in session.calls)
    assert all(hdrs["User-Agent"] == "TrustSearch/1.0 (qa-contact@example.org)" for _, hdrs in session.calls)


def test_sec_adapter_respects_403_without_retry_or_spoofing():
    session = _FakeSession({official.SEC_TICKERS_URL: _FakeResp(403, b"Forbidden")})
    leads, used = asyncio.run(
        official.resolve(
            session,
            "Widgetex FY2024 Form 10-K",
            deadline=time.monotonic() + 5.0,
            user_agent="TrustSearch/1.0 (+agent-search/1)",
            as_date_fn=search.as_date,
            candidate_cls=search.Candidate,
        )
    )
    assert leads == [] and used == []
    assert len(session.calls) == 1
    assert "Mozilla" not in session.calls[0][1]["User-Agent"]


def test_rfc_adapter_resolves_canonical_html_and_notes_obsoleted_by():
    rfc_meta = {
        "doc_id": "RFC8999",
        "title": "Version-Independent Properties of Example Protocol",
        "format": ["ASCII", "TEXT", "HTML"],
        "pub_date": "May 2021",
        "abstract": "Defines version-independent properties for an example transport.",
        "obsoleted_by": ["RFC9500"],
    }
    session = _FakeSession({official.RFC_JSON_TMPL.format(num=8999): _FakeResp(200, rfc_meta)})
    leads, used = asyncio.run(
        official.resolve(
            session,
            "What does RFC 8999 say about headers?",
            deadline=time.monotonic() + 5.0,
            user_agent="TrustSearch/1.0 (+agent-search/1)",
            as_date_fn=search.as_date,
            candidate_cls=search.Candidate,
        )
    )
    assert used == ["rfc"]
    assert leads[0].url == "https://www.rfc-editor.org/rfc/rfc8999.html"
    assert "RFC 8999" in leads[0].title
    assert "RFC9500" in leads[0].summary
    # Month+Year only -> do not fabricate a day of month.
    assert leads[0].published is None


def test_python_adapter_resolves_pep_release_and_lifecycle():
    peps = {
        "8": {
            "number": 8,
            "title": "Style Guide for Python Code",
            "status": "Active",
            "created": "05-Jul-2001",
            "url": "https://peps.python.org/pep-0008/",
        },
        "790": {
            "number": 790,
            "title": "Python 3.15 Release Schedule",
            "status": "Active",
            "created": "01-Jun-2025",
            "url": "https://peps.python.org/pep-0790/",
        },
    }
    cycles = {
        "3.15": {"status": "feature", "first_release": "2027-10-06", "end_of_life": "2032-10", "pep": 790},
    }
    releases = [
        {
            "name": "Python 3.12.7",
            "slug": "python-3127",
            "is_published": True,
            "release_date": "2024-10-01T00:00:00Z",
        }
    ]
    session = _FakeSession({
        official.PEPS_API_URL: _FakeResp(200, peps),
        official.PYTHON_RELEASE_CYCLE_URL: _FakeResp(200, cycles),
        official.PYTHON_DOWNLOADS_API_URL: _FakeResp(200, releases),
    })

    leads_pep, used_pep = asyncio.run(
        official.resolve(
            session,
            "PEP 8 naming conventions",
            deadline=time.monotonic() + 5.0,
            user_agent="TrustSearch/1.0 (+agent-search/1)",
            as_date_fn=search.as_date,
            candidate_cls=search.Candidate,
        )
    )
    assert used_pep == ["python"]
    assert leads_pep[0].url == "https://peps.python.org/pep-0008/"
    assert leads_pep[0].published == date(2001, 7, 5)

    leads_ver, used_ver = asyncio.run(
        official.resolve(
            session,
            "Python 3.12.7 release date and Python 3.15 end of life",
            deadline=time.monotonic() + 5.0,
            user_agent="TrustSearch/1.0 (+agent-search/1)",
            as_date_fn=search.as_date,
            candidate_cls=search.Candidate,
        )
    )
    assert used_ver == ["python"]
    urls = [c.url for c in leads_ver]
    assert "https://www.python.org/downloads/release/python-3127/" in urls
    assert "https://devguide.python.org/versions/" in urls
    assert "https://peps.python.org/pep-0790/" in urls
    ver_page = next(c for c in leads_ver if c.url == "https://devguide.python.org/versions/")
    assert ver_page.published is None  # Future first_release/EOL must not become page pub date.


def test_github_adapter_resolves_release_and_skips_drafts_and_prereleases():
    releases = [
        {"tag_name": "v2.0.0-draft", "name": "Draft", "html_url": "https://github.com/example-org/widget-cli/releases/tag/v2.0.0-draft", "published_at": "2026-12-20T00:00:00Z", "draft": True, "prerelease": False},
        {"tag_name": "v2.0.0-rc1", "name": "RC1", "html_url": "https://github.com/example-org/widget-cli/releases/tag/v2.0.0-rc1", "published_at": "2026-12-18T00:00:00Z", "draft": False, "prerelease": True},
        {"tag_name": "v1.9.4", "name": "Widget CLI 1.9.4", "html_url": "https://github.com/example-org/widget-cli/releases/tag/v1.9.4", "published_at": "2026-12-10T12:00:00Z", "draft": False, "prerelease": False},
        {"tag_name": "v1.8.0", "name": "Widget CLI 1.8.0", "html_url": "https://github.com/example-org/widget-cli/releases/tag/v1.8.0", "published_at": "2026-10-01T12:00:00Z", "draft": False, "prerelease": False},
    ]
    session = _FakeSession({
        official.GITHUB_RELEASES_TMPL.format(owner="example-org", repo="widget-cli"): _FakeResp(200, releases)
    })

    leads, used = asyncio.run(
        official.resolve(
            session,
            "Latest release of example-org/widget-cli",
            deadline=time.monotonic() + 5.0,
            user_agent="TrustSearch/1.0 (+agent-search/1)",
            as_date_fn=search.as_date,
            candidate_cls=search.Candidate,
        )
    )
    assert used == ["github"]
    assert leads[0].url == "https://github.com/example-org/widget-cli/releases/tag/v1.9.4"
    assert leads[0].published == date(2026, 12, 10)

    # Specific tag lookup matches v1.8.0.
    leads_tag, _ = asyncio.run(
        official.resolve(
            session,
            "github.com/example-org/widget-cli release 1.8.0",
            deadline=time.monotonic() + 5.0,
            user_agent="TrustSearch/1.0 (+agent-search/1)",
            as_date_fn=search.as_date,
            candidate_cls=search.Candidate,
        )
    )
    assert leads_tag[0].url == "https://github.com/example-org/widget-cli/releases/tag/v1.8.0"


def test_non_matching_queries_make_zero_api_calls():
    session = _FakeSession({})
    for q in (
        "local bakery opening hours",
        "Microsoft FY 2024 Q4 balance sheets Total assets",
        "IANA HTTP Status Code Registry 429 418",
        "text/html parsing release notes",
        "PostgreSQL supported versions 17 14",
    ):
        leads, used = asyncio.run(
            official.resolve(
                session, q, deadline=time.monotonic() + 5.0,
                user_agent="TrustSearch/1.0 (+agent-search/1)",
                as_date_fn=search.as_date, candidate_cls=search.Candidate,
            )
        )
        assert leads == [] and used == []
    assert session.calls == []


def test_find_bypasses_official_for_search_url_and_falls_back_when_empty(monkeypatch):
    called_official = []
    called_public = []

    async def fake_resolve(session, query, **kwargs):
        called_official.append(query)
        return [], []

    async def fake_discover(query, hint, *, deadline=None):
        called_public.append(query)
        return [search.Candidate("https://fallback.example/rfc8999", "RFC 8999 fallback")]

    async def fake_download(session, address, account=None):
        if address.startswith("https://index.example/"):
            return address, json.dumps([{"url": "https://index.example/rfc"}])
        return address, "<p>RFC 8999 fallback notes for header framing.</p>"

    monkeypatch.setattr(official, "resolve", fake_resolve)
    monkeypatch.setattr(search, "discover_public", fake_discover)
    monkeypatch.setattr(search, "download", fake_download)

    # 1. Supplied search_url MUST bypass official.resolve completely.
    res_src = asyncio.run(search.find({
        "contract": "agent-search/1",
        "query": "RFC 8999 header framing",
        "role": None,
        "freshness": None,
        "source": {"search_url": "https://index.example/search"},
    }))
    assert called_official == []
    assert res_src["results"][0]["url"] == "https://index.example/rfc"

    # 2. When official.resolve finds no primary source, normal discover_public fallback runs.
    res_pub = asyncio.run(search.find({
        "contract": "agent-search/1",
        "query": "RFC 8999 header framing",
        "role": None,
        "freshness": None,
    }))
    assert called_official == ["RFC 8999 header framing"]
    assert called_public == ["RFC 8999 header framing"]
    assert res_pub["results"][0]["url"] == "https://fallback.example/rfc8999"


def test_find_enforces_freshness_on_official_resolved_source(monkeypatch):
    old_date = date.today() - timedelta(days=400)

    async def fake_resolve(session, query, **kwargs):
        return [search.Candidate(
            "https://www.sec.gov/Archives/edgar/data/1234567/000123456724000022/wgtx-20240630.htm",
            "Widgetex Form 10-K",
            "SEC EDGAR Form 10-K",
            old_date,
        )], ["sec"]

    async def fake_download(session, address, account=None):
        return address, "<p>Widgetex Form 10-K revenue 100 million.</p>"

    async def fake_discover_empty(query, hint, **kwargs):
        return []

    monkeypatch.setattr(official, "resolve", fake_resolve)
    monkeypatch.setattr(search, "download", fake_download)
    monkeypatch.setattr(search, "discover_public", fake_discover_empty)

    res = asyncio.run(search.find({
        "contract": "agent-search/1",
        "query": "Widgetex Form 10-K",
        "role": None,
        "freshness": {"max_age_days": 30},
    }))
    assert res["results"] == []
