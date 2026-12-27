"""Regression tests for comparative two-series historical release resolution."""

from __future__ import annotations

import asyncio
from datetime import date, timedelta

import pytest

import official
import search
from test_official_shortcut_coverage import clean_state  # noqa: F401


def test_select_two_latest_series_excludes_previews_patches_missing_and_future():
    today = date(2026, 12, 27)
    entries = [
        # Series 3.10 initial stable (too old once 3.11 and 3.12 exist)
        {"series": (3, 10), "version": "3.10.0", "date": date(2021, 10, 4), "url": "https://p.example/3100", "title": "Python 3.10.0", "is_initial": True, "is_prerelease": False, "is_lts": False},
        # Series 3.11 initial + maintenance patch (patch must be ignored)
        {"series": (3, 11), "version": "3.11.0", "date": date(2022, 10, 24), "url": "https://p.example/3110", "title": "Python 3.11.0", "is_initial": True, "is_prerelease": False, "is_lts": False},
        {"series": (3, 11), "version": "3.11.8", "date": date(2024, 2, 6), "url": "https://p.example/3118", "title": "Python 3.11.8", "is_initial": False, "is_prerelease": False, "is_lts": False},
        # Series 3.12 initial + patch + prerelease
        {"series": (3, 12), "version": "3.12.0rc1", "date": date(2023, 8, 6), "url": "https://p.example/3120rc1", "title": "Python 3.12.0rc1", "is_initial": True, "is_prerelease": True, "is_lts": False},
        {"series": (3, 12), "version": "3.12.0", "date": date(2023, 10, 2), "url": "https://p.example/3120", "title": "Python 3.12.0", "is_initial": True, "is_prerelease": False, "is_lts": False},
        {"series": (3, 12), "version": "3.12.2", "date": date(2024, 2, 6), "url": "https://p.example/3122", "title": "Python 3.12.2", "is_initial": False, "is_prerelease": False, "is_lts": False},
        # Series 3.13 after cutoff (excluded)
        {"series": (3, 13), "version": "3.13.0", "date": date(2024, 10, 7), "url": "https://p.example/3130", "title": "Python 3.13.0", "is_initial": True, "is_prerelease": False, "is_lts": False},
        # Missing date (never invent a date!)
        {"series": (3, 14), "version": "3.14.0", "date": None, "url": "https://p.example/3140", "title": "Python 3.14.0", "is_initial": True, "is_prerelease": False, "is_lts": False},
        # Future date beyond today
        {"series": (3, 15), "version": "3.15.0", "date": today + timedelta(days=5), "url": "https://p.example/3150", "title": "Python 3.15.0", "is_initial": True, "is_prerelease": False, "is_lts": False},
    ]
    picked = official.select_two_latest_series(entries, cutoff=date(2024, 3, 1), today=today, lts_only=False)
    assert [p["version"] for p in picked] == ["3.12.0", "3.11.0"]

    # Earlier cutoff shifts strictly to (3.11.0, 3.10.0).
    picked_early = official.select_two_latest_series(entries, cutoff=date(2023, 9, 15), today=today, lts_only=False)
    assert [p["version"] for p in picked_early] == ["3.11.0", "3.10.0"]


def test_select_two_latest_series_lts_picks_earliest_lts_release_per_major():
    today = date(2026, 12, 27)
    entries = [
        {"series": (18,), "version": "v18.0.0", "date": date(2022, 4, 19), "url": "https://n.example/1800", "title": "Node 18.0.0", "is_initial": True, "is_prerelease": False, "is_lts": False},
        {"series": (18,), "version": "v18.12.0", "date": date(2022, 10, 25), "url": "https://n.example/18120", "title": "Node 18.12.0", "is_initial": False, "is_prerelease": False, "is_lts": True},
        {"series": (20,), "version": "v20.0.0", "date": date(2023, 4, 18), "url": "https://n.example/2000", "title": "Node 20.0.0", "is_initial": True, "is_prerelease": False, "is_lts": False},
        {"series": (20,), "version": "v20.9.0", "date": date(2023, 10, 24), "url": "https://n.example/2090", "title": "Node 20.9.0", "is_initial": False, "is_prerelease": False, "is_lts": True},
        {"series": (20,), "version": "v20.11.0", "date": date(2024, 1, 9), "url": "https://n.example/20110", "title": "Node 20.11.0", "is_initial": False, "is_prerelease": False, "is_lts": True},
        {"series": (22,), "version": "v22.11.0", "date": date(2024, 10, 29), "url": "https://n.example/22110", "title": "Node 22.11.0", "is_initial": False, "is_prerelease": False, "is_lts": True},
        {"series": (23,), "version": "v23.0.0", "date": date(2024, 10, 16), "url": "https://n.example/2300", "title": "Node 23.0.0", "is_initial": True, "is_prerelease": False, "is_lts": False},
    ]
    picked = official.select_two_latest_series(entries, cutoff=date(2025, 2, 1), today=today, lts_only=True)
    assert [p["version"] for p in picked] == ["v22.11.0", "v20.9.0"]


def test_cutoff_parser_rejects_future_and_non_comparative_queries():
    assert official._historical_two_series_cutoff("What is the latest Python release?", search.as_date) is None
    assert official._historical_two_series_cutoff("What are the two latest Python releases as of 2099-01-01?", search.as_date) is None
    assert official._historical_two_series_cutoff("Python 3.11.2 release date as of 2024-01-01", search.as_date) is None
    got = official._historical_two_series_cutoff("Two most recent stable minor releases of Python as of 2024-03-01", search.as_date)
    assert got == (date(2024, 3, 1), False)
    got_lts = official._historical_two_series_cutoff("What were the latest two LTS releases of Node.js as of 2025-02-01?", search.as_date)
    assert got_lts == (date(2025, 2, 1), True)


def test_resolve_nodejs_and_stale_warning_preserved(monkeypatch):
    async def fake_fetch(session, url, **kw):
        assert url == official.NODEJS_INDEX_URL
        return [
            {"version": "v24.0.0-alpha.1", "date": "2025-01-10", "lts": False},
            {"version": "v22.12.0", "date": "2024-12-03", "lts": "Jod"},
            {"version": "v22.11.0", "date": "2024-10-29", "lts": "Jod"},
            {"version": "v20.18.0", "date": "2024-10-03", "lts": "Iron"},
            {"version": "v20.9.0", "date": "2023-10-24", "lts": "Iron"},
            {"version": "v20.0.0", "date": "2023-04-18", "lts": False},
        ]

    monkeypatch.setattr(official, "_fetch_json", fake_fetch)
    leads = asyncio.run(official.resolve_nodejs(
        None,
        "What were the two most recent LTS releases of Node.js as of 2025-02-01?",
        deadline=1e12,
        user_agent="TS/1",
        as_date_fn=search.as_date,
        candidate_cls=search.Candidate,
    ))
    assert [l.url for l in leads] == [
        "https://nodejs.org/en/blog/release/v22.11.0",
        "https://nodejs.org/en/blog/release/v20.9.0",
    ]
    assert [l.published for l in leads] == [date(2024, 10, 29), date(2023, 10, 24)]

    # Verify _mark_release + rerank retain canonical URL and stale warning.
    p = search.read_page("<h1>Node.js 20.9.0 (LTS)</h1><p>This release is superseded by Node.js 22.11.0.</p><p>Released October 24, 2023.</p>")
    p.final_url = leads[1].url
    search._mark_release(leads[1], p)
    res = search.rerank(
        "What were the two most recent LTS releases of Node.js as of 2025-02-01?",
        search.Topic("What were the two most recent LTS releases of Node.js as of 2025-02-01?"),
        set(), None, False, [leads[1]], [p],
    )["results"]
    assert len(res) == 1
    assert res[0]["url"] == "https://nodejs.org/en/blog/release/v20.9.0"
    assert "Possibly superseded." in res[0]["why"]


def test_python_comparative_skips_unused_cycles_fetch_and_preserves_explicit_patches(monkeypatch):
    fetched: list[str] = []

    async def fake_fetch(session, url, **kw):
        fetched.append(url)
        if url == official.PYTHON_DOWNLOADS_API_URL:
            return [
                {"name": "Python 3.12.0", "slug": "python-3120", "is_published": True, "pre_release": False, "release_date": "2023-10-02T00:00:00Z"},
                {"name": "Python 3.11.4", "slug": "python-3114", "is_published": True, "pre_release": False, "release_date": "2023-06-06T00:00:00Z"},
                {"name": "Python 3.11.3", "slug": "python-3113", "is_published": True, "pre_release": False, "release_date": "2023-04-04T00:00:00Z"},
                {"name": "Python 3.11.0", "slug": "python-3110", "is_published": True, "pre_release": False, "release_date": "2022-10-24T00:00:00Z"},
            ]
        if url == official.PYTHON_RELEASE_CYCLE_URL:
            return {"3.11": {"status": "security", "first_release": "2022-10-24", "end_of_life": "2027-10"}}
        return None

    monkeypatch.setattr(official, "_fetch_json", fake_fetch)

    # 1) Comparative two-series query fetches ONLY downloads JSON (never cycles).
    leads = asyncio.run(official.resolve_python(
        None, "What are the two most recent stable minor releases of Python as of 2024-03-01?",
        deadline=1e12, user_agent="TS/1", as_date_fn=search.as_date, candidate_cls=search.Candidate,
    ))
    assert fetched == [official.PYTHON_DOWNLOADS_API_URL]
    assert [l.url for l in leads] == [
        "https://www.python.org/downloads/release/python-3120/",
        "https://www.python.org/downloads/release/python-3110/",
    ]

    # 2) Explicit patch comparison (3.11.3 / 3.11.4) keeps cycles + exact patch resolution intact.
    fetched.clear()
    leads_p = asyncio.run(official.resolve_python(
        None, "Compare release dates of Python 3.11.3 and 3.11.4",
        deadline=1e12, user_agent="TS/1", as_date_fn=search.as_date, candidate_cls=search.Candidate,
    ))
    assert official.PYTHON_RELEASE_CYCLE_URL in fetched
    assert "https://www.python.org/downloads/release/python-3113/" in [l.url for l in leads_p]
    assert "https://www.python.org/downloads/release/python-3114/" in [l.url for l in leads_p]

    # 3) Future cutoff and non-release intent do NOT enter the comparative shortcut.
    fetched.clear()
    asyncio.run(official.resolve_python(
        None, "What are the two most recent stable minor releases of Python as of 2099-01-01?",
        deadline=1e12, user_agent="TS/1", as_date_fn=search.as_date, candidate_cls=search.Candidate,
    ))
    assert fetched == []
    fetched.clear()
    asyncio.run(official.resolve_python(
        None, "Two most useful Python libraries for HTTP",
        deadline=1e12, user_agent="TS/1", as_date_fn=search.as_date, candidate_cls=search.Candidate,
    ))
    assert fetched == []


def test_comparative_cutoff_orders_verified_newer_release_before_higher_scored_older():
    q = "Two most recent stable minor releases of Orchid as of 2024-03-01"
    ranked = []
    for version, stamp, score in [("3.10.0", date(2021, 10, 4), 12.0), ("3.11.0", date(2022, 10, 24), 3.0)]:
        url = "https://orchid.example/downloads/release/" + version + "/"
        title = "Orchid " + version
        page = search.read_page(f"<h1>{title}</h1><p>Stable release of Orchid version {version}.</p>")
        page.final_url = url
        search._mark_release(search.Candidate(url, title, published=stamp), page)
        ranked.append((score, {"url": url, "title": title, "why": "Verified release."}, page))
    assert [r["title"] for r in search.order_results(q, search.Topic(q), ranked)] == ["Orchid 3.11.0", "Orchid 3.10.0"]