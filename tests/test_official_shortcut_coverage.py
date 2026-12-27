"""Regression tests for premature single-result official shortcutting in search.find()."""

from __future__ import annotations

import asyncio
from datetime import date, timedelta

import pytest

import official
import search


@pytest.fixture(autouse=True)
def clean_state():
    official._reset_caches()
    search._reset_search_state()
    yield
    official._reset_caches()
    search._reset_search_state()


def _run_find(monkeypatch, *, query, off_leads, off_used, public_leads, pages, role=None, freshness=None):
    disc_calls: list[str] = []

    async def fake_resolve(session, q, **kwargs):
        return list(off_leads), list(off_used)

    async def fake_discover(q, hint, *, deadline=None, session=None, official_leads=None, official_sources=0):
        disc_calls.append(q)
        return search._merge_candidates([list(official_leads or []), list(public_leads)])

    async def fake_download(session, address, account=None):
        if address not in pages:
            raise OSError(f"Simulated fetch failure: {address}")
        return address, pages[address]

    monkeypatch.setattr(official, "resolve", fake_resolve)
    monkeypatch.setattr(search, "discover_public", fake_discover)
    monkeypatch.setattr(search, "download", fake_download)

    res = asyncio.run(search.find({
        "contract": "agent-search/1",
        "query": query,
        "role": role,
        "freshness": freshness,
    }))
    return res["results"], disc_calls


def test_cross_ecosystem_comparison_does_not_stop_at_single_official_doc(monkeypatch):
    rfc_url = "https://www.rfc-editor.org/rfc/rfc9401.html"
    other_url = "https://docs.cobaltmq.example/v2.4/limits"
    hits, disc = _run_find(
        monkeypatch,
        query="Compare RFC 9401 header limit and CobaltMQ v2.4 frame limit",
        off_leads=[search.Candidate(rfc_url, "RFC 9401: Framing")],
        off_used=["rfc"],
        public_leads=[search.Candidate(other_url, "CobaltMQ v2.4 Limits")],
        pages={
            rfc_url: "<h1>RFC 9401: Framing</h1><p>The RFC 9401 header limit is 8192 octets.</p>",
            other_url: "<h1>CobaltMQ v2.4 Limits</h1><p>The CobaltMQ v2.4 frame limit is 65536 bytes.</p>",
        },
    )
    assert len(disc) == 1
    assert {rfc_url, other_url}.issubset({h["url"] for h in hits})


def test_partial_rfc_resolution_or_fetch_failure_continues_to_discovery(monkeypatch):
    u1 = "https://www.rfc-editor.org/rfc/rfc9402.html"
    u2 = "https://www.rfc-editor.org/rfc/rfc9403.html"
    mirror = "https://mirror.example/rfc9403"
    hits, disc = _run_find(
        monkeypatch,
        query="Compare RFC 9402 retry window and RFC 9403 batch cap",
        off_leads=[search.Candidate(u1, "RFC 9402"), search.Candidate(u2, "RFC 9403")],
        off_used=["rfc"],
        public_leads=[search.Candidate(mirror, "RFC 9403 Mirror")],
        pages={
            u1: "<h1>RFC 9402</h1><p>RFC 9402 retry window is 15 seconds. See also RFC 9403.</p>",
            # u2 intentionally fails fetch; body mention of RFC 9403 must NOT count as coverage.
            mirror: "<h1>RFC 9403 Batch Cap</h1><p>RFC 9403 batch cap is 250 items.</p>",
        },
    )
    assert len(disc) == 1
    assert {u1, mirror}.issubset({h["url"] for h in hits})


def test_three_rfcs_do_not_shortcut_when_resolver_only_returns_two(monkeypatch):
    u1 = "https://www.rfc-editor.org/rfc/rfc9411.html"
    u2 = "https://www.rfc-editor.org/rfc/rfc9412.html"
    u3 = "https://www.rfc-editor.org/rfc/rfc9413.html"
    hits, disc = _run_find(
        monkeypatch,
        query="Compare RFC 9411, RFC 9412, and RFC 9413 buffer sizes",
        off_leads=[search.Candidate(u1, "RFC 9411"), search.Candidate(u2, "RFC 9412")],
        off_used=["rfc"],
        public_leads=[search.Candidate(u3, "RFC 9413")],
        pages={
            u1: "<h1>RFC 9411</h1><p>RFC 9411 buffer size is 4 KiB.</p>",
            u2: "<h1>RFC 9412</h1><p>RFC 9412 buffer size is 8 KiB.</p>",
            u3: "<h1>RFC 9413</h1><p>RFC 9413 buffer size is 16 KiB.</p>",
        },
    )
    assert len(disc) == 1
    assert {u1, u2, u3}.issubset({h["url"] for h in hits})


def test_two_sec_companies_and_two_github_repos_do_not_shortcut_on_one(monkeypatch):
    k_url = "https://www.sec.gov/Archives/edgar/data/1001/0001/kestrel-2024.htm"
    b_url = "https://investor.bramble.example/filings/2024-10k"
    hits_sec, disc_sec = _run_find(
        monkeypatch,
        query="Compare Kestrel FY2024 Form 10-K revenue and Bramble FY2024 Form 10-K revenue",
        off_leads=[search.Candidate(k_url, "Kestrel Corp Form 10-K")],
        off_used=["sec"],
        public_leads=[search.Candidate(b_url, "Bramble Inc FY2024 Form 10-K")],
        pages={
            k_url: "<h1>Kestrel Corp FY2024 Form 10-K</h1><p>Kestrel revenue in 2024 was $912 million.</p>",
            b_url: "<h1>Bramble Inc FY2024 Form 10-K</h1><p>Bramble revenue in 2024 was $645 million.</p>",
        },
    )
    assert len(disc_sec) == 1
    assert {k_url, b_url}.issubset({h["url"] for h in hits_sec})

    g1 = "https://github.com/acme-org/alpha-cli/releases/tag/v2.1.0"
    g2 = "https://github.com/acme-org/beta-sdk/releases/tag/v4.0.2"
    hits_gh, disc_gh = _run_find(
        monkeypatch,
        query="Compare acme-org/alpha-cli release 2.1.0 and acme-org/beta-sdk release 4.0.2",
        off_leads=[search.Candidate(g1, "acme-org/alpha-cli v2.1.0")],
        off_used=["github"],
        public_leads=[search.Candidate(g2, "acme-org/beta-sdk v4.0.2")],
        pages={
            g1: "<h1>alpha-cli v2.1.0</h1><p>acme-org/alpha-cli release 2.1.0 shipped 2026-04-12.</p>",
            g2: "<h1>beta-sdk v4.0.2</h1><p>acme-org/beta-sdk release 4.0.2 shipped 2026-06-03.</p>",
        },
    )
    assert len(disc_gh) == 1
    assert {g1, g2}.issubset({h["url"] for h in hits_gh})


def test_superseded_prefixed_title_only_and_role_gap_fall_through(monkeypatch):
    # Superseded official page dropped by order_results must not short-circuit to [].
    sup_url = "https://www.rfc-editor.org/rfc/rfc9420.html"
    bis_url = "https://docs.ietf-mirror.example/rfc9420-bis"
    hits_sup, disc_sup = _run_find(
        monkeypatch,
        query="RFC 9420 session timeout value",
        off_leads=[search.Candidate(sup_url, "RFC 9420: Session Spec")],
        off_used=["rfc"],
        public_leads=[search.Candidate(bis_url, "RFC 9420-bis Session Timeout")],
        pages={
            sup_url: "<h1>RFC 9420</h1><p>This document is superseded by RFC 9420-bis.</p><p>RFC 9420 session timeout was 300s.</p>",
            bis_url: "<h1>RFC 9420-bis Session Timeout</h1><p>RFC 9420 session timeout value is 600 seconds.</p>",
        },
    )
    assert len(disc_sup) == 1
    assert hits_sup[0]["url"] == bis_url

    # Replaced title-only page ("Possibly superseded. Title or URL match only.") must fall through.
    old_pep = "https://peps.python.org/pep-0999/"
    clean_pep = "https://docs.python-notes.example/pep-999-cap"
    hits_pre, disc_pre = _run_find(
        monkeypatch,
        query="PEP 999 runtime memory cap",
        off_leads=[search.Candidate(old_pep, "PEP 999: Runtime Memory Cap")],
        off_used=["python"],
        public_leads=[search.Candidate(clean_pep, "PEP 999 Runtime Memory Cap")],
        pages={
            old_pep: "<h1>PEP 999: Runtime Memory Cap (archived)</h1><p>Placeholder.</p>",
            clean_pep: "<h1>PEP 999 Runtime Memory Cap</h1><p>PEP 999 runtime memory cap is 512 MiB.</p>",
        },
    )
    assert len(disc_pre) == 1
    assert hits_pre[0]["url"] == clean_pep

    # Role gap: official page matches query but lacks security role evidence.
    pep_role = "https://peps.python.org/pep-0998/"
    sec_role = "https://docs.example/pep-998-security"
    hits_role, disc_role = _run_find(
        monkeypatch,
        query="PEP 998 worker pool",
        role="security",
        off_leads=[search.Candidate(pep_role, "PEP 998: Worker Pool")],
        off_used=["python"],
        public_leads=[search.Candidate(sec_role, "PEP 998 Worker Pool Security")],
        pages={
            pep_role: "<h1>PEP 998: Worker Pool</h1><p>PEP 998 worker pool spawns 4 threads.</p>",
            sec_role: "<h1>PEP 998 Worker Pool Security</h1><p>PEP 998 worker pool enforces isolation and encryption.</p>",
        },
    )
    assert len(disc_role) == 1
    assert hits_role[0]["url"] == sec_role


def test_complete_official_single_and_two_doc_controls_keep_shortcut(monkeypatch):
    # Single official RFC shortcuts cleanly.
    r1 = "https://www.rfc-editor.org/rfc/rfc9450.html"
    hits1, disc1 = _run_find(
        monkeypatch,
        query="RFC 9450 congestion window",
        off_leads=[search.Candidate(r1, "RFC 9450: Congestion Control")],
        off_used=["rfc"],
        public_leads=[],
        pages={r1: "<h1>RFC 9450</h1><p>RFC 9450 initial congestion window is 10 packets.</p>"},
    )
    assert disc1 == [] and hits1[0]["url"] == r1

    # Both requested RFCs verified -> shortcuts cleanly without public discovery.
    a1 = "https://www.rfc-editor.org/rfc/rfc9451.html"
    a2 = "https://www.rfc-editor.org/rfc/rfc9452.html"
    hits2, disc2 = _run_find(
        monkeypatch,
        query="Compare RFC 9451 and RFC 9452 timeout limits",
        off_leads=[search.Candidate(a1, "RFC 9451"), search.Candidate(a2, "RFC 9452")],
        off_used=["rfc"],
        public_leads=[],
        pages={
            a1: "<h1>RFC 9451</h1><p>RFC 9451 timeout limit is 30 seconds.</p>",
            a2: "<h1>RFC 9452</h1><p>RFC 9452 timeout limit is 90 seconds.</p>",
        },
    )
    assert disc2 == [] and {h["url"] for h in hits2} == {a1, a2}

    # Freshness-valid single PEP shortcuts cleanly.
    p1 = "https://peps.python.org/pep-9453/"
    fresh = (date.today() - timedelta(days=5)).isoformat()
    hits3, disc3 = _run_find(
        monkeypatch,
        query="PEP 9453 formatting rule",
        freshness={"max_age_days": 30},
        off_leads=[search.Candidate(p1, "PEP 9453", "", date.today() - timedelta(days=5))],
        off_used=["python"],
        public_leads=[],
        pages={p1: f'<meta name="date" content="{fresh}"><h1>PEP 9453</h1><p>PEP 9453 formatting rule uses 4 spaces.</p>'},
    )
    assert disc3 == [] and hits3[0]["url"] == p1

    # Single-doc query with "and" between aspects (no second entity/ID) keeps shortcut.
    hits4, disc4 = _run_find(
        monkeypatch,
        query="Compare RFC 9450 congestion window and retry handling",
        off_leads=[search.Candidate(r1, "RFC 9450: Congestion Control")],
        off_used=["rfc"],
        public_leads=[],
        pages={r1: "<h1>RFC 9450</h1><p>RFC 9450 congestion window is 10 packets with retry handling.</p>"},
    )
    assert disc4 == [] and hits4[0]["url"] == r1
