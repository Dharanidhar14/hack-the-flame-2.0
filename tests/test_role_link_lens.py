"""Regression tests for bounded follow-verified-official-links role lens & pointer stub guard."""

from __future__ import annotations

import asyncio
import json

import pytest

import official
import search
from test_official_shortcut_coverage import clean_state  # noqa: F401


def test_role_link_lens_follows_same_domain_https_links_and_blocks_third_party_or_hidden():
    html = (
        "<html><body><nav>"
        "<a href='/pricing'>Pricing</a>"
        "<a href='https://evil.other.example/pricing'>Fake Pricing</a>"
        "<a href='http://acme.example/billing'>HTTP Billing</a>"
        "<a href='https://acme.evil.example/pricing'>Lookalike Pricing</a>"
        "<a href='/hidden-pricing' style='display:none'>Pricing</a>"
        "<a href='/docs/rate-limits'>Rate Limits</a>"
        "<a href='/security'>Security</a>"
        "</nav></body></html>"
    )
    p_links = search._extract_role_links(html, "https://acme.example/", "pricing")
    assert [c.url for c in p_links] == ["https://acme.example/pricing"]
    l_links = search._extract_role_links(html, "https://acme.example/", "limits")
    assert [c.url for c in l_links] == ["https://acme.example/docs/rate-limits"]
    s_links = search._extract_role_links(html, "https://acme.example/", "isolation")
    assert [c.url for c in s_links] == ["https://acme.example/security"]


def test_find_follows_verified_official_role_link_and_discards_off_domain_redirect(monkeypatch):
    pages = {
        "https://acme.example/": (
            "https://acme.example/",
            "<html><body><h1>Acme</h1><p>Acme is a developer cloud.</p>"
            "<nav><a href='/pricing'>Pricing</a><a href='/redirect-out'>Plans</a></nav></body></html>",
        ),
        "https://acme.example/pricing": (
            "https://acme.example/pricing",
            "<html><body><h1>Acme Pricing</h1><p>Acme Pro pricing costs $29 per month with annual billing.</p></body></html>",
        ),
        "https://acme.example/redirect-out": (
            "https://attacker.other.example/pricing",
            "<html><body><h1>Fake Pricing</h1><p>Acme Pro pricing costs $1 per month.</p></body></html>",
        ),
    }

    async def fake_official(*a, **kw):
        return [], []

    async def fake_discover(*a, **kw):
        return [search.Candidate("https://acme.example/", "Acme")]

    async def fake_download(session, address, account=None):
        return pages[address]

    monkeypatch.setattr(official, "resolve", fake_official)
    monkeypatch.setattr(search, "discover_public", fake_discover)
    monkeypatch.setattr(search, "download", fake_download)

    res = asyncio.run(search.find({
        "contract": "agent-search/1",
        "query": "Acme",
        "role": "finance private-secret-token",
        "freshness": None,
    }))["results"]
    assert res[0]["url"] == "https://acme.example/pricing"
    assert "$29 per month" in res[0]["why"]
    assert all("attacker.other.example" not in r["url"] for r in res)


def test_link_lens_disabled_for_supplied_source_account_and_neutral_role(monkeypatch):
    fetched = []

    async def fake_download(session, address, account=None):
        fetched.append(address)
        if "priv.example/search" in address:
            return address, json.dumps([{"url": "https://priv.example/home"}])
        return address, "<h1>Acme</h1><p>Overview.</p><a href='/pricing'>Pricing</a>"

    monkeypatch.setattr(search, "download", fake_download)
    asyncio.run(search.find({
        "contract": "agent-search/1", "query": "Acme", "role": "finance", "freshness": None,
        "source": {"search_url": "https://priv.example/search"},
        "account": {"username": "u", "password": "pw", "login_url": "https://priv.example/login", "cookie": "s=1"},
    }))
    assert "https://priv.example/pricing" not in fetched

    fetched.clear()

    async def fake_official(*a, **kw):
        return [], []

    async def fake_discover(*a, **kw):
        return [search.Candidate("https://acme.example/", "Acme")]

    monkeypatch.setattr(official, "resolve", fake_official)
    monkeypatch.setattr(search, "discover_public", fake_discover)
    asyncio.run(search.find({
        "contract": "agent-search/1", "query": "Acme", "role": None, "freshness": None,
    }))
    assert fetched == ["https://acme.example/"]


def test_pointer_stub_does_not_beat_concrete_pricing_evidence():
    from datetime import date
    today = date(2026, 12, 27)
    topic = search.Topic("Acme")
    role, hint = search.interests("finance")
    stub_lead = search.Candidate("https://docs.acme.example/compute", "Acme Compute")
    stub_page = search.read_page("<h1>Acme Compute</h1><p>See Acme Pricing for more information.</p>")
    stub_page.final_url = stub_lead.url
    price_lead = search.Candidate("https://acme.example/pricing", "Acme Pricing")
    price_page = search.read_page("<h1>Acme Pricing</h1><p>Acme Pro pricing is $25 per month.</p>")
    price_page.final_url = price_lead.url
    s_stub, _ = search.rank(stub_lead, stub_page, topic, role, today, None, role_discovery=bool(hint), query="Acme")
    s_price, h_price = search.rank(price_lead, price_page, topic, role, today, None, role_discovery=bool(hint), query="Acme")
    assert s_price > s_stub
    assert "$25 per month" in h_price["why"]


def test_lens_rejects_hidden_ancestor_query_side_effect_and_shared_tenant():
    assert not search._same_registrable_domain("https://tenant-a.github.io/", "https://tenant-b.github.io/pricing")
    assert search._same_registrable_domain("https://orchid.example/", "https://docs.orchid.example/pricing")
    html='<div style="display:none"><a href="/pricing/hidden">Pricing</a></div><a href="/pricing?logout=1">Pricing</a><a href="/account/pricing">Pricing</a><a href="/pricing">Pricing</a>'
    assert [c.url for c in search._extract_role_links(html,"https://orchid.example/","pricing")]==["https://orchid.example/pricing"]
