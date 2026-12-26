"""Check that Variant E only changes the first public Tavily call."""

import asyncio
import time

import pytest

import search
import tavily
from test_search import ACCOUNT, REQUEST, post
from test_tavily_discovery import _FakeResp, _FakeSession, clean_state


QUERY = "Orchid export quota"
ROWS = [{"url": f"https://{host}.example/quota", "title": QUERY, "content": QUERY}
        for host in ("orchid", "partner")]


@pytest.fixture
def enabled(monkeypatch):
    monkeypatch.setenv("TRUSTSEARCH_ENABLE_TAVILY", "1")
    monkeypatch.setenv("TAVILY_API_KEY", "dummy-local-test-value")
    monkeypatch.setenv("TRUSTSEARCH_TAVILY_ADVANCED", "1")
    monkeypatch.setenv("TAVILY_MAX_CREDITS", "100")


def run_adapter(session, remaining=4.5, query=QUERY):
    return asyncio.run(tavily.search(session, query, deadline=time.monotonic() + remaining,
                                    user_agent="TrustSearch/Test", as_date_fn=search.as_date,
                                    prefer_advanced=True))


@pytest.mark.parametrize("cap,remaining,depth,credits", [
    (100, 4.5, "advanced", 2),
    (1, 4.5, "basic", 1),
    (100, 2.5, "basic", 1),
    (0, 4.5, None, 0),
    (100, 0.1, None, 0),
])
def test_depth_budget_and_deadline(enabled, monkeypatch, cap, remaining, depth, credits):
    monkeypatch.setenv("TAVILY_MAX_CREDITS", str(cap))

    def dispatch(url, payload, headers):
        assert tavily.credits_used() == credits
        assert payload == {"query": QUERY, "search_depth": depth, "max_results": 8,
                           "include_answer": False, "include_raw_content": False,
                           "auto_parameters": False, "include_usage": True}
        assert url == "https://api.tavily.com/search"
        assert set(headers) == {"Authorization", "Content-Type", "Accept", "User-Agent"}
        return _FakeResp(200, {"results": ROWS, "usage": {"credits": credits}})

    session = _FakeSession(dispatch)
    response = run_adapter(session, remaining)
    assert len(session.calls) == int(depth is not None)
    assert response.credits == tavily.credits_used() == credits
    if depth is None:
        assert response.reason == ("quota_exceeded" if cap == 0 else "timeout")


@pytest.mark.parametrize("flag,key,expected", [("0", True, "basic"), ("1", False, None)])
def test_disabled_or_missing_key(enabled, monkeypatch, flag, key, expected):
    monkeypatch.setenv("TRUSTSEARCH_TAVILY_ADVANCED", flag)
    if not key:
        monkeypatch.delenv("TAVILY_API_KEY")
    session = _FakeSession(lambda *_: _FakeResp(200, {"results": ROWS}))
    response = run_adapter(session)
    assert [call["json"]["search_depth"] for call in session.calls] == ([expected] if expected else [])
    assert response.credits == int(bool(expected))


def test_advanced_ambiguous_timeout_keeps_two_reserved_credits(enabled):
    def interrupted(*_):
        raise TimeoutError

    session = _FakeSession(interrupted)
    first = run_adapter(session)
    assert first.reason == "timeout" and first.credits == tavily.credits_used() == 2


def test_advanced_preserves_private_query_guard(enabled):
    session = _FakeSession(lambda *_: pytest.fail("Secret-bearing query reached the provider"))
    response = run_adapter(session, query="https://orchid.example/?token=fixture-secret")
    assert response.reason == "privacy_skip" and tavily.credits_used() == 0


def test_original_advanced_existing_fallback_basic(enabled, monkeypatch):
    monkeypatch.setattr(search, "relaxed_query", lambda *_: "Orchid quota")
    monkeypatch.setattr(search, "web_search", lambda *_: pytest.fail("Unexpected new provider call"))

    def dispatch(url, body, headers):
        if body["query"] == QUERY:
            return _FakeResp(200, {"results": []})
        return _FakeResp(200, {"results": ROWS})

    session = _FakeSession(dispatch)
    result = asyncio.run(search.discover_public(QUERY, "", session=session,
                                                deadline=time.monotonic()+5, prefer_advanced=True))
    assert result and [(c["json"]["query"], c["json"]["search_depth"]) for c in session.calls] == [
        (QUERY, "advanced"), ("Orchid quota", "basic"),
    ]
    assert tavily.credits_used() == 3


@pytest.mark.parametrize("sufficient,with_account,flags", [
    (True, False, []),
    (False, False, [True]),
    (False, True, [False]),
])
def test_find_preserves_official_shortcut_and_account_behavior(enabled, monkeypatch, sufficient, with_account, flags):
    canonical = "https://orchid.example/quota"
    entered = []

    async def official_resolve(*args, **kwargs):
        return [search.Candidate(canonical, QUERY)], ["fixture"]

    async def fetch(session, candidate, account, **kwargs):
        assert account is None
        if sufficient:
            page = search.read_page("<h1>Orchid export quota</h1><p>The Orchid export quota is 25 files.</p>")
            page.final_url = candidate.url
            return page
        return None

    async def discover(query, hint, *, deadline, prefer_advanced=False, official_leads=None):
        assert query == QUERY and official_leads[0].url == canonical
        entered.append(prefer_advanced)
        return official_leads

    monkeypatch.setattr(search.official, "resolve", official_resolve)
    monkeypatch.setattr(search, "fetch_page", fetch)
    monkeypatch.setattr(search, "discover_public", discover)
    request = {**REQUEST}
    if with_account:
        request["account"] = ACCOUNT
    reply = post(request)
    assert entered == flags
    if sufficient:
        assert reply["results"][0]["url"] == canonical
