"""Check that a historical release remains a warning-bearing primary source."""

from datetime import date, timedelta

import pytest

import search
from test_official_shortcut_coverage import _run_find, clean_state

STAMP = date(2021, 5, 7)


def release(version="4.6.1", *, stamp=STAMP, title=None, final=None):
    name = "Orchid " + version
    url = "https://orchid.example/downloads/release/" + version + "/"
    lead = search.Candidate(url, name, published=stamp)
    page = search.read_page(
        f"<main><h1>{title or name}</h1><p>{name} has been superseded by Orchid 5.0.</p>"
        f"<p>The release date of {name} was May 7, 2021.</p></main>")
    page.final_url = final or url
    assert page.replaced and page.superseded
    return lead, page


def results(q, lead, page, max_age=None):
    return search.rerank(q, search.Topic(q), set(), max_age, False, [lead], [page])["results"]


def test_exact_release_requires_provenance_and_keeps_warning():
    q = "When was Orchid 4.6.1 released?"
    lead, page = release()
    assert not results(q, lead, page)
    search._mark_release(lead, page)
    assert "Possibly superseded." in results(q, lead, page)[0]["why"]
    assert not results(q, lead, page, 30)


@pytest.mark.parametrize("q", [
    "What is the latest release of Orchid 4.6.1?",
    "Current Orchid release date",
    "Is Orchid 4.6.1 the current version?",
    "When was Orchid 4.6.10 released?",
    "When was Orchid 4.6.1rc2 released?",
    "What is the initial stable release date for Orchid 4.6?",
    "Release date of Lotus 4.6.1",
    "Orchid release as of 2021-05-06",
    "Orchid 4.6.1 release as of 2021-02-30",
])
def test_wrong_target_or_current_intent_does_not_opt_in(q):
    lead, page = release()
    search._mark_release(lead, page)
    assert not results(q, lead, page)


def test_as_of_is_inclusive_and_only_allows_known_dates():
    lead, page = release()
    search._mark_release(lead, page)
    assert results("Orchid release as of 2021-05-07", lead, page)
    assert results("Orchid release as of May 8, 2021", lead, page)
    assert not results("Orchid release as of May 6, 2021", lead, page)
    undated, unknown = release(stamp=None)
    search._mark_release(undated, unknown)
    assert not results("Orchid release as of 2021-05-07", undated, unknown)


def test_initial_stable_is_not_a_patch_or_preview():
    q = "When was the first stable release of Orchid 4.6?"
    for version in ("4.6.0", "4.6.1", "4.6.0-rc1", "4.6.0b1"):
        lead, page = release(version)
        search._mark_release(lead, page)
        assert bool(results(q, lead, page)) == (version == "4.6.0")


@pytest.mark.parametrize("changes", [
    {"title": "Orchid 4.6.2"}, {"title": "Orchid 4.6.1 beta"},
    {"final": "https://orchid.example.evil.invalid/downloads/release/4.6.1/"},
    {"final": "https://orchid.example/downloads/release/4.6.2/"},
    {"stamp": date.today() + timedelta(days=2)},
])
def test_no_unverified_or_future_exception(changes):
    lead, page = release(**changes)
    search._mark_release(lead, page)
    assert not results("Orchid 4.6.1 release date", lead, page)


def test_release_pair_satisfies_official_gate_only_with_both_fetched(monkeypatch):
    q = "Compare release dates of Orchid 4.6.1 and 4.6.2"
    leads = [release(v)[0] for v in ("4.6.1", "4.6.2")]
    pages = {l.url: f"<h1>{l.title}</h1><p>This version is superseded by Orchid 5.0.</p>"
                    f"<p>The release date of {l.title} was May 7, 2021.</p>" for l in leads}
    hits, public = _run_find(monkeypatch, query=q, off_leads=leads, off_used=["fixture"],
                             public_leads=[], pages=pages)
    assert {h["url"] for h in hits} == set(pages) and not public
    pages.pop(leads[1].url)
    _, public = _run_find(monkeypatch, query=q, off_leads=leads, off_used=["fixture"],
                          public_leads=[], pages=pages)
    assert public == [q]
