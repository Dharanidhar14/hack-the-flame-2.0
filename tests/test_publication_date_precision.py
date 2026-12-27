"""Date provenance and conservative month-only freshness."""
from datetime import date
from yarl import URL
import search

def page(content):
    return search.read_page("<html><body><main><h1>Orchid pump calibration guide</h1>"+content+"<p>Orchid pump calibration pressure is 91 kPa.</p></main></body></html>")

def score(p, *, today=date(2026,12,27), age=None, listing=None):
    return search.rank(search.Candidate("https://manual.example/guide","Orchid pump calibration guide",published=listing),
                       p,search.Topic("Orchid pump calibration pressure"),set(),today,age)

def test_explicit_month_publication_not_reference_date():
    p=page('<dl><dt>Published:</dt><dd><time class="published" datetime="2026-11">November 2026</time></dd></dl><section id="references"><time class="refDate" datetime="2012-03-29">March 29, 2012</time></section>')
    assert p.published is None
    assert p.published_month==date(2026,11,1)
    item=score(p,age=60)
    assert item and item[1]["date"] is None
    assert score(p,age=30) is None

def test_unrelated_provider_date_cannot_override_authoritative_month():
    p=page('<time class="published" datetime="2026-01">January 2026</time>')
    assert score(p,age=30,listing=date(2026,12,26)) is None
    assert score(p,listing=date(2026,1,13))[1]["date"]=="2026-01-13"

def test_reference_time_never_counts_as_document_date():
    p=page('<section id="references"><time class="refDate" datetime="2026-12-26">December 26, 2026</time></section>')
    assert p.published is None
    assert score(p,age=7) is None

def test_explicit_future_month_is_excluded():
    p=page('<time class="published" datetime="2027-02">February 2027</time><time class="refDate" datetime="2026-12-26">December 26, 2026</time>')
    assert score(p) is None

def test_explicit_day_remains_exact():
    p=page('<time class="published" datetime="2026-12-24">December 24, 2026</time>')
    assert p.published==date(2026,12,24)
    assert score(p,age=7)[1]["date"]=="2026-12-24"

def test_unmarked_month_time_does_not_gain_publication_authority():
    p=page('<p>Next planned event: <time datetime="2026-12">December 2026</time></p>')
    assert p.published is None
    assert p.published_month is None
    assert score(p,age=30) is None
