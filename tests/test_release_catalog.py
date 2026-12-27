from datetime import date
import release_catalog as rc
import extract

GO_INDEX='''<h2>go1.24.0 (released 2025-02-11)</h2><h2>go1.23.0 (released 2024-08-13)</h2>
<h2>go1.22.0 (released 2024-02-06)</h2><h2>go1.22.1 (released 2024-03-05)</h2>'''
URL='https://go.dev/blog/go1.23'
PAGE='''<html><title>Go 1.23 is released!</title><body><h1>The Go Blog</h1><h1>Go 1.23 is released!</h1><p>Go team 13 August 2024</p><p>Go 1.23 contains many new features.</p></body></html>'''

def test_release_selection_uses_cutoff_and_not_patch():
    rows=rc.parse_catalog('go',GO_INDEX)
    q='As of January 1, 2025, what were the two newest Go feature series initial stable release dates?'
    assert [x.version for x in rc.select(rows,q,today=date(2026,1,1))]==['1.23','1.22']
    assert not rc.select(rows,'When was first stable Go 1.22.1 released?',today=date(2026,1,1))
    assert not rc.select(rows,'As of 2099-01-01 two newest Go release series',today=date(2026,1,1))

def test_actual_page_proof_and_first_open(monkeypatch):
    monkeypatch.setenv('TRUSTSEARCH_RELEASE_CATALOG','1')
    p=rc.page_proof(URL,PAGE)
    assert p and p.stamp==date(2024,8,13)
    assert not rc.page_proof(URL.replace('go.dev','go.dev.evil.com'),PAGE)
    assert not rc.page_proof(URL,PAGE.replace('Go 1.23','Go 1.24'))
    doc=extract.extract_document_from_html(PAGE,URL)
    monkeypatch.setattr(extract,'_load_document',lambda *a,**kw:doc)
    q='As of January 1, 2025 what were the two newest Go stable release series dates?'
    out=extract._inspect_impl({'contract':'agent-search/1','url':URL,'query':q},enable_browser=False)
    assert out['outline'][0]['slice_id']=='official-release-proof'
    opened=extract._open_impl({'contract':'agent-search/1','url':URL,'slice_id':out['outline'][0]['slice_id']},enable_browser=False)
    assert 'Go 1.23' in opened['content'] and '13 August 2024' in opened['content']

def test_ruby_link_is_official_and_prerelease_excluded():
    raw='''<table><tr><td>Ruby 3.3.0</td><td>2023-12-25</td><td>download</td><td><a href="/en/news/2023/12/25/ruby-3-3-0-released/">more</a></td></tr>
    <tr><td>Ruby 3.4.0-preview</td><td>2024-10-01</td><td>download</td><td><a href="/en/news/2024/10/01/ruby-3-4-0-released/">more</a></td></tr></table>'''
    assert len(rc.parse_catalog('ruby',raw))==1
    assert not rc.parse_catalog('ruby',raw.replace('href="/en/news/','href="https://www.ruby-lang.org.evil.invalid/en/news/'))
