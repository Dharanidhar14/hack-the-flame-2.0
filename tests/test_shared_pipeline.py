"""Original V4 shared-proof/deadline regression tests."""
import asyncio
import time
import httpx
import extract,search,server,shared_pipeline

URL='https://example.org/reference'
HTML='''<html><head><title>Harbor queue handbook</title></head><body><main>
<h1>Harbor queue handbook</h1><h2>Capacity</h2><p>The capacity controls the maximum number of waiting records. The default capacity is 48 records.</p>
<h2>Drain</h2><p>Drain waits until all admitted records are acknowledged. It does not wait for future records.</p>
<h2>Error reporting</h2><p>The acknowledge operation raises a CountError if the operation is repeated too many times.</p>
<h2>Overview</h2><p>Records go through an intake stage, then they reach a delivery stage. The guide covers the stages.</p></main></body></html>'''

def test_shared_first_open_combines_independent_facts(monkeypatch):
    monkeypatch.setenv('TRUSTSEARCH_SHARED_PIPELINE','1')
    d=extract.extract_document_from_html(HTML,URL)
    monkeypatch.setattr(extract,'_load_document',lambda *a,**kw:d)
    q='What does capacity control and what exception does acknowledge raise when repeated?'
    r=extract._inspect_impl({'contract':'agent-search/1','url':URL,'query':q},enable_browser=False)
    first=r['outline'][0]['slice_id']
    assert first.startswith('ep1:')
    o=extract._open_impl({'contract':'agent-search/1','url':URL,'slice_id':first},enable_browser=False)
    assert '48 records' in o['content'] and 'CountError' in o['content']
    monkeypatch.setenv('TRUSTSEARCH_SHARED_PIPELINE','0')
    assert extract._open_impl({'contract':'agent-search/1','url':URL,'slice_id':first},enable_browser=False)==o

def test_exact_class_method_preference_preserves_multi_method(monkeypatch):
    monkeypatch.setenv('TRUSTSEARCH_SHARED_PIPELINE','1')
    raw='''<h1>Reference</h1><h2>General lock information</h2><p>Lock release lock release lock release. Lock release and status may vary.</p>
    <dl><dt id="mod.Lock.release">release()</dt><dd><p>Release a Lock. Calling release on an unlocked Lock raises StateError.</p></dd>
    <dt id="mod.Lock.acquire">acquire()</dt><dd><p>Acquire a Lock. This waits until the resource is available.</p></dd>
    <dt id="mod.RLock.release">release()</dt><dd><p>Release a recursive lock when owned.</p></dd></dl>'''
    d=extract.extract_document_from_html(raw,URL)
    q='What does Lock release do on an unlocked lock?'
    r,o=extract.select_source_evidence(d,q)
    assert o[0].item.anchor=='mod.Lock.release'
    assert 'StateError' in o[0].item.content
    q2="What do Lock acquire and release do?"
    assert extract._unique_qualified_definition(extract._evidence(d.slices,q2),q2) is None

def test_shared_find_cached_document_matches_first_open(monkeypatch):
    monkeypatch.setenv('TRUSTSEARCH_SHARED_PIPELINE','1')
    monkeypatch.setenv('TRUSTSEARCH_ENABLE_TAVILY','0')
    async def official(*a,**kw):return [],[]
    async def catalog(*a,**kw):return {}
    async def discover(*a,**kw):return [search.Candidate(URL,'Harbor queue handbook')]
    async def download(session,address,account=None):return address,HTML
    monkeypatch.setattr(search.official,'resolve',official)
    monkeypatch.setattr(search.api_catalog,'lookup',catalog)
    monkeypatch.setattr(search,'discover_public',discover)
    monkeypatch.setattr(search,'download',download)
    extract._DOC_CACHE.clear()
    q='What does capacity control and what exception does acknowledge raise when repeated?'
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server.app),base_url='http://local') as c:
            async def post(path,p):
                res=await c.post(path,json={'contract':'agent-search/1',**p});return res.json()
            f=await post('/find',{'query':q,'role':None,'freshness':None})
            assert f['results'][0]['url']==URL
            # Actual /find verification populated the same public document cache
            # used by /inspect and /open. No second network fetch is needed.
            assert extract._cache_get((URL,extract._auth_fingerprint(None))) is not None
            i=await post('/inspect',{'url':URL,'query':q})
            o=await post('/open',{'url':URL,'slice_id':i['outline'][0]['slice_id']})
            assert '48 records' in o['content'] and 'CountError' in o['content']
            import re
            quote=re.search(r'“([^“”]+)”',f['results'][0]['why'])
            assert quote and quote[1] in o['content']
    asyncio.run(run())
    extract._DOC_CACHE.clear()

def test_hard_fetch_limit_preserves_fast_verified_page():
    cancelled=[]
    async def fast():return 'verified page'
    async def slow():
        try:await asyncio.sleep(5)
        finally:cancelled.append(True)
    async def check():
        start=time.monotonic()
        result=await search._gather_pages_until([fast(),slow()],start+.08)
        await asyncio.sleep(0)
        assert result==['verified page',None]
        assert time.monotonic()-start<.8 and cancelled
    asyncio.run(check())

def test_shared_verifier_ignores_private_or_dynamic():
    assert shared_pipeline.verify(URL+'?session=x',HTML,'capacity') is None
    assert shared_pipeline.verify(URL,'<html><body><script src="/app.js"></script><p>Loading results...</p></body></html>','capacity') is None

def test_pair_exact_catalog_page_keeps_source_definition(monkeypatch):
    import passage_plan
    monkeypatch.setenv("TRUSTSEARCH_SHARED_PIPELINE","1")
    def unexpected(*a,**kw):raise AssertionError("must preserve original section for exact separate object")
    monkeypatch.setattr(passage_plan,"choose",unexpected)
    doc=extract.extract_document_from_html("<html><main><h1>matplotlib.pyplot.example</h1><p>The input values are interpreted as unique measurements. Each measurement defines a plotted point.</p></main></html>","https://matplotlib.org/stable/api/_as_gen/matplotlib.pyplot.example.html")
    query="Compare matplotlib.pyplot.example input values and matplotlib.pyplot.other step positions."
    _, selected=extract.select_source_evidence(doc,query)
    assert selected and "unique measurements" in selected[0].item.content
