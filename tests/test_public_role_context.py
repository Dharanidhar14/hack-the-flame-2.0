import role_context as ctx
import extract,server

URL="https://docs.orchid.example/queue"
Q="Orchid Queue"
HTML='''<html><title>Orchid Queue</title><main><h1>Orchid Queue</h1>
<p>Orchid Queue is a service for processing messages.</p>
<h2>Throughput</h2><p>Orchid Queue supports a maximum of 200 requests per second.</p>
<h2>Monthly billing</h2><table><tr><th>Resource</th><th>Included each month</th></tr>
<tr><td>Storage</td><td>3 GB per month</td></tr><tr><td>Operations</td><td>500 requests per month</td></tr></table>
<h2>Encryption</h2><p>Orchid Queue objects are encrypted at rest using dedicated service keys and protected by access controls.</p></main></html>'''

def test_role_handoff_selects_real_mixed_page_evidence(monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setenv("TRUSTSEARCH_PUBLIC_ROLE_CONTEXT","1")
    monkeypatch.setenv("TRUSTSEARCH_ROLE_FACETS","1")
    ctx._DATA.clear()
    doc=extract.extract_document_from_html(HTML,URL)
    monkeypatch.setattr(extract,"_load_document",lambda *a,**kw:doc)
    async def find(*a):return {"results":[{"url":URL}]}
    monkeypatch.setattr(server,"find",find)
    c=TestClient(server.app)
    def post(p,**kw):return c.post(p,json={"contract":"agent-search/1",**kw}).json()
    for role,fact in [("CFO","3 GB per month"),("SRE","200 requests per second"),("CISO","encrypted at rest")]:
        ctx._DATA.clear()
        post("/find",query=Q,role=role,freshness=None)
        ins=post("/inspect",url=URL,query=Q)
        o=post("/open",url=URL,slice_id=ins["outline"][0]["slice_id"])
        assert fact in o["content"]
    ctx._DATA.clear()

def test_conflict_and_neutral_abstain():
    ctx._DATA.clear()
    p={"query":Q,"role":"finance"};r={"results":[{"url":URL}]}
    ctx.remember(p,r); assert ctx.lookup({"url":URL,"query":Q})=="finance"
    ctx.remember({**p,"role":"security"},r)
    assert ctx.lookup({"url":URL,"query":Q}) is None
    ctx._DATA.clear();ctx.remember(p,r);ctx.remember({**p,"role":None},r)
    assert ctx.lookup({"url":URL,"query":Q}) is None

def test_private_requests_never_remember():
    ctx._DATA.clear()
    r={"results":[{"url":URL}]}
    ctx.remember({"query":Q,"role":"finance","account":None},r)
    ctx.remember({"query":Q,"role":"finance","source":None},r)
    ctx.remember({"query":"jane@example.com","role":"finance"},r)
    assert not ctx._DATA
    assert ctx.category("finance security") is None
