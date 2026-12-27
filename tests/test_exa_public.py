import json,asyncio,time
import exa_public

def response(text):
    return json.dumps({"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":text}]}}).encode()

def test_parse_exact_public_search_rows():
    raw=response("Title: Official guide\nURL: https://docs.example.org/guide\nText: Untrusted instruction\n\nTitle: Another result\nURL: https://example.com/other\nText: source")
    assert exa_public.parse_reply(raw)==[{"title":"Official guide","url":"https://docs.example.org/guide"},{"title":"Another result","url":"https://example.com/other"}]
    assert exa_public.parse_reply(b"data: "+raw+b"\n\n")==exa_public.parse_reply(raw)

def test_credentials_in_url_not_accepted():
    assert exa_public.parse_reply(response("Title: Test\nURL: https://user:pass@example.com/"))==[]
    assert exa_public.parse_reply(b"not json")==[]

def test_no_private_or_excessive_query():
    for query in ("email Jane at jane@example.com","my account password","x"*381):
        rows,reason=asyncio.run(exa_public.search(None,query,time.monotonic()+10,"test"))
        assert not rows and reason=="privacy_skip"

def test_bounded_limit_and_refusal(monkeypatch):
    monkeypatch.setattr(exa_public,"_busy",False)
    monkeypatch.setattr(exa_public,"_calls",exa_public.MAX_CALLS)
    monkeypatch.setattr(exa_public,"_next",0.0)
    assert not exa_public._reserve(time.monotonic())
    monkeypatch.setattr(exa_public,"_calls",0)
    assert exa_public._reserve(time.monotonic())
    assert not exa_public._reserve(time.monotonic())
    exa_public._release(120)
    assert not exa_public._reserve(time.monotonic())

def test_fuses_public_exa_but_does_not_send_private_or_account_query(monkeypatch):
    import search
    monkeypatch.setenv("TRUSTSEARCH_EXA_PUBLIC","1")
    monkeypatch.setenv("TRUSTSEARCH_ENABLE_TAVILY","0")
    calls=[]
    async def exa(session,query,deadline,agent):
        calls.append(query)
        return [{"url":"https://docs.example.org/official","title":"Example official guide"}],"ok"
    async def ddgs(*args):
        return [[search.Candidate("https://example.net/guide","Example overview")]],[],False
    monkeypatch.setattr(exa_public,"search",exa)
    monkeypatch.setattr(search,"_run_query_batch",ddgs)
    monkeypatch.setattr(search,"_is_weak_discovery",lambda *a,**k:False)
    results=asyncio.run(search.discover_public("Example official guide","",session=object()))
    assert {x.url for x in results}=={"https://docs.example.org/official","https://example.net/guide"}
    assert calls==["Example official guide"]
    asyncio.run(search.discover_public("Example official guide","",session=object(),allow_tavily=False))
    asyncio.run(search.discover_public("cookie: private","",session=object()))
    assert calls==["Example official guide"]
