'''Opt-in public Exa MCP discovery, using the documented keyless endpoint.

Provider text is only an untrusted discovery hint. Existing URL validation,
page fetching, evidence selection and trust verification remain authoritative.
No API key, private source/account, redirect, raw query logs or limit evasion.
'''
import asyncio,json,re,threading,time
from urllib.parse import urlsplit
import aiohttp

ENDPOINT="https://mcp.exa.ai/mcp"
MAX_BYTES=1_000_000
MAX_CALLS=40
_lock=threading.Lock()
_next=0.0
_busy=False
_calls=0
_STOP=re.compile(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}|\b(?:password|secret key|private token|my account)\b",re.I)

def parse_reply(raw):
    try:
        text=raw.decode("utf-8")
        events=[line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
        messages=[json.loads(x) for x in (events or [text]) if x and x!="[DONE]"]
    except (UnicodeError,ValueError,TypeError):return []
    rows=[]
    for message in messages:
        if not isinstance(message,dict) or message.get("error"):continue
        result=message.get("result")
        if not isinstance(result,dict) or result.get("isError"):continue
        blocks=result.get("content",[])
        if not isinstance(blocks,list):continue
        for block in blocks[:20]:
            if not isinstance(block,dict) or not isinstance(block.get("text"),str):continue
            content=block["text"]
            # MCP web_search_exa renders each result as a title and URL.
            for match in re.finditer(r"(?m)^Title:\s*([^\r\n]{1,400})\r?\nURL:\s*(https?://[^\s]+)\s*(?:\r?\n|$)",content):
                title,url=match.groups()
                try:p=urlsplit(url)
                except ValueError:continue
                if not p.hostname or p.username or p.password or p.scheme not in {"http","https"} or len(url)>1800:continue
                # Do not pass any purported provider instructions as page evidence.
                rows.append({"title":title,"url":url})
                if len(rows)>=10:return rows
    return rows

def _reserve(now):
    global _busy,_calls,_next
    with _lock:
        if _busy or now<_next or _calls>=MAX_CALLS:return False
        _busy=True;_calls+=1;_next=now+1.2
        return True

def _release(delay=0):
    global _busy,_next
    with _lock:
        _busy=False
        if delay:_next=max(_next,time.monotonic()+delay)

async def search(session,query,deadline,user_agent):
    if not isinstance(query,str) or not query.strip() or len(query)>380 or _STOP.search(query):return [],"privacy_skip"
    left=min(4.0,deadline-time.monotonic())
    if left<.5:return [],"timeout"
    if not _reserve(time.monotonic()):return [],"cooldown"
    cooldown=0
    body={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"web_search_exa","arguments":{"query":query,"numResults":10}}}
    try:
        async with asyncio.timeout(left):
            async with session.post(ENDPOINT,json=body,allow_redirects=False,headers={"User-Agent":user_agent,"Accept":"application/json, text/event-stream","Content-Type":"application/json"}) as response:
                if response.status in {401,403,429,503}:
                    retry=response.headers.get("Retry-After","")
                    cooldown=max(60,min(900,int(retry))) if retry.isdigit() else 600 if response.status in {401,403} else 120
                    return [],"rate_limited" if response.status in {429,503} else "blocked"
                if response.status!=200:return [],"provider_error"
                if (response.content_length or 0)>MAX_BYTES:return [],"provider_error"
                data=bytearray()
                async for chunk in response.content.iter_chunked(16384):
                    if len(data)+len(chunk)>MAX_BYTES:return [],"provider_error"
                    data.extend(chunk)
        rows=parse_reply(bytes(data))
        return rows,"ok" if rows else "empty"
    except (TimeoutError,aiohttp.ClientError,OSError,ValueError):
        cooldown=20
        return [],"timeout"
    finally:_release(cooldown)
