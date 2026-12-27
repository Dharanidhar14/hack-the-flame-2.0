'''Bounded discovery from the upstream Git command documentation index.'''
import asyncio,re,threading,time
from urllib.parse import urlsplit
import aiohttp
from bs4 import BeautifulSoup

INDEX="https://git-scm.com/docs"
MAX_BYTES=500_000
_cache=(0,{})
_lock=threading.Lock()
# Explicit command spelling, rather than inferred query topics.
_CMD=re.compile(r"(?<![\w-])git(?:\s+|-)([a-z][a-z0-9-]{1,45})(?![\w-])",re.I)
_SKIP=re.compile(r"\b(?:gitlab|github|historical|as of|release date|release history|latest version|which version|(?:19|20)\d{2})\b",re.I)

def requested(query):
    if len(query)>400 or _SKIP.search(query):return ()
    names=tuple(dict.fromkeys(m[1].casefold() for m in _CMD.finditer(query)))
    return names if 1<=len(names)<=3 else ()

def parse(raw):
    soup=BeautifulSoup(raw,"lxml")
    rows={}
    for a in soup.find_all("a",href=True,limit=1500):
        href=a.get("href","")
        m=re.fullmatch(r"/docs/git-([a-z][a-z0-9-]{1,45})",href)
        if not m:continue
        command=m[1]
        label=" ".join(a.get_text(" ",strip=True).split())
        if label not in {command,"git-"+command}:continue
        if a.find_parent(["nav","footer","form","script","template"]):continue
        rows[command]="https://git-scm.com"+href
    return rows

async def _load(session,agent,deadline):
    global _cache
    with _lock:
        if _cache[0]>time.monotonic():return _cache[1]
    remaining=min(2.2,deadline-time.monotonic())
    if remaining<.25:return {}
    try:
        async with asyncio.timeout(remaining):
            async with session.get(INDEX,allow_redirects=False,headers={"User-Agent":agent,"Accept":"text/html"}) as response:
                if response.status!=200 or (response.content_length or 0)>MAX_BYTES:return {}
                data=bytearray()
                async for chunk in response.content.iter_chunked(16384):
                    if len(data)+len(chunk)>MAX_BYTES:return {}
                    data.extend(chunk)
        entries=await asyncio.to_thread(parse,bytes(data))
        if entries:
            with _lock:_cache=(time.monotonic()+1800,entries)
        return entries
    except (TimeoutError,aiohttp.ClientError,OSError,ValueError):return {}

async def resolve(session,query,deadline,agent,candidate_cls):
    names=requested(query)
    if not names:return []
    index=await _load(session,agent,deadline)
    # Reject incomplete multi-command resolution, leaving normal discovery intact.
    if not all(n in index for n in names):return []
    return [candidate_cls(index[n],"git-"+n) for n in names]
