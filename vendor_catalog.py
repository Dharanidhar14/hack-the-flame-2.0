"""Discover source URLs from first-party public documentation directories.

The directory is only a lead generator. Returned URLs are independently
downloaded and ranked by TrustSearch; index snippets are never answer proof.
"""
import asyncio,re,time,threading
from collections import OrderedDict
from urllib.parse import urlsplit
import aiohttp

ROOT="https://developers.cloudflare.com/llms.txt"
HOST="developers.cloudflare.com"
MAX_BYTES=350_000
_LINK=re.compile(r"^\s*[-*]\s+\[([^\]\n]{1,180})\]\((https://[^)\s]{1,500})\)(?::\s*([^\n]{0,500}))?",re.M)
_TOK=re.compile(r"[a-z0-9]+")
_INTENTS={
 "pricing": ("pricing","billing","cost","costs","rates","fees"),
 "limits": ("limits","quotas","capacity","thresholds"),
 "isolation": ("data security","security model","security","encryption","isolation","compliance"),
}
_lock=threading.Lock()
_cache=OrderedDict()
_cooldown={}

def _words(s):
    return _TOK.findall(s.casefold())

def _url(u):
    p=urlsplit(u)
    if p.scheme!="https" or p.netloc!=HOST or p.query or p.fragment or "%" in p.path or ".." in p.path:return None
    return p

def product_index(root,query):
    words=_words(query)
    if "cloudflare" not in words:return None
    q=" "+" ".join(words)+" "
    hits=[]
    for label,url,_ in _LINK.findall(root):
        p=_url(url)
        if not p or not re.fullmatch(r"/[a-z0-9-]+/llms\.txt",p.path):continue
        tokens=_words(label)
        if tokens and " "+" ".join(tokens)+" " in q:
            hits.append((len(tokens),url))
    if not hits:return None
    longest=max(n for n,_ in hits)
    best={u for n,u in hits if n==longest}
    return next(iter(best)) if len(best)==1 else None

def leads(index,product_url,hint,candidate_cls):
    intents=_INTENTS.get(hint)
    p=_url(product_url)
    if not intents or not p:return []
    prefix=p.path.removesuffix("llms.txt")
    result=[]
    for title,url,desc in _LINK.findall(index):
        path=_url(url)
        if not path or not path.path.startswith(prefix) or not path.path.endswith("/index.md"):
            continue
        if not re.fullmatch(r"/(?:[a-zA-Z0-9_-]+/)+index\.md",path.path):continue
        normalized=" ".join(_words(title))
        segments=path.path.removesuffix("/index.md").split("/")
        leaf=segments[-1].replace("-"," ")
        weight=0
        for i,intent in enumerate(intents):
            if normalized==intent and (leaf==intent or intent in leaf):
                weight=max(weight,100-4*i)
            elif normalized==intent:
                weight=max(weight,70-4*i)
        if not weight:continue
        verified_url=url.removesuffix("index.md")
        result.append((weight,verified_url,title))
    result.sort(key=lambda x:(-x[0],x[1]))
    seen=set();out=[]
    for _,url,title in result:
        if url in seen:continue
        seen.add(url)
        # No untrusted markdown description is passed as proof.
        lead=candidate_cls(url,title)
        lead.verified_vendor_catalog=True
        out.append(lead)
        if len(out)==2:break
    return out

async def _load(session,url,deadline,agent):
    if not _url(url) or deadline-time.monotonic()<.2:return ""
    with _lock:
        item=_cache.get(url)
        if item and item[0]>time.monotonic():return item[1]
        if _cooldown.get(url,0)>time.monotonic():return ""
    try:
        async with asyncio.timeout(min(2.1,deadline-time.monotonic())):
            async with session.get(url,allow_redirects=False,headers={"User-Agent":agent,"Accept":"text/plain"}) as r:
                if r.status in (401,403,429,503):
                    delay=r.headers.get("Retry-After","")
                    with _lock:_cooldown[url]=time.monotonic()+max(60,min(900,int(delay))) if delay.isdigit() else time.monotonic()+120
                    return ""
                if r.status!=200 or (r.content_length or 0)>MAX_BYTES:return ""
                buf=bytearray()
                async for chunk in r.content.iter_chunked(16384):
                    if len(buf)+len(chunk)>MAX_BYTES:return ""
                    buf.extend(chunk)
        text=buf.decode("utf8")
        if not text.lstrip().startswith("# "):return ""
        with _lock:
            _cache[url]=(time.monotonic()+1800,text)
            while len(_cache)>48:_cache.popitem(last=False)
        return text
    except (TimeoutError,aiohttp.ClientError,OSError,UnicodeError,ValueError):
        return ""

async def resolve(session,query,hint,deadline,agent,candidate_cls):
    if hint not in _INTENTS or "cloudflare" not in _words(query):return []
    root=await _load(session,ROOT,deadline,agent)
    index_url=product_index(root,query)
    if not index_url:return []
    data=await _load(session,index_url,deadline,agent)
    return leads(data,index_url,hint,candidate_cls)
