"""Bounded, first-party documentation catalog navigation for public product queries."""
import asyncio
import re
import time
import threading
from collections import OrderedDict
import aiohttp

GITHUB = "https://docs.github.com/api/pagelist/en/free-pro-team@latest"
VERCEL = "https://vercel.com/docs/sitemap.md"
MAX_BYTES = 1_100_000
_PATH = re.compile(r"/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+")
_MD = re.compile(r"^\s*- \[([^\]\r\n]{1,180})\]\((/docs/[a-zA-Z0-9_/-]{1,400})\)\s*\|", re.M)
_WORD = re.compile(r"[a-z0-9]+")
_ROLE = {
    "pricing": {"pricing": 8, "billing": 6, "cost": 3, "costs": 3},
    "limits": {"limits": 8, "limitations": 8, "quotas": 6, "capacity": 3},
    "isolation": {"security": 8, "secure": 6, "encryption": 6, "isolation": 5},
}
_GENERIC = set("please what is are tell me about the a an overview describe explain information details general product service show".split())
_cache = OrderedDict()
_cooldown = {}
_lock = threading.Lock()

def terms(text):
    return _WORD.findall(text.casefold())

def request_product(query):
    if not re.fullmatch(r"[A-Za-z0-9\s-]{1,100}[?]?", query.strip()):
        return None
    w = [t for t in terms(query) if t not in _GENERIC]
    if not 2 <= len(w) <= 4 or w[0] not in {"github", "vercel"}:
        return None
    if any(x in set().union(*_ROLE.values()) or x in {"latest","current","compare","versus","and","or","vs","private","account"} or x.isdigit() for x in w[1:]):
        return None
    return w[0], tuple(w[1:])

def candidates(data, brand, product, hint, candidate_cls):
    role = _ROLE.get(hint)
    if not role or brand not in {"github", "vercel"}:
        return []
    rows = []
    if brand == "github":
        for path in data.splitlines():
            if path.startswith("/en/") and len(path) <= 450 and _PATH.fullmatch(path):
                rows.append((path.rsplit("/",1)[-1].replace("-"," "), path))
    elif data.startswith("# Vercel documentation"):
        rows = [(title,path) for title,path in _MD.findall(data) if _PATH.fullmatch(path)]
    paths={path for _,path in rows}
    category_paths={path.rsplit("/",1)[0] for path in paths}
    picked = {}
    subject = "-".join(product)
    for title,path in rows:
        segments = path.strip("/").split("/")
        words = set(terms(title+" "+path))
        leaf = set(terms(segments[-1]))
        title_words = set(terms(title))
        # A whole product segment is required, except the documented GitHub
        # product billing hierarchy which names the product at its leaf.
        direct = len(segments) > 2 and segments[1] == subject
        billing = brand == "github" and segments[:4] == ["en","billing","concepts","product-billing"] and segments[-1] == "github-"+subject
        if not (direct or billing) or not set(product) <= words:
            continue
        if brand=="github" and path in category_paths:
            continue
        if words & {"legacy","deprecated","troubleshooting","examples","example","tutorials","migration","migrate"}:
            continue
        facet = max((value for key,value in role.items() if key in leaf|title_words), default=0)
        if billing and hint == "pricing":
            facet = 9
        if not facet:
            continue
        # Reference/concept pages beat setup steps and peripheral subpages.
        score = 3*facet - 1.3*(len(segments)-2) + (3 if "reference" in segments else 0) + (2 if "concepts" in segments else 0)
        if words & {"how","configuring","managing","logs","monitor","troubleshoot","using"}:
            score -= 8
        if segments[-1] in role:
            score += 5
        host = "https://docs.github.com" if brand == "github" else "https://vercel.com"
        picked[host+path] = (score,title)
    out=[]
    for u,(score,title) in sorted(picked.items(),key=lambda item:(-item[1][0],item[0]))[:2]:
        lead=candidate_cls(u,title)
        lead.verified_vendor_catalog=True
        out.append(lead)
    return out

async def _load(session, url, deadline, agent):
    if url not in {GITHUB,VERCEL} or deadline-time.monotonic()<.25:
        return ""
    with _lock:
        cached=_cache.get(url)
        if cached and cached[0]>time.monotonic():return cached[1]
        if _cooldown.get(url,0)>time.monotonic():return ""
    try:
        async with asyncio.timeout(min(2.5, deadline-time.monotonic())):
            async with session.get(url,allow_redirects=False,headers={"User-Agent":agent,"Accept":"text/plain"}) as r:
                if r.status in (401,403,429,503):
                    with _lock:_cooldown[url]=time.monotonic()+120
                    return ""
                if r.status!=200 or (r.content_length or 0)>MAX_BYTES:return ""
                buf=bytearray()
                async for chunk in r.content.iter_chunked(16384):
                    if len(buf)+len(chunk)>MAX_BYTES:return ""
                    buf.extend(chunk)
        data=buf.decode("utf8")
        if url==GITHUB and not data.startswith("/en\n"):return ""
        if url==VERCEL and not data.startswith("# Vercel documentation"):return ""
        with _lock:_cache[url]=(time.monotonic()+1800,data)
        return data
    except (TimeoutError,aiohttp.ClientError,OSError,UnicodeError,ValueError):
        return ""

async def resolve(session, query, hint, deadline, agent, candidate_cls):
    parsed=request_product(query)
    if not parsed or hint not in _ROLE:return []
    brand,product=parsed
    data=await _load(session,GITHUB if brand=="github" else VERCEL,deadline,agent)
    return candidates(data,brand,product,hint,candidate_cls)
