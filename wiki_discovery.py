"""Optional public encyclopedia fallback. Search excerpts are never evidence."""
import asyncio,json,re,time
from urllib.parse import quote
import aiohttp

ENDPOINT="https://api.wikimedia.org/core/v1/wikipedia/en/search/page"
_MAX=100_000
_ENTITY=re.compile(r"\b[A-Z][A-Za-z0-9'’-]*(?:\s+(?:(?:of|the|de|la|in|and|for)\s+)?[A-Z][A-Za-z0-9'’-]*)*")
_QUESTION=re.compile(r"\b(?:who|where|when|which|what|how (?:many|much|long|high|deep|old|far))\b",re.I)
_SKIP=re.compile(r"\b(?:api|documentation|sdk|rfc|pep|function|method|class|library|version|release|parameter|operator|command|configure|exception|error|source code|github|current|latest|newest|today|now|recent|account|password|private|personal|email|phone|address|login|my|our|residence|contact|lives?|pricing|cost|tax|medical|legal|law|finance)\b",re.I)
_FILLER={"when","where","what","which","who","how","the","a","an","is","was","were","did","does","do","tell","give","find","show"}
_NAV={"category","template","special","help","file","portal","talk","wikipedia","user","draft","module","mediawiki"}
def words(s):
    return set(re.findall(r"[a-z0-9]+",s.casefold()))-_FILLER

def public_entity(query):
    if len(query)>240 or not _QUESTION.search(query) or _SKIP.search(query):return None
    if re.search(r"https?://|@|\b\w+\.\w+\b|\\|\b\d{4,}\b",query):return None
    options=[]
    for m in _ENTITY.finditer(query):
        t=re.sub(r"(?i)'s$|’s$","",m[0]).strip()
        while t and t.split()[0].casefold() in _FILLER:
            t=" ".join(t.split()[1:])
        if not t or len(t)>100:continue
        count=len(words(t))
        if count<2:continue
        options.append((count,len(t),-m.start(),t))
    return max(options)[-1] if options else None

def candidates(data,entity,candidate_cls):
    try:pages=json.loads(data).get("pages",[])
    except (ValueError,AttributeError,TypeError):return []
    if not isinstance(pages,list):return []
    asked=words(entity)
    if not asked:return []
    out=[]
    for position,p in enumerate(pages[:6]):
        if not isinstance(p,dict):continue
        title=p.get("title");key=p.get("key")
        if not isinstance(title,str) or not isinstance(key,str) or not 1<=len(key)<=180 or len(title)>180:continue
        if ":" in key or "/" in key or "\\" in key or "%" in key or key.casefold().endswith("(disambiguation)"):continue
        if key.split("_",1)[0].casefold() in _NAV:continue
        ts=words(title)
        if not ts or not asked&ts:continue
        overlap=len(asked&ts)
        if ts==asked:score=100
        elif ts<=asked and position==0:score=80+overlap
        elif asked<=ts and position<=1:score=65+overlap
        else:continue
        out.append((score,-position,"https://en.wikipedia.org/wiki/"+quote(key,safe="_()'-.,"),title))
    if not out:return []
    best=max(out)
    lead=candidate_cls(best[2],best[3])
    lead.wiki_public_reference=True
    return [lead]

async def resolve(session,query,deadline,agent,candidate_cls):
    entity=public_entity(query)
    if not entity or deadline-time.monotonic()<.2:return []
    try:
        async with asyncio.timeout(min(2.4,deadline-time.monotonic())):
            async with session.get(ENDPOINT,params={"q":entity,"limit":"6"},allow_redirects=False,headers={"User-Agent":agent,"Accept":"application/json"}) as r:
                if r.status!=200 or (r.content_length or 0)>_MAX:return []
                data=bytearray()
                async for chunk in r.content.iter_chunked(8192):
                    if len(data)+len(chunk)>_MAX:return []
                    data.extend(chunk)
        return candidates(data.decode("utf8"),entity,candidate_cls)
    except (TimeoutError,OSError,aiohttp.ClientError,UnicodeError,ValueError):return []
