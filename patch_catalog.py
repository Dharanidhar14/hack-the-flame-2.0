"""Resolve current or explicit as-of stable release versions from official feeds.

The feed provides leads and selection metadata only. The cited release page
must independently contain the same version and publication date before it
can yield an authoritative result. No dates or versions are hardcoded.
"""
from dataclasses import dataclass
from datetime import date,datetime,timezone
import asyncio,json,re,time,threading
from urllib.parse import urlsplit,urljoin
import aiohttp
from lxml import html as lxml_html
import release_catalog as rc

INDEX={
 "python":"https://www.python.org/api/v2/downloads/release/?is_published=true&pre_release=false",
 "node":"https://nodejs.org/dist/index.json",
 "ruby":rc.INDEX["ruby"],
 "sqlite":rc.INDEX["sqlite"],
}
_cache={};_cooldown={};_lock=threading.Lock()
NAMES={"python":"Python","node":"Node.js","ruby":"Ruby","sqlite":"SQLite"}
VERSION=re.compile(r"(?<![\w.])v?(\d{1,3})\.(\d{1,3})(?:\.(\d{1,3}))?(?![\w.])",re.I)
CUT=re.compile(r"\b(?:as of|before|by)\s+("+rc._FULLDATE+r")\b",re.I)
LATEST=re.compile(r"\b(?:latest|newest|current|most recent)\b",re.I)
INTENT=re.compile(r"\b(?:release|released|releases|version|versions|patch|stable)\b",re.I)
EXCLUDE=re.compile(r"\b(?:initial|first|original|major|minor|feature release|lifecycle|end of life|support schedule|security support|security release|release candidate|alpha|beta|preview|prerelease|pre-release|two|both|pair|compare|versus|previous|prior|preceding)\b",re.I)
LTS=re.compile(r"\b(?:LTS|long[- ]term support)\b",re.I)
@dataclass(frozen=True)
class Selection:
    project:str
    cutoff:date
    family:tuple[int,...]
    lts:bool
    recent:bool
@dataclass(frozen=True)
class Row:
    project:str
    version:tuple[int,int,int]
    stamp:date
    url:str
    lts:bool=False
    @property
    def number(self):return ".".join(map(str,self.version))

def intent(query,today=None):
    today=today or datetime.now(timezone.utc).date()
    if not LATEST.search(query) or not INTENT.search(query) or EXCLUDE.search(query):return None
    found=[name for name,rx in (("python",r"\bpython\b"),("node",r"\bnode(?:\.js|js)?\b"),("ruby",r"\bruby\b"),("sqlite",r"\bsqlite\b")) if re.search(rx,query,re.I)]
    if len(found)!=1:return None
    lts=bool(LTS.search(query))
    if lts and found[0]!="node":return None
    m=CUT.search(query)
    if re.search(r"\b(?:as of|before|by)\b",query,re.I) and not m:return None
    cutoff=rc._date(m[1]) if m else today
    if not cutoff or cutoff>today:return None
    if m and re.match(r"before\b",m[0],re.I):
        from datetime import timedelta
        cutoff-=timedelta(days=1)
    family=()
    plain=CUT.sub("",query)
    mx=re.findall(r"(?<![\w.])v?(\d{1,3})\.x\b",plain,re.I)
    versions=list(VERSION.finditer(plain))
    if len(mx)+len(versions)>1:return None
    if mx:family=(int(mx[0]),)
    if versions:
        v=versions[0]
        if v[3] is not None:return None
        family=(int(v[1]),int(v[2]))
    recent=bool(re.search(r"\bmost recent release\b",query,re.I))
    return Selection(found[0],cutoff,family,lts,recent)

def _row(project,n,stamp,url,lts=False):
    if not n or not stamp:return None
    m=re.fullmatch(r"(\d{1,3})\.(\d{1,3})(?:\.(\d{1,3}))?",n)
    if not m:return None
    v=(int(m[1]),int(m[2]),int(m[3] or 0))
    return Row(project,v,stamp,url,bool(lts))

def _safe_href(project,url,version):
    try:
        p=urlsplit(url)
        if p.scheme!="https" or p.query or p.fragment or p.username or p.password:return False
        a,b,c=version
        if project=="python":return p.netloc=="www.python.org" and p.path==f"/downloads/release/python-{a}{b}{c}/"
        if project=="node":return p.netloc=="nodejs.org" and p.path==f"/en/blog/release/v{a}.{b}.{c}"
        if project=="ruby":return p.netloc in {"www.ruby-lang.org","ruby-lang.org"} and bool(re.fullmatch(rf"/en/news/\d{{4}}/\d{{2}}/\d{{2}}/ruby-{a}-{b}-{c}-released/",p.path))
        if project=="sqlite":return p.netloc in {"www.sqlite.org","sqlite.org"} and p.path in {f"/releaselog/{a}_{b}_{c}.html",*( [f"/releaselog/{a}_{b}.html"] if c==0 else [])}
    except ValueError:return False
    return False

def parse(project,data):
    if not isinstance(data,str) or len(data)>1_500_000:return []
    rows=[]
    try:
        if project in {"python","node"}:
            src=json.loads(data)
            if not isinstance(src,list):return []
            for item in src:
                if not isinstance(item,dict):continue
                if project=="python":
                    if item.get("is_published") is not True or item.get("pre_release") is not False:continue
                    m=re.fullmatch(r"Python (\d+\.\d+\.\d+)",str(item.get("name","")))
                    if not m:continue
                    slug=item.get("slug")
                    if not isinstance(slug,str) or not re.fullmatch(r"python-\d+",slug):continue
                    n=m[1];u="https://www.python.org/downloads/release/"+slug+"/";d=rc._date(str(item.get("release_date",""))[:10]);lts=False
                else:
                    m=re.fullmatch(r"v(\d+\.\d+\.\d+)",str(item.get("version","")))
                    if not m:continue
                    n=m[1];u="https://nodejs.org/en/blog/release/v"+n;d=rc._date(str(item.get("date","")));lts=isinstance(item.get("lts"),str) and bool(item["lts"])
                r=_row(project,n,d,u,lts)
                if r and _safe_href(project,u,r.version):rows.append(r)
        elif project in {"ruby","sqlite"}:
            root=lxml_html.fromstring(data,parser=lxml_html.HTMLParser(no_network=True,recover=True))
            for row in root.xpath("//table//tr"):
                cols=row.xpath("./td")
                if len(cols)<2:continue
                txt=lambda i:" ".join(cols[i].text_content().split())
                if project=="ruby":
                    if len(cols)<4:continue
                    m=re.fullmatch(r"Ruby (\d+\.\d+\.\d+)",txt(0))
                    if not m:continue
                    n=m[1];d=rc._date(txt(1));links=cols[-1].xpath(".//a[@href]")
                else:
                    n=txt(1);d=rc._date(txt(0));links=cols[1].xpath(".//a[@href]")
                u=urljoin(INDEX[project],links[0].get("href")) if links else ""
                r=_row(project,n,d,u)
                if r:
                    # Keep unavailable rows in chronology so we never
                    # misrepresent an older linked release as the newest.
                    rows.append(r if _safe_href(project,u,r.version) else Row(project,r.version,r.stamp,"",r.lts))
    except (ValueError,TypeError,lxml_html.etree.ParserError):return []
    return rows

def pick(rows,selection):
    candidates=[r for r in rows if r.project==selection.project and r.stamp<=selection.cutoff and r.version[:len(selection.family)]==selection.family and (not selection.lts or r.lts)]
    if not candidates:return None
    best=max(candidates,key=(lambda r:(r.stamp,r.version)) if selection.recent else (lambda r:(r.version,r.stamp)))
    return best if best.url and _safe_href(best.project,best.url,best.version) else None

async def _load(session,url,deadline,agent):
    if url not in INDEX.values() or deadline-time.monotonic()<.3:return ""
    with _lock:
        cached=_cache.get(url)
        if cached and cached[0]>time.monotonic():return cached[1]
        if _cooldown.get(url,0)>time.monotonic():return ""
    try:
        async with asyncio.timeout(min(2.8,deadline-time.monotonic())):
            async with session.get(url,allow_redirects=False,headers={"User-Agent":agent,"Accept":"application/json,text/html"}) as r:
                if r.status in (401,403,429,503):
                    with _lock:_cooldown[url]=time.monotonic()+120
                    return ""
                if r.status!=200 or (r.content_length or 0)>1_500_000:return ""
                data=bytearray()
                async for ch in r.content.iter_chunked(16384):
                    if len(data)+len(ch)>1_500_000:return ""
                    data.extend(ch)
        decoded=data.decode("utf8")
        with _lock:_cache[url]=(time.monotonic()+900,decoded)
        return decoded
    except (TimeoutError,OSError,aiohttp.ClientError,UnicodeError,ValueError):return ""

async def resolve(session,query,deadline,agent,candidate_cls):
    sel=intent(query)
    if not sel:return []
    row=pick(await asyncio.to_thread(parse,sel.project,await _load(session,INDEX[sel.project],deadline,agent)),sel)
    if not row:return []
    lead=candidate_cls(row.url,f"{NAMES[row.project]} {row.number} release",published=row.stamp)
    lead.patch_release=row
    return [lead]

_DATE_LITERAL=re.compile(r"\d{4}-\d{2}-\d{2}|[A-Za-z]{3,9}\.?\s+\d{1,2},?\s+\d{4}|\d{1,2}\s+[A-Za-z]{3,9}\.?\s+\d{4}",re.I)
def _page_project(url):
    try:p=urlsplit(url)
    except ValueError:return None
    if p.scheme!="https" or p.query or p.fragment or p.username or p.password:return None
    for project,hosts,pattern in [
        ("python",{"www.python.org"},r"/downloads/release/python-\d+/"),
        ("node",{"nodejs.org"},r"/en/blog/release/v\d+\.\d+\.\d+"),
        ("ruby",{"www.ruby-lang.org","ruby-lang.org"},r"/en/news/\d{4}/\d{2}/\d{2}/ruby-\d+-\d+-\d+-released/"),
        ("sqlite",{"www.sqlite.org","sqlite.org"},r"/releaselog/\d+_\d+(?:_\d+)?\.html")]:
        if p.netloc in hosts and re.fullmatch(pattern,p.path):return project
    return None

def proof(url,data):
    project=_page_project(url)
    if not project or not isinstance(data,str) or len(data)>1_500_000:return None
    try:
        root=lxml_html.fromstring(data,parser=lxml_html.HTMLParser(no_network=True,recover=True))
        headings=[]
        for h in root.xpath("//h1|//h2")[:40]:
            t=" ".join(h.text_content().split())
            m=re.search(r"(?<![\w.])(\d+\.\d+\.\d+)(?![\w.-])",t)
            if not m or not re.match(re.escape(NAMES[project])+r"\b",t,re.I) or re.search(r"\b(?:beta|alpha|preview|release candidate)\b",t,re.I):continue
            if _safe_href(project,url,tuple(map(int,m[1].split(".")))):
                headings.append((h,t,m[1]))
        if len(headings)!=1:return None
        heading,title,number=headings[0]
        literals=[]
        if project=="sqlite":literals=[title]
        elif project=="node":
            literals=[" ".join(h.text_content().split()) for h in root.xpath("//h2")[:4]]
            literals=[x for x in literals if number in x and re.match(r"^\d{4}-\d{2}-\d{2},\s+Version\b",x,re.I)]
        elif project=="python":
            literals=[" ".join(x.text_content().split()) for x in root.xpath("//p")[:25]]
            literals=[x for x in literals if re.match(r"^Release date\s*:",x,re.I)]
        elif project=="ruby":
            # The immediate announcement author/date, not later unrelated
            # announcement cards on the same public page.
            post=[ " ".join(x.text_content().split()) for x in heading.getparent().xpath(".//p")[:6] ]
            literals=[x for x in post if re.match(r"^Posted by .+ on ",x,re.I)][:1]
        found={}
        for text in literals:
            if len(text)>220:continue
            for match in _DATE_LITERAL.finditer(text):
                stamp=rc._date(re.sub(r"([A-Za-z]{3,9})\.",r"\1",match[0]))
                if stamp and stamp<=datetime.now(timezone.utc).date():found[stamp]=text
        if len(found)!=1:return None
        stamp,literal=next(iter(found.items()))
        return rc.PageProof(project,number,stamp,title,literal)
    except (ValueError,TypeError,AttributeError,lxml_html.etree.ParserError):return None
