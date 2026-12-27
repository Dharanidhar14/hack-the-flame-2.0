"""Official date-aware release series: independent index adapters.

Parses published version/date associations from vendor release-history pages.
No release dates, benchmark answers or per-version answer lists are embedded.
Candidate announcement pages are still fetched/verified before ranking.
"""
from __future__ import annotations
import asyncio
from dataclasses import dataclass
from datetime import date
import re
from urllib.parse import urljoin,urlsplit

import aiohttp
from bs4 import BeautifulSoup
from yarl import URL
import http_identity
from dateutil.parser import parse

INDEX={
 "go":"https://go.dev/doc/devel/release",
 "ruby":"https://www.ruby-lang.org/en/downloads/releases/",
 "sqlite":"https://www.sqlite.org/chronology.html",
 "rust":"https://doc.rust-lang.org/stable/releases.html",
 "postgres":"https://www.postgresql.org/support/versioning/",
 "django":"https://www.djangoproject.com/download/",
}
NAMES={"go":"Go","ruby":"Ruby","sqlite":"SQLite","rust":"Rust","postgres":"PostgreSQL","django":"Django"}
_FULLDATE=r"(?:\d{4}-\d{2}-\d{2}|[A-Za-z]{3,9}\s+\d{1,2},?\s+\d{4}|\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4})"
_CUTOFF=re.compile(r"\b(?:as of|before|by)\s+("+_FULLDATE+r")\b",re.I)
_VERSION=re.compile(r"(?<![\w.])v?(\d{1,3})\.(\d{1,3})(?:\.(\d{1,3}))?(?![\w.])",re.I)

@dataclass(frozen=True)
class Release:
    project:str
    series:tuple[int,...]
    version:str
    stamp:date
    url:str
    index:str
    lts:bool=False

def _date(s):
    if not isinstance(s,str) or not re.fullmatch(_FULLDATE,s.strip(),re.I):return None
    try:return parse(s.strip(),fuzzy=False).date()
    except (ValueError,OverflowError):return None

def project_for(query):
    if not re.search(r"\b(?:release|released|releases|version|versions|series|stable|lts)\b",query,re.I):return None
    if not re.search(r"\b(?:initial|first|original|series|lts|long[- ]term|feature|major|minor|as of|release dates?)\b",query,re.I) and not _VERSION.search(query):return None
    if re.search(r"\b(?:patch|maintenance|pre[- ]?release|beta|alpha|release candidate)\b",query,re.I) and not re.search(r"\b(?:not|excluding|rather than)\s+(?:a\s+)?(?:patch|maintenance|pre[- ]?release|beta|alpha|release candidate)",query,re.I):
        # Do not answer a request for a patch from an initial-release catalog.
        if not re.search(r"\b(?:initial|first|original|series)\b",query,re.I):return None
    found=[]
    for name,pat in (("go",r"\b(?:golang|go\.dev|go\s+(?:language|programming|release|feature|minor|major|series|version|lts|stable|\d))"),("ruby",r"\bruby\b"),("sqlite",r"\bsqlite\b"),("rust",r"\brust\b"),("postgres",r"\b(?:postgresql|postgres)\b"),("django",r"\bdjango\b")):
        if re.search(pat,query,re.I):found.append(name)
    return found[0] if len(found)==1 else None

def _safe_link(index,href,official_hosts,path_pattern):
    if not href:return None
    u=urljoin(index,href)
    try:
        p=urlsplit(u)
        if p.scheme=="https" and p.netloc.casefold() in official_hosts and not p.query and not p.fragment and re.fullmatch(path_pattern,p.path):return u
    except ValueError:pass
    return None

def parse_catalog(project,html):
    if project not in INDEX or not isinstance(html,str) or len(html)>2_500_000:return []
    soup=BeautifulSoup(html,"lxml");out=[];index=INDEX[project]
    if project=="go":
        for h in soup.find_all("h2"):
            m=re.fullmatch(r"go(\d+)\.(\d+)(?:\.0)?\s*\(released (\d{4}-\d{2}-\d{2})\)",h.get_text(" ",strip=True),re.I)
            if not m:continue
            a,b=int(m[1]),int(m[2]);d=_date(m[3])
            if d:out.append(Release(project,(a,b),f"{a}.{b}",d,f"https://go.dev/blog/go{a}.{b}",index))
    elif project=="ruby":
        for row in soup.select("table tr"):
            cols=row.find_all("td")
            if len(cols)<4:continue
            m=re.fullmatch(r"Ruby (\d+)\.(\d+)\.0",cols[0].get_text(" ",strip=True))
            if not m:continue
            d=_date(cols[1].get_text(" ",strip=True));a,b=int(m[1]),int(m[2])
            link=cols[-1].find("a",href=True)
            u=_safe_link(index,link["href"] if link else "",{"www.ruby-lang.org","ruby-lang.org"},r"/en/news/\d{4}/\d{2}/\d{2}/ruby-\d+-\d+-0-released/")
            if d and u and f"ruby-{a}-{b}-0-" in u:out.append(Release(project,(a,b),f"{a}.{b}.0",d,u,index))
    elif project=="sqlite":
        for row in soup.select("table tr"):
            cols=row.find_all("td")
            if len(cols)<2:continue
            d=_date(cols[0].get_text(" ",strip=True));m=re.fullmatch(r"(\d+)\.(\d+)(?:\.0)?",cols[1].get_text(" ",strip=True))
            a=cols[1].find("a",href=True)
            if not d or not m or not a:continue
            v,w=int(m[1]),int(m[2])
            u=_safe_link(index,a["href"],{"sqlite.org","www.sqlite.org"},rf"/releaselog/{v}_{w}(?:_0)?\.html")
            if u:out.append(Release(project,(v,w),f"{v}.{w}.0",d,u,index))
    elif project=="postgres":
        for row in soup.select("table tr"):
            cols=row.find_all("td")
            if len(cols)<5:continue
            m=re.fullmatch(r"(\d+)(?:\.(\d+))?",cols[0].get_text(" ",strip=True))
            d=_date(cols[3].get_text(" ",strip=True))
            if not m or not d:continue
            series=(int(m[1]),int(m[2])) if m[2] else (int(m[1]),)
            version=".".join(map(str,series))+".0"
            out.append(Release(project,series,version,d,f"https://www.postgresql.org/docs/release/{version}/",index))
    elif project=="rust":
        for h in soup.find_all(["h1","h2"]):
            m=re.search(r"\bVersion (\d+)\.(\d+)\.0\s*\((\d{4}-\d{2}-\d{2})\)",h.get_text(" ",strip=True))
            if not m:continue
            v,w=int(m[1]),int(m[2]);d=_date(m[3])
            if d:out.append(Release(project,(v,w),f"{v}.{w}.0",d,f"https://blog.rust-lang.org/{d:%Y/%m/%d}/Rust-{v}.{w}.0/",index))
    return out


def django_series(html,lts_only):
    soup=BeautifulSoup(html,"lxml");out={}
    for row in soup.select("table tr"):
        cols=row.find_all("td")
        if len(cols)<4:continue
        m=re.match(r"^(\d+)\.(\d+)(?:\s+(LTS))?\b",cols[0].get_text(" ",strip=True))
        # A published maintenance version in the second column distinguishes
        # current/past releases from the separate future roadmap table.
        if not m or not re.fullmatch(r"\d+\.\d+(?:\.\d+)?",cols[1].get_text(" ",strip=True)):continue
        if lts_only and not m[3]:continue
        out[(int(m[1]),int(m[2]))]=bool(m[3])
    return out


def django_note(series,lts,html,url):
    soup=BeautifulSoup(html,"lxml");n=".".join(map(str,series))
    h=next((h for h in soup.find_all("h1") if re.match(rf"^Django {re.escape(n)} release notes\b",h.get_text(" ",strip=True),re.I)),None)
    if not h or re.search(r"under development|expected",h.get_text(" ",strip=True),re.I):return None
    p=h.find_next_sibling("p")
    if p:
        d=_date(p.get_text(" ",strip=True))
        if d:return Release("django",series,n,d,url,INDEX["django"],lts)
    return None


def select(rows,query,today=None):
    today=today or date.today()
    m=_CUTOFF.search(query);cutoff=_date(m[1]) if m else today
    if not cutoff or cutoff>today:return []
    lts=bool(re.search(r"\b(?:lts|long[- ]term support)\b",query,re.I))
    if lts:rows=[r for r in rows if r.lts]
    family=re.search(r"\b(\d+)\.x\b",query,re.I)
    if family:rows=[r for r in rows if r.series[0]==int(family[1])]
    by={}
    for r in rows:
        if r.stamp>cutoff:continue
        if r.series not in by or r.stamp<by[r.series].stamp:by[r.series]=r
    ordered=sorted(by.values(),key=lambda r:(r.stamp,r.series),reverse=True)
    explicit=[(int(m[1]),int(m[2])) for m in _VERSION.finditer(query) if m[3] in (None,"0")]
    if any(m[3] not in (None,"0") for m in _VERSION.finditer(query)):return []
    if explicit and not re.search(r"\b(?:latest|newest|most recent)\b",query,re.I):
        out=[r for r in ordered if r.series in explicit]
        return out[:2] if set(explicit)<=set(r.series for r in out) else []
    both=bool(re.search(r"\b(?:two|both|pair)\b|\band (?:the )?(?:one|previous|prior|preceding|earlier)\b",query,re.I))
    previous=bool(re.search(r"\b(?:previous|prior|preceding|earlier)\b",query,re.I))
    return ordered[:2] if both else ordered[1:2] if previous else ordered[:1]


async def _get(session,url,deadline,user_agent):
    budget=min(3.5,deadline-asyncio.get_running_loop().time())
    if budget<.3:return ""
    try:
        async with asyncio.timeout(budget):
            async with session.get(URL(url),headers={"User-Agent":http_identity.user_agent_for_url(url,default=user_agent),"Accept":"text/html"},allow_redirects=False) as r:
                if r.status!=200:return ""
                b=bytearray()
                async for c in r.content.iter_chunked(65536):
                    b.extend(c)
                    if len(b)>2_500_000:return ""
                return b.decode(r.charset or "utf-8",errors="replace")
    except (aiohttp.ClientError,OSError,TimeoutError,LookupError):return ""


async def resolve(session,query,*,deadline,user_agent,candidate_cls):
    project=project_for(query)
    if not project:return []
    html=await _get(session,INDEX[project],deadline,user_agent)
    if not html:return []
    if project=="django":
        series=django_series(html,bool(re.search(r"\b(?:lts|long[- ]term support)\b",query,re.I)))
        named={(int(m[1]),int(m[2])) for m in _VERSION.finditer(query)}
        values=sorted(series,reverse=True)
        if named and not re.search(r"\b(?:newest|latest|most recent)\b",query,re.I):values=[v for v in values if v in named]
        async def getone(v):
            n=".".join(map(str,v));url=f"https://docs.djangoproject.com/en/dev/releases/{n}/"
            page=await _get(session,url,deadline,user_agent)
            return django_note(v,series[v],page,url) if page else None
        rows=[r for r in await asyncio.gather(*(getone(v) for v in values[:8]),return_exceptions=True) if isinstance(r,Release)]
    else:
        rows=await asyncio.to_thread(parse_catalog,project,html)
    picked=select(rows,query)
    out=[]
    for r in picked:
        lead=candidate_cls(r.url,f"{NAMES[r.project]} {r.version} release",f"Official release history records initial stable release {r.version} on {r.stamp.isoformat()}. Index: {r.index}",r.stamp)
        setattr(lead,"verified_release_catalog",True)
        out.append(lead)
    return out


@dataclass(frozen=True)
class PageProof:
    project:str
    version:str
    stamp:date
    title:str
    date_text:str


def _path_version(url):
    try:p=urlsplit(url)
    except ValueError:return None
    if p.scheme!="https" or p.query or p.fragment or p.username or p.password:return None
    for project,hosts,pat in (
        ("go",{"go.dev"},r"/blog/go(\d+\.\d+)/?"),
        ("ruby",{"www.ruby-lang.org","ruby-lang.org"},r"/en/news/\d{4}/\d{2}/\d{2}/ruby-(\d+-\d+-0)-released/"),
        ("sqlite",{"www.sqlite.org","sqlite.org"},r"/releaselog/(\d+_\d+(?:_0)?)\.html"),
        ("rust",{"blog.rust-lang.org"},r"/\d{4}/\d{2}/\d{2}/Rust-(\d+\.\d+\.0)/?"),
        ("postgres",{"www.postgresql.org"},r"/docs/release/(\d+(?:\.\d+){1,2})/"),
        ("django",{"docs.djangoproject.com"},r"/en/(?:dev|\d+\.\d+)/releases/(\d+\.\d+)/"),
    ):
        if p.netloc.casefold() in hosts:
            m=re.fullmatch(pat,p.path,re.I)
            if m:
                version=m[1].replace("-",".").replace("_",".")
                if project=="sqlite" and version.count(".")==1:version+=".0"
                return project,version
    return None


def page_proof(url,html):
    """Verify version and literal release/publication date on the cited page.

    Only a recognized official announcement/notes path can contribute this
    narrowly typed evidence. Avoid navigation dates, future posts and index
    guesses. Titles and dates remain untrusted source text until sanitized.
    """
    pv=_path_version(url)
    if not pv or not isinstance(html,str) or len(html)>2_500_000:return None
    project,version=pv
    soup=BeautifulSoup(html,"lxml")
    pat=re.compile(r"(?<![\d.])"+re.escape(version)+r"(?![\d.])")
    headings=[h for h in soup.find_all(["h1","h2"],limit=40)
              if pat.search(h.get_text(" ",strip=True)) and not re.search(r"preview|beta|release candidate|under development",h.get_text(" ",strip=True),re.I)]
    if not headings:return None
    h=headings[0]
    title=" ".join(h.get_text(" ",strip=True).split())
    candidates=[]
    if project=="sqlite":candidates.append(title)
    elif project=="go":
        p=h.find_next_sibling("p")
        if p:candidates.append(p.get_text(" ",strip=True))
    elif project=="ruby":
        sib=h.find_next_sibling()
        if sib:
            p=sib.find("p") if sib.name!="p" else sib
            if p and re.search(r"\bposted\b",p.get_text(" ",strip=True),re.I):candidates.append(p.get_text(" ",strip=True))
    elif project=="rust":
        for x in soup.select(".publish-date-author")[:2]:candidates.append(x.get_text(" ",strip=True))
    elif project=="postgres":
        for p in soup.find_all("p",limit=30):
            text=p.get_text(" ",strip=True)
            if re.match(r"^Release date\s*:",text,re.I):candidates.append(text)
    elif project=="django":
        p=h.find_next_sibling("p")
        if p:candidates.append(p.get_text(" ",strip=True))
    found={}
    for text in candidates:
        if len(text)>220:continue
        for m in re.finditer(_FULLDATE,text,re.I):
            d=_date(m[0])
            if d and d<=date.today():found[d]=" ".join(text.split())
    if len(found)!=1:return None
    stamp,literal=next(iter(found.items()))
    return PageProof(project,version,stamp,title,literal)
