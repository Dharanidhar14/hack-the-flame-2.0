"""Bounded discovery from official database manual indexes.

These indexes are candidate discovery only, never evidence. Fetch and rank
the original documents using the ordinary verification path.
"""
import re,time,threading
from urllib.parse import urljoin,urlsplit,urlunsplit
from lxml import html as lxml_html

INDEX={"postgresql":"https://www.postgresql.org/docs/current/bookindex.html",
       "sqlite":"https://www.sqlite.org/keyword_index.html"}
_CACHE={}
_LOCK=threading.Lock()
_COMMON=set("postgresql postgres sqlite sql database databases documentation docs reference manual what which where when why how does do is are can could should would will the a an and or of in on for to by with from about compare versus vs explain describe difference between use used using value values result results statement statements query queries provide show".split())
_GENERIC_TOPIC={"function","functions","operator","operators","type","types","data","table","tables","name","names","command","commands","mode","modes"}
_EXCLUDE=re.compile(r"\b(?:as of|historical|release (?:date|history|notes)|older versions?|version \d|(?:19|20)\d{2})\b",re.I)
_WORD=re.compile(r"[A-Za-z][A-Za-z0-9_]*")
def product(query):
    if not isinstance(query,str) or len(query)>400 or _EXCLUDE.search(query) or re.search(r"\b(?:postgres(?:ql)?|sqlite)\s+v?\d",query,re.I):return None
    brands=set()
    if re.search(r"\bpostgres(?:ql)?\b",query,re.I):brands.add("postgresql")
    if re.search(r"\bsqlite\b",query,re.I):brands.add("sqlite")
    return next(iter(brands)) if len(brands)==1 else None

def _words(s):
    return tuple(w.casefold()[:-1] if len(w)>4 and w.casefold().endswith("s") and not w.casefold().endswith("ss") else w.casefold() for w in _WORD.findall(s))

def _safe_url(brand, href):
    u=urlsplit(urljoin(INDEX[brand],href))
    expected=urlsplit(INDEX[brand])
    if u.scheme!="https" or u.netloc!=expected.netloc or u.query or u.username or u.password:return None
    if brand=="postgresql":
        if not re.fullmatch(r"/docs/current/[a-z0-9_-]{2,100}\.html",u.path):return None
        if u.path.rsplit("/",1)[-1] in {"bookindex.html","index.html"}:return None
    else:
        if not re.fullmatch(r"/(?:c3ref/|lang/)?[a-z0-9_-]{2,100}\.html",u.path):return None
        if u.path in {"/keyword_index.html","/docs.html","/index.html","/sitemap.html"}:return None
    return urlunsplit((u.scheme,u.netloc,u.path,"",""))

def parse(brand,raw):
    if isinstance(raw,str):raw=raw.encode()
    if brand not in INDEX or len(raw)>900_000:return []
    try:root=lxml_html.fromstring(raw,parser=lxml_html.HTMLParser(no_network=True,recover=True))
    except (ValueError,TypeError,lxml_html.etree.ParserError):return []
    rows=set()
    if brand=="postgresql":
        for dt in root.xpath("//dt")[:18000]:
            anchors=dt.xpath("./a[contains(concat(' ',normalize-space(@class),' '),' indexterm ')]")
            for a in anchors:
                href=a.get("href","");u=_safe_url(brand,href)
                label=" ".join(a.text_content().split())
                term=" ".join((dt.text or "").strip(" ,").split())
                for name in (term,label):
                    if u and 2<=len(name)<=140:rows.add((u,name,label or name))
    else:
        for a in root.xpath("//li/a[@href]")[:18000]:
            u=_safe_url(brand,a.get("href",""))
            label=" ".join(a.text_content().split())
            if u and 2<=len(label)<=140:rows.add((u,label,label))
    return sorted(rows)

def select(query,rows):
    qwords=_words(query);qbag=set(qwords)-_COMMON
    qnorm=" "+" ".join(qwords)+" "
    if not qbag:return []
    best={}
    for url,term,title in rows:
        tw=_words(term); tbag=set(tw)-_COMMON
        if not tbag or len(tw)>8:continue
        exact=(" "+" ".join(tw)+" ") in qnorm
        overlap=qbag&tbag
        # Short ubiquitous terms are insufficient; exact identifier / acronym
        # spelling is allowed only as an index-derived candidate.
        strong_single=len(tw)==1 and ("_" in term or (term.isupper() and re.search(r"(?<![\w])"+re.escape(term)+r"(?![\w])",query) and len(term)>=3 and term not in {"SQL","JSON","XML","NULL","API","HTTP"}))
        if not overlap-_GENERIC_TOPIC:continue
        if not (exact and (len(tw)>=2 or strong_single) or len(overlap)>=2 and len(overlap)/len(tbag)>=.66):continue
        score=4*len(overlap)+2*len(overlap)/max(1,len(tbag))+(3 if exact else 0)-.35*(len(tbag)-len(overlap))
        old=best.get(url)
        if not old or score>old[0]:best[url]=(score,title,term)
    ranks=sorted(best.items(),key=lambda x:(-x[1][0],x[0]))
    if not ranks:return []
    # Preserve at most three distinct index-linked sources and avoid
    # flooding the bounded ordinary fetch window with incidental matches.
    return [(url,title,term) for url,(score,title,term) in ranks[:3] if score>=ranks[0][1][0]-5]

def cached(brand):
    with _LOCK:
        end,rows=_CACHE.get(brand,(0,[]))
        return rows if end>time.monotonic() else []

def remember(brand,rows):
    if rows:
        with _LOCK:_CACHE[brand]=(time.monotonic()+1800,rows)
