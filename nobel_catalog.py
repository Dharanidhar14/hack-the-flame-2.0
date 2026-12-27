"""Resolve described Nobel Prize laureates against the official open dataset.

Uses the winner's public-data-first technique with independent, conservative
record matching. No answer names, years or descriptions are stored in code.
"""
from __future__ import annotations
from dataclasses import dataclass
from datetime import date
import re,unicodedata,math
from urllib.parse import urlsplit

API="https://api.nobelprize.org/2.1/laureates?limit=1500"
FIELD={"physics":"physics","chemistry":"chemistry","literature":"literature","peace":"peace",
       "medicine":"medicine","physiology":"medicine","economic sciences":"economic","economics":"economic"}
_STOP={"the","a","an","and","of","in","to","for","was","is","are","who","which","what","when","where","did","born","birth","died","death","date","year","nobel","prize","laureate","award","awarded","won","winner","person","name","first","second","later","earlier","woman","man","female","male","facts","biography","wikipedia","official","source","cite","both","according","motivation","described","give","provide","identify","their","his","her","with","from","about","on","as","known","also","work"}

def en(v):
    return v.get("en","") if isinstance(v,dict) and isinstance(v.get("en"),str) else ""

def tokens(s):
    return re.findall(r"[^\W_]+",unicodedata.normalize("NFKD",s).casefold())

def _stem(w):
    if len(w)>6 and w.endswith("ies"):return w[:-3]+"y"
    if len(w)>4 and w.endswith("s"):return w[:-1]
    return w

def terms(s):return {_stem(w) for w in tokens(s) if len(w)>2 and w not in _STOP and not w.isdigit()}


@dataclass(frozen=True)
class Award:
    name:str
    year:int
    field:str
    motivation:str
    birth:str
    place:str
    gender:str
    url:str
    wiki:str


def _safe_nobel_url(v,cat,year):
    try:
        p=urlsplit(v)
        return p.scheme=="https" and p.netloc=="www.nobelprize.org" and not(p.query or p.fragment) and bool(re.fullmatch(rf"/prizes/{re.escape(cat)}/{year}/[A-Za-z0-9_-]+/facts/",p.path))
    except (TypeError,ValueError):return False


def _safe_wiki(v):
    try:
        p=urlsplit(v)
        return v if p.scheme=="https" and p.netloc=="en.wikipedia.org" and p.path.startswith("/wiki/") and not(p.query or p.fragment) else ""
    except (TypeError,ValueError):return ""


def records(data):
    if not isinstance(data,dict):return []
    out=[]
    for x in data.get("laureates",[]):
        if not isinstance(x,dict):continue
        name=en(x.get("knownName")) or en(x.get("orgName")) or en(x.get("fullName"))
        if not name:continue
        birth=x.get("birth") or {};place=birth.get("place") or {}
        city=en(place.get("city"));country=en(place.get("country"))
        where=en(place.get("locationString")) or ", ".join(y for y in (city,country) if y)
        wiki=_safe_wiki((x.get("wikipedia") or {}).get("english",""))
        for p in x.get("nobelPrizes",[]):
            try:year=int(p.get("awardYear",""))
            except (ValueError,TypeError):continue
            field=en(p.get("category")).casefold()
            if "medicine" in field:field="medicine"
            if "economic" in field:field="economic"
            if field not in set(FIELD.values()) or year>date.today().year:continue
            url=next((l.get("href") for l in p.get("links",[]) if isinstance(l,dict) and _safe_nobel_url(l.get("href"),field,year)),None)
            # Nobel economics official pages use the "economic-sciences" slug.
            if not url and field=="economic":
                url=next((l.get("href") for l in p.get("links",[]) if isinstance(l,dict) and _safe_nobel_url(l.get("href"),"economic-sciences",year)),None)
            if not url:continue
            out.append(Award(name,year,field,en(p.get("motivation")),str(birth.get("date") or ""),where,str(x.get("gender") or ""),url,wiki))
    return out


def select(data,query):
    rows=records(data)
    q=query.casefold()
    fields={v for k,v in FIELD.items() if re.search(r"\b"+re.escape(k)+r"\b",q)}
    if fields:rows=[r for r in rows if r.field in fields]
    female=bool(re.search(r"\b(?:female|woman|women)\b",q))
    male=bool(re.search(r"\b(?:male|man|men)\b",q))
    if female!=male:rows=[r for r in rows if r.gender==("female" if female else "male")]
    born_years=set(re.findall(r"\b(?:born|birth(?: year)?)(?: in| on| year| date)?\s+((?:18|19|20)\d{2})\b",q))
    years={int(y) for y in re.findall(r"\b(?:19|20)\d{2}\b",q) if y not in born_years}
    if born_years:rows=[r for r in rows if r.birth[:4] in born_years]
    if years:rows=[r for r in rows if r.year in years]
    # Explicit birthplace is a constraint, not a soft guess at nationality.
    pm=re.search(r"\bborn in ([A-Z][\w'-]+(?:\s+[A-Z][\w'-]+){0,3})",query)
    if not pm:pm=re.search(r"\b([A-Z][\w'-]+(?:\s+[A-Z][\w'-]+){0,2})[- ]born\b",query)
    if pm:
        place=set(tokens(pm[1]))
        rows=[r for r in rows if place<=set(tokens(r.place))]
    if not rows:return []
    want=terms(query)-{_stem(k) for k in FIELD}
    # Distinguish a stated name from the many other words in a description.
    named=[r for r in rows if len(tokens(r.name))>=2 and " ".join(tokens(r.name)) in " ".join(tokens(query))]
    if named:rows=named
    if re.search(r"\bfirst\b",q) and (female or male) and fields and not years and not named:
        first=min(r.year for r in rows)
        return [r for r in rows if r.year==first][:3]
    if not want:
        return rows[:3] if len(rows)<=3 and (years or pm or born_years) else []
    docs=[terms(r.name+" "+r.motivation+" "+r.place) for r in rows]
    df={w:sum(w in doc for doc in docs) for w in want}
    weights={w:math.log1p(len(rows)/(1+df[w])) for w in want}
    ranked=[]
    for r,doc in zip(rows,docs):
        motif=terms(r.motivation);names=terms(r.name);place=terms(r.place)
        hits=want&doc
        score=sum(weights[w]*(1.6 if w in names else 1.2 if w in motif else .9) for w in hits)
        if named:score+=10
        if pm:score+=3
        ranked.append((score,len(hits),r))
    ranked.sort(key=lambda v:(-v[0],-v[1],v[2].year,v[2].name))
    if len(rows)<=3 and (years or named or pm):
        if len(ranked)>1 and ranked[0][1]>=2 and ranked[0][0]>max(1.5,ranked[1][0]*1.35):
            return [ranked[0][2]]
        return [r for _,_,r in ranked]
    top=ranked[0]
    if top[1]<2 or top[0]<1.5:return []
    # Ambiguous descriptions return a small set of tied candidates rather
    # than a confident but unsupported identification.
    close=[x[2] for x in ranked if x[0]>=top[0]*.94 and x[1]>=top[1]-1]
    return close[:3] if len(close)<=3 else []


async def resolve(session,query,*,deadline,user_agent,candidate_cls,fetch_json):
    data=await fetch_json(session,API,adapter="nobel",deadline=deadline,user_agent=user_agent,cache_key="nobel_laureates",max_bytes=6_500_000)
    selected=select(data,query)
    out=[]
    for r in selected:
        lead=candidate_cls(r.url,f"{r.name} — Nobel Prize in {r.field.title()}, {r.year}",f"Nobel Foundation facts: {r.name}, born {r.birth}, {r.place}; {r.motivation}",None)
        setattr(lead,"verified_nobel_catalog",True)
        out.append(lead)
    if len(selected)==1 and selected[0].wiki and re.search(r"(?:born|birth|biograph|died|death|wikipedia|two sources|both sources)",query,re.I):
        r=selected[0];out.append(candidate_cls(r.wiki,r.name,"Biographical reference for the identified laureate.",None))
    return out


def facts_slice(doc):
    """Return the Foundation's own labeled compact page block, not synthetic data."""
    import extract
    try:p=urlsplit(doc.url)
    except (TypeError,ValueError):return None
    if p.scheme!="https" or p.netloc!="www.nobelprize.org" or p.query or not re.fullmatch(r"/prizes/[a-z-]+/\d{4}/[A-Za-z0-9_-]+/facts/",p.path):return None
    for s in doc.slices:
        if (s.title.casefold()=="facts" and s.kind=="section" and s.tokens<=450
                and re.search(r"\b(?:Born|Prize motivation)\s*:",s.content,re.I)
                and "Nobel Prize" in s.content
                and not extract._has_injection(s.content)
                and not any(w.get("code") in {"partial","injection","login_required"} for w in s.warnings)):
            return s
    return None
