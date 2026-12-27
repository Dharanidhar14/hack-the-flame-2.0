"""Official EDGAR XBRL alternate evidence, bound to an exact filing accession.

The public Company Facts API is an independent SEC data source. This adapter
never claims to have seen a statement's visual face when it has only tagged
facts. It is used only for a verified public annual/quarterly primary filing
whose HTML was inaccessible, not for private content, rate limits or CAPTCHA.
"""
from __future__ import annotations

import asyncio
from collections import OrderedDict
from dataclasses import dataclass
from datetime import date
from decimal import Decimal, InvalidOperation
from html import escape
import json
import re
import threading
import time
from urllib.parse import urlsplit

import aiohttp
from yarl import URL
import http_identity

MAX_BYTES=12_000_000
MAX_ROWS=1600
TTL=300.0
CAP=8
_CACHE=OrderedDict()
_LOCK=threading.Lock()
_PACE_LOCK=threading.Lock()
_NEXT=0.0
_LOAD=threading.BoundedSemaphore(2)
_ACCESSION=re.compile(r"^\d{10}-\d{2}-\d{6}$")
_PATH=re.compile(r"^/Archives/edgar/data/(\d{1,10})/(\d{18})/([A-Za-z0-9_.-]{1,120}\.html?)$",re.I)
_CONCEPT=re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,149}$")
_UNIT=re.compile(r"^[A-Za-z][A-Za-z0-9/*._-]{0,39}$")
_FORMS={"10-K","10-Q","20-F","40-F","10-K/A","10-Q/A","20-F/A","40-F/A"}

@dataclass(frozen=True)
class Filing:
    cik:int
    accn:str
    primary:str
    url:str

@dataclass(frozen=True)
class FilingMeta:
    form:str
    report_date:date
    filed:date
    entity:str

@dataclass(frozen=True)
class Fact:
    namespace:str
    concept:str
    label:str
    start:str
    end:str
    unit:str
    val:Decimal

@dataclass(frozen=True)
class Bundle:
    filing:Filing
    meta:FilingMeta
    rows:tuple[Fact,...]
    html:str


def access_challenge(text):
    return bool(re.search(r"rate limit|rate threshold|too many requests|captcha|verify you are human|authentication required|sign in",text or "",re.I))


def parse_url(url):
    try:
        p=urlsplit(url)
        if p.scheme!="https" or p.netloc.casefold() not in {"www.sec.gov","sec.gov"} or p.query or p.fragment:return None
        m=_PATH.fullmatch(p.path)
        if not m:return None
        cik=int(m[1]);raw=m[2];accn=raw[:10]+"-"+raw[10:12]+"-"+raw[12:]
        if cik<=0 or ".." in m[3]:return None
        return Filing(cik,accn,m[3],url)
    except (TypeError,ValueError):return None


def _date(s):
    if not isinstance(s,str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}",s):return None
    try:return date.fromisoformat(s)
    except ValueError:return None


def _matching_record(recent,filing,entity):
    if not isinstance(recent,dict):return None
    accs=recent.get("accessionNumber")
    if not isinstance(accs,list):return None
    indexes=[i for i,a in enumerate(accs) if a==filing.accn]
    if len(indexes)!=1:return None
    i=indexes[0]
    try:
        if recent["primaryDocument"][i]!=filing.primary:return None
        form=recent["form"][i];report=_date(recent["reportDate"][i]);filed=_date(recent["filingDate"][i])
        if form not in _FORMS or not report or not filed or filed<report or filed>date.today():return None
        return FilingMeta(form,report,filed,str(entity)[:180])
    except (KeyError,IndexError,TypeError):return None


def filing_metadata(submissions,filing):
    if not isinstance(submissions,dict):return None
    try:
        if int(submissions.get("cik",""))!=filing.cik:return None
    except (ValueError,TypeError):return None
    return _matching_record((submissions.get("filings") or {}).get("recent"),filing,submissions.get("name","SEC filer"))


def collect_facts(data,filing,meta):
    if not isinstance(data,dict):return ()
    try:
        if int(data.get("cik",""))!=filing.cik:return ()
    except (ValueError,TypeError):return ()
    found={};conflicts=set()
    namespaces=data.get("facts",{})
    if not isinstance(namespaces,dict):return ()
    for ns in ("us-gaap","ifrs-full"):
        concepts=namespaces.get(ns,{})
        if not isinstance(concepts,dict):continue
        for concept,info in sorted(concepts.items()):
            if not _CONCEPT.fullmatch(concept) or not isinstance(info,dict):continue
            label=info.get("label")
            if not isinstance(label,str) or not label.strip():label=concept
            units=info.get("units",{})
            if not isinstance(units,dict):continue
            for unit,values in sorted(units.items()):
                if not _UNIT.fullmatch(unit) or not isinstance(values,list):continue
                for r in values:
                    if (not isinstance(r,dict) or r.get("accn")!=filing.accn
                            or r.get("form")!=meta.form or r.get("filed")!=meta.filed.isoformat()):continue
                    end=_date(r.get("end"));start=_date(r.get("start")) if "start" in r else None
                    if not end or end>meta.report_date or end.year<meta.report_date.year-4 or ("start" in r and not start) or start and start>end:continue
                    value=r.get("val")
                    if isinstance(value,bool) or not isinstance(value,(int,float,Decimal)):continue
                    try:
                        value=Decimal(str(value))
                        if not value.is_finite() or abs(value)>Decimal("1e30"):continue
                    except InvalidOperation:continue
                    key=(ns,concept,r.get("start",""),r["end"],unit)
                    if key in found and found[key].val!=value:
                        conflicts.add(key)
                    else:found[key]=Fact(ns,concept,label.strip()[:160],r.get("start",""),r["end"],unit,value)
    rows=[v for k,v in found.items() if k not in conflicts]
    # Prefer report-date instant facts and period-end descending, but retain
    # comparison periods and duration rows. No row is silently truncated.
    if len(rows)>MAX_ROWS:return ()
    return tuple(sorted(rows,key=lambda x:(bool(x.start),x.label.casefold(),x.concept,x.unit,x.start,x.end)))


def _fmt(x):
    s=format(x,",f")
    return s.rstrip("0").rstrip(".") if "." in s else s


def render(filing,meta,rows):
    if not rows:return ""
    e=lambda x:escape(str(x),quote=True)
    name=f"{meta.entity} {meta.form} filed {meta.filed.isoformat()}"
    doc=[f'<html><head><title>{e(name)}</title><meta property="article:published_time" content="{e(meta.filed.isoformat())}"></head><main><h1>{e(name)}</h1>',
         f'<p>Official SEC Company Facts XBRL data, same filing accession {e(filing.accn)}, report date {e(meta.report_date.isoformat())}. Tagged values are not proof of placement on the face of a statement. <a href="{e(filing.url)}">Filing</a> | <a href="https://data.sec.gov/api/xbrl/companyfacts/CIK{filing.cik:010d}.json">Official XBRL data</a>.</p>']
    # Keep each concept's comparable period values on the same source row.
    # Duration families are separated by actual interval length; a quarter
    # and annual amount ending on the same day must never share a column.
    groups={}
    for fact in rows:
        if not fact.start:family="Instant"
        else:
            days=(_date(fact.end)-_date(fact.start)).days+1
            family="Annual duration" if 345<=days<=380 else "Quarterly duration" if 80<=days<=105 else "Other duration"
        groups.setdefault((family,fact.unit),[]).append(fact)
    for (family,unit),group in sorted(groups.items()):
        title=f"{family} facts — {unit}"+(" (millions; original USD in parentheses)" if unit=="USD" else "")
        periods=sorted({(r.start,r.end) for r in group},key=lambda x:(x[1],x[0]),reverse=True)
        # Column sets are bounded and maintain exact date labels. A rare
        # multi-period filing is split, never silently conflated.
        for i in range(0,len(periods),10):
            window=periods[i:i+10]
            by={}
            for r in group:
                if (r.start,r.end) in window:
                    by.setdefault((r.label,r.namespace,r.concept),{})[(r.start,r.end)]=r.val
            doc.append(f'<h2>{e(title)}</h2><table><caption>{e(title)} — exact filing accession {e(filing.accn)}</caption><thead><tr><th>Reported label</th><th>XBRL concept</th>')
            for start,end in window:
                doc.append(f'<th>{e(start+" to "+end if start else end)}</th>')
            doc.append('</tr></thead><tbody>')
            for (label,ns,concept),values in sorted(by.items()):
                doc.append(f'<tr><td>{e(label)}</td><td>{e(concept)}</td>')
                for period in window:
                    val=values.get(period)
                    if val is None:cell=""
                    elif unit=="USD":cell=f"{_fmt(val/Decimal(1000000))} million ({_fmt(val)} USD)"
                    else:cell=f"{_fmt(val)} {unit}"
                    doc.append(f'<td>{e(cell)}</td>')
                doc.append('</tr>')
            doc.append('</tbody></table>')
    doc.append("</main></html>")
    return "".join(doc)


def build_bundle(submissions,data,url):
    filing=parse_url(url)
    if not filing:return None
    meta=filing_metadata(submissions,filing)
    if not meta:return None
    rows=collect_facts(data,filing,meta)
    if not rows:return None
    return Bundle(filing,meta,rows,render(filing,meta,rows))


async def _pace():
    global _NEXT
    while True:
        with _PACE_LOCK:
            now=time.monotonic()
            if now>=_NEXT:
                _NEXT=now+.25
                return
            delay=_NEXT-now
        await asyncio.sleep(delay)


async def _fetch_json(session,url,deadline,user_agent):
    remaining=deadline-time.monotonic()
    if remaining<.5:return None
    await _pace()
    remaining=deadline-time.monotonic()
    if remaining<.4:return None
    try:
        async with asyncio.timeout(min(5.0,remaining)):
            async with session.get(URL(url),headers={"User-Agent":http_identity.user_agent_for_url(url,default=user_agent),"Accept":"application/json"},allow_redirects=False) as r:
                if r.status!=200:return None
                length=r.content_length
                if length is not None and length>MAX_BYTES:return None
                buf=bytearray()
                async for block in r.content.iter_chunked(65536):
                    buf.extend(block)
                    if len(buf)>MAX_BYTES:return None
                return await asyncio.to_thread(json.loads,buf.decode("utf-8"),parse_float=Decimal)
    except (aiohttp.ClientError,OSError,TimeoutError,ValueError,UnicodeError,RecursionError):return None


async def fetch_bundle(session,url,*,deadline,user_agent):
    filing=parse_url(url)
    if not filing:return None
    key=(filing.cik,filing.accn,filing.primary)
    with _LOCK:
        old=_CACHE.get(key)
        if old and time.monotonic()-old[0]<TTL:
            _CACHE.move_to_end(key);return old[1]
    if not _LOAD.acquire(blocking=False):return None
    try:
        sub=await _fetch_json(session,f"https://data.sec.gov/submissions/CIK{filing.cik:010d}.json",deadline,user_agent)
        meta=filing_metadata(sub,filing)
        # Check a matching archived submissions shard, not an arbitrary
        # guessed filing page. No unbounded scan of historical submissions.
        if not meta and isinstance(sub,dict):
            try: valid=int(sub.get("cik",""))==filing.cik
            except (TypeError,ValueError):valid=False
            yy=int(filing.accn[11:13]);year=(2000+yy if yy<70 else 1900+yy)
            if valid:
                shards=(sub.get("filings") or {}).get("files",[])
                for sh in [s for s in shards if isinstance(s,dict) and str(s.get("filingFrom",""))[:4].isdigit() and str(s.get("filingTo",""))[:4].isdigit() and int(s["filingFrom"][:4])<=year<=int(s["filingTo"][:4])][:2]:
                    name=sh.get("name","")
                    if not re.fullmatch(r"CIK\d{10}-submissions-\d+\.json",name):continue
                    shard=await _fetch_json(session,"https://data.sec.gov/submissions/"+name,deadline,user_agent)
                    meta=_matching_record(shard,filing,sub.get("name","SEC filer"))
                    if meta:break
        if not meta:return None
        data=await _fetch_json(session,f"https://data.sec.gov/api/xbrl/companyfacts/CIK{filing.cik:010d}.json",deadline,user_agent)
        rows=await asyncio.to_thread(collect_facts,data,filing,meta)
        if not rows:return None
        bundle=Bundle(filing,meta,rows,render(filing,meta,rows))
        with _LOCK:
            _CACHE[key]=(time.monotonic(),bundle);_CACHE.move_to_end(key)
            while len(_CACHE)>CAP:_CACHE.popitem(last=False)
        return bundle
    finally:_LOAD.release()

# Label selection is generic across standard XBRL tags and entities.
_LABEL_STOP=frozenset({"of","the","and","or","by","in","at","for","to","from","a","an","as","on","with","per"})
_QUALIFIERS=frozenset({"loss","used","attributable","parent","total"})


def _label_tokens(text):
    return [x for x in re.findall(r"[a-z]+",text.lower()) if x not in _LABEL_STOP]


def _concept_tokens(tag):
    tag=re.sub(r"(?<=[a-z0-9])(?=[A-Z])"," ",tag)
    tag=re.sub(r"(?<=[A-Z])(?=[A-Z][a-z])"," ",tag)
    return set(_label_tokens(tag))


def _row_match(label,concept,qwords):
    label_words=set(_label_tokens(label))
    tag_words=_concept_tokens(concept)
    core=label_words | tag_words
    if not core:return None
    # Generic heads such as "assets" must not accidentally match unrelated
    # specialized tax, restricted-cash or valuation categories.
    best=None
    for i in range(len(qwords)):
        if qwords[i] not in core:continue
        hit=set()
        for j in range(i,min(len(qwords),i+11)):
            token=qwords[j]
            if token not in core and token not in {"total"}:break
            if token in core:hit.add(token)
            if not hit:continue
            missing=core-hit-_QUALIFIERS
            if "carrying value" in label.casefold():missing-={"carrying","value"}
            if len(hit)==1 and missing:continue
            if len(hit)>=2 and len(missing)>max(1,len(hit)//2):continue
            span=frozenset(k for k in range(i,j+1) if qwords[k] in hit)
            # Reward a complete semantic label and actual query order, not a
            # long tag that happens to share a single common word.
            score=3*len(hit)-.7*len(missing)+1.5*(not missing)+.2*len(span)
            key=(score,len(hit),-len(missing),-i)
            if best is None or key>best[0]:best=(key,span)
    return best


def select_rows(doc,query):
    """Choose exact labeled XBRL rows rather than the large surrounding table.

    IDs are original focused table row IDs. Multiple compatible source groups
    are represented under a single deterministic compound ID, not fabricated
    prose. Never guess a value missing from the official data.
    """
    import extract
    qwords=_label_tokens(query)
    if not qwords:return None
    years=set(re.findall(r"\b(?:19|20)\d{2}\b",query))
    wants_usd=bool(re.search(r"\b(?:dollars?|usd|millions?|billions?)\b|\$",query,re.I))
    options=[]
    for tbl in doc.tables_by_id.values():
        if not tbl.title.startswith(("Instant facts","Annual duration facts","Quarterly duration facts","Other duration facts")):
            continue
        if wants_usd and "USD" not in tbl.title:continue
        header_years=set(re.findall(r"\b(?:19|20)\d{2}\b"," ".join(tbl.headers)))
        # A query asking for two report years should use a table that can
        # represent them (it may be an older filing with comparative values).
        if years and not (years&header_years):continue
        for idx,(row,subheader) in enumerate(tbl.entries,1):
            if subheader or len(row)<3:continue
            match=_row_match(row[0],row[1],qwords)
            if not match:continue
            key,span=match
            available=set()
            for h,cell in zip(tbl.headers[2:],row[2:]):
                if cell.strip():available.update(re.findall(r"\b(?:19|20)\d{2}\b",h))
            if years and not (available&years):continue
            coverage=len(available&years)
            options.append((key[0]+(.4*coverage),len(span),span,tbl.base_id,idx,row[1],coverage))
    # Cover disjoint query spans, prefer specific labels over weak overlaps.
    # Rows with identical concepts across periods are not duplicates to add.
    chosen=[];covered=set();seen=set()
    for s,_,span,base,idx,concept,coverage in sorted(options,key=lambda a:(-a[0],-a[1],-a[6],a[3],a[4])):
        if not span-covered or concept in seen:continue
        chosen.append((base,idx));seen.add(concept);covered.update(span)
        if len(chosen)>=6:break
    if not chosen:return None
    groups={}
    for base,idx in chosen:groups.setdefault(base,[]).append(idx)
    ids=[f"{base}--r"+"-".join(map(str,sorted(indices))) for base,indices in groups.items()]
    sid=ids[0] if len(ids)==1 else "xbrl1:"+"+".join(ids)
    if len(sid)>extract.MAX_SLICE_ID_LEN:return None
    return resolve_selection(doc,sid)


def resolve_selection(doc,slice_id):
    import extract
    if not slice_id.startswith("xbrl1:"):
        return extract._resolve_row_slice(doc,slice_id)
    ids=slice_id[6:].split("+")
    if not 2<=len(ids)<=4 or len(set(ids))!=len(ids):return None
    parts=[]
    for sid in ids:
        item=extract._resolve_row_slice(doc,sid)
        if not item or not item.title.startswith(("Instant facts","Annual duration facts","Quarterly duration facts","Other duration facts")):
            return None
        parts.append(item)
    content="\n\n".join(s.content for s in parts)
    if len(content)>12_000:return None
    return extract.SliceData(slice_id,"table","SEC tagged filing facts — selected rows",content,extract.estimate_tokens(content),
                             warnings=extract.dedupe_warnings([w for s in parts for w in s.warnings]))


def why_from_slice(item,query):
    """Compact, literal row labels with explicitly associated period values."""
    years=set(re.findall(r"\b(?:19|20)\d{2}\b",query))
    wants_millions=bool(re.search(r"\bmillions?\b",query,re.I))
    headers=[];parts=[]
    for line in item.content.splitlines():
        if " | " not in line:continue
        cells=[c.strip() for c in line.split(" | ")]
        if cells[0]=="Reported label":
            headers=cells;continue
        if not headers or not cells[0] or set(cells[0])<={"-"}:continue
        vals=[]
        for header,value in zip(headers[2:],cells[2:]):
            if not value or years and not years.intersection(re.findall(r"\b(?:19|20)\d{2}\b",header)):continue
            if wants_millions and " million (" in value:value=value.split(" (",1)[0]
            vals.append(header+": "+value)
        if vals:
            new=cells[0]+": "+"; ".join(vals)
            if len("; ".join(parts+[new]))>235:
                # Never truncate off a header or unit; retain only complete pairs.
                new=cells[0]+": "+vals[0]
            if len("; ".join(parts+[new]))<=235:parts.append(new)
    return "; ".join(parts)
