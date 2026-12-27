"""Select literal encyclopedic facts from the article lead or infobox."""
import re
from urllib.parse import urlsplit,unquote
import wiki_discovery as wd

_DATE=re.compile(r"\b(?:\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4}|[A-Za-z]{3,9}\s+\d{1,2},?\s+\d{4}|\d{4}-\d{2}-\d{2})\b",re.I)
_YEAR=re.compile(r"\b(?:1[0-9]{3}|20[0-9]{2})\b")
_MEASURE=re.compile(r"\b\d[\d,.\s]{0,12}\s*(?:kilomet(?:er|re)s?|km|met(?:er|re)s?|m|miles?|mi|feet|ft)\b",re.I)
_EVENTS={
 "launch":r"launch(?:ed|ing)?",
 "sign":r"sign(?:ed|ing)?",
 "publish":r"publish(?:ed|ing)?|publication",
 "found":r"found(?:ed|ing)?|establish(?:ed|ment)?|inaugurat(?:ed|ion)",
 "open":r"open(?:ed|ing)?",
 "born":r"born|birth",
 "die":r"died|death",
}
_LEAD_SUFFIX=re.compile(r"\s*\(part \d+/\d+\)\s*$")
_BAD=re.compile(r"\b(?:references|bibliography|external links|see also|further reading|citations?|footnotes)\b",re.I)
_LOCATION=re.compile(r"\b(?:headquarters?|headquartered|seat(?:ed)?|based at|based in|located (?:in|at)|location)\b",re.I)
def fields(q):
    f=set()
    if re.search(r"\b(?:depth|deep|deepest)\b",q,re.I):
        f.add("max_depth" if re.search(r"\b(?:max(?:imum)?|deepest)\b",q,re.I) else "depth")
    if re.search(r"\b(?:elevation|height|high|tall)\b",q,re.I):f.add("elevation")
    if re.search(r"\b(?:length|how long)\b",q,re.I):f.add("length")
    if re.search(r"\b(?:where|headquarter(?:ed|s)?|seat)\b",q,re.I):f.add("location")
    if re.search(r"\b(?:wrote|author|written by)\b",q,re.I):f.add("author")
    if re.search(r"\b(?:space shuttle|which shuttle)\b",q,re.I):f.add("shuttle")
    if re.search(r"\b(?:when|date|year|published)\b",q,re.I):
        for event,rx in _EVENTS.items():
            if re.search(r"\b(?:"+rx+r")\b",q,re.I):f.add(event)
    return f

def article(url,title,query):
    entity=wd.public_entity(query)
    p=urlsplit(url)
    if not entity or p.scheme!="https" or p.netloc!="en.wikipedia.org" or p.query or p.fragment or not p.path.startswith("/wiki/"):return False
    asked=wd.words(entity);actual=wd.words(unquote(p.path.removeprefix("/wiki/")).replace("_"," ")+" "+title)
    return bool(asked&actual) and (asked<=actual or len(actual&asked)>=max(1,len(asked)-1))

def field_hits(text,wanted,table=False):
    out=set()
    lines=[x.strip() for x in text.splitlines() if x.strip() and not x.startswith("#")]
    chunks=lines if table else re.split(r"(?<=[.!?])\s+(?=[A-Z])|\n\s*\n","\n".join(lines))
    for line in chunks:
        if not line or len(line)>1600:continue
        label=line.split("|",1)[0].strip().casefold() if table and "|" in line else ""
        has_measure=bool(_MEASURE.search(line))
        if "depth" in wanted and has_measure and (re.search(r"\b(?:max\.?|maximum|average)?\s*depth\b",line,re.I) if not table else "depth" in label):out.add("depth")
        if "max_depth" in wanted and has_measure and re.search(r"\b(?:max\.?|maximum)\s+depth\b|\bdeepest\b",label if table else line,re.I):
            out.add("max_depth")
        if "elevation" in wanted and has_measure and (re.search(r"\b(?:elevation|above sea level|height)\b",line,re.I) if not table else any(w in label for w in ("elevation","height"))):out.add("elevation")
        if "length" in wanted and has_measure and (re.search(r"\b(?:length|stretch(?:es|ing)?|extend(?:s|ing)?|long)\b",line,re.I) if not table else "length" in label):out.add("length")
        if "location" in wanted and (_LOCATION.search(line) if not table else any(x in label for x in ("seat","headquarters","location"))):
            if re.search(r"\b[A-Z][a-zA-Z-]{2,}\b",line) and len(line)>20:out.add("location")
        if "author" in wanted and (re.search(r"\b(?:written by|novel by|book by|author (?:is|was)|by (?:the )?(?:[a-z]+ )?writer)\b",line,re.I) if not table else "author" in label):out.add("author")
        if "shuttle" in wanted:
            shuttle=bool(re.search(r"\b(?:Space Shuttle|shuttle)\s+[A-Z][A-Za-z-]+",line))
            launch_context=bool(re.search(r"\b(?:launch(?:ed|ing)?|aboard|carri(?:ed|es)|deployed)\b",line,re.I))
            if shuttle and (launch_context or table and any(x in label for x in ("launch vehicle","rocket","launch site"))):
                out.add("shuttle")
        for event in wanted&_EVENTS.keys():
            if re.search(r"\b(?:"+_EVENTS[event]+r")\b",label if table else line,re.I):
                if _DATE.search(line) or (event=="publish" and _YEAR.search(line)):
                    out.add(event)
    return out

def choose(doc,query,ranked,selected,splitter,has_injection):
    """Return (evidence, optional reconstructed contiguous source passage)."""
    wanted=fields(query)
    if not wanted or not article(doc.url,doc.page_title,query) or doc.is_login_wall or doc.is_outdated:return None
    import passage_plan
    opts=[]
    title=wd.words(doc.page_title)
    # Keep exact infobox matches; they already carry source row context.
    if selected:
        e=selected[0];s=e.item
        if s.kind=="table" and not has_injection(s.content) and not any(w.get("code") in {"injection","partial","outdated"} for w in s.warnings):
            if wanted<=field_hits(s.content,wanted,True):
                return e,None
    positional={id(s):i for i,s in enumerate(doc.slices)}
    for e in ranked:
        s=e.item
        if _BAD.search(s.title) or has_injection(s.content) or any(w.get("code") in {"injection","partial","outdated"} for w in s.warnings):continue
        if wd.words(_LEAD_SUFFIX.sub("",s.title).replace("(matched rows)",""))!=title:continue
        if s.kind=="table":
            if wanted<=field_hits(s.content,wanted,True):
                opts.append((1,-s.tokens,-s.order,e,None))
            continue
        if id(s) not in positional or not passage_plan._safe(s,has_injection):continue
        units=passage_plan._units(s.content,splitter)
        for i,(a,b) in enumerate(units[:120]):
            for j in range(i,min(i+4,len(units))):
                end=units[j][1]
                if end-a>950:break
                raw=s.content[a:end]
                if not (wanted<=field_hits(raw,wanted)):continue
                # Retain qualifiers in adjacent sentences of the same paragraph.
                left,right=i,j
                if i>0 and passage_plan._CONTEXT.search(s.content[units[i-1][0]:units[i-1][1]]) and "\n\n" not in s.content[units[i-1][1]:a]:left=i-1
                if j+1<len(units) and passage_plan._CONTEXT.search(s.content[units[j+1][0]:units[j+1][1]]) and "\n\n" not in s.content[end:units[j+1][0]]:right=j+1
                aa,bb=units[left][0],units[right][1]
                pid=f"{passage_plan.PREFIX}{positional[id(s)]}.{aa}.{bb}.{passage_plan._stamp(s)}"
                checked=passage_plan.reconstruct(doc,pid,splitter,has_injection)
                if checked:opts.append((2,-len(checked[1]),-s.order,e,(pid,checked)))
    if opts:
        _,_,_,e,plan=max(opts,key=lambda v:v[:3])
        return e,plan
    return None

def rank_proof(page,url,query,has_injection,instruction):
    """Quote only verified literal lead/infobox passages for the requested field."""
    wanted=fields(query)
    if not wanted or not article(url,page.title,query) or page.truncated:return ""
    asked=wd.words(wd.public_entity(query) or "")
    candidates=[]
    for idx,p in enumerate(page.passages[:1200]):
        if _BAD.search(p.heading) or has_injection(p.context) or instruction(p.context):continue
        text=p.text.strip()
        if not 12<=len(text)<=400:continue
        table=" | " in text
        hits=field_hits(text,wanted,table)
        if not hits:continue
        # A lead sentence naming the article or its own infobox row is
        # much safer than a later reference to a similarly named event.
        names=len(asked&wd.words(text))
        lead=not p.heading.strip()
        if not (lead or names>=max(1,len(asked)-1) or table and idx<100):continue
        place_detail=3 if "location" in hits and not table and re.search(r"\b(?:seated|headquartered|located|based)\s+(?:at|in)\b",text,re.I) else 0
        candidates.append((len(hits),3*bool(table and idx<100)+2*lead+names+place_detail,-idx,-len(text),text,hits))
    if not candidates:return ""
    candidates.sort(reverse=True,key=lambda x:x[:4])
    chosen=[];covered=set()
    for item in candidates:
        text,hits=item[-2:]
        if not hits-covered:continue
        if sum(len(t)+3 for t in chosen)+len(text)>430:continue
        chosen.append(text);covered|=hits
        if wanted<=covered:break
    if not chosen:return ""
    return " / ".join(chosen)
