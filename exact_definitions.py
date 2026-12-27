"""Literal option aliases and source-specific paired directive evidence."""
import re
from urllib.parse import urlsplit,unquote
import passage_plan

_FLAG=re.compile(r"(?<![\w-])(?:--[A-Za-z0-9][A-Za-z0-9-]{1,48}|-[A-Za-z0-9])(?![\w-])")
_OPTION_LABEL=re.compile(r"^(?:--[A-Za-z0-9][A-Za-z0-9-]{1,48}|-[A-Za-z0-9])(?:\s|,|=|$)")
_HYPHEN=re.compile(r"(?<![\w-])[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z][A-Za-z0-9]*){1,4}(?![\w-])")
_NUMBERED=re.compile(r"^\s*\d+(?:\.\d+)*\.?\s+")
_SCOPE=("request","response","client","server","input","output","synchronous","asynchronous")
_BAD=re.compile(r"\b(?:references|bibliography|see also|examples?)\b",re.I)

def option_label(label):
    return bool(len(label)<=150 and _OPTION_LABEL.match(label.strip()))

def _safe(s,has_injection):
    return (s.kind=="section" and not any(w.get("code") in {"injection","partial","outdated"} for w in s.warnings)
            and not has_injection(s.content) and "[Provenance:" not in s.content and "[quarantined" not in s.content.casefold())

def _words(s):
    return set(re.findall(r"[a-z][a-z0-9]+",s.casefold()))

def _plan(doc,parts,splitter,has_injection):
    ids=[]
    for s,a,b in parts:
        idx=next((i for i,x in enumerate(doc.slices) if x is s),None)
        if idx is None:return None
        ids.append(f"{idx}.{a}.{b}.{passage_plan._stamp(s)}")
    pid=passage_plan.PREFIX+"+".join(ids)
    result=passage_plan.reconstruct(doc,pid,splitter,has_injection)
    return (pid,result) if result else None

def option(doc,query,ranked,splitter,has_injection):
    flags=set(_FLAG.findall(query))
    if len(flags)!=1 or not re.search(r"\b(?:what|does|meaning|option|flag|explain|how|purpose|effect)\b",query,re.I):return None
    flag=next(iter(flags))
    if doc.is_login_wall or doc.is_outdated or doc.xbrl_alternate:return None
    title_terms=_words(doc.page_title+" "+unquote(urlsplit(doc.url).path.rsplit("/",1)[-1]))-{"docs","documentation","manual","page","linux","reference","manpage","options","option","command"}
    if not title_terms&_words(query):return None
    found=[]
    for e in ranked:
        s=e.item
        if not _safe(s,has_injection) or s.tokens>1000 or not option_label(s.title):continue
        if flag not in _FLAG.findall(s.title):continue
        # Heading-only navigation/synopsis does not establish behavior.
        body=s.content.split("\n",1)[-1].strip()
        if len(body)<35 or not re.search(r"[.!?]",body):continue
        if re.search(r"\b(?:synopsis|usage)\b",s.title,re.I):continue
        found.append(e)
    if len(found)==1:return found[0],None
    if found:return None
    # Preformatted manuals may retain option labels as original lines in an
    # OPTIONS section. Reconstruct the exact local definition only if unique.
    opts=[]
    for e in ranked:
        s=e.item
        if not any(x in s.title.casefold() for x in ("options","flags")) or _BAD.search(s.title) or not _safe(s,has_injection) or not passage_plan._safe(s,has_injection):continue
        units=passage_plan._units(s.content,splitter)
        for i,(a,b) in enumerate(units):
            raw=s.content[a:b].strip()
            if not option_label(raw) or flag not in _FLAG.findall(raw):continue
            end=b
            # Keep the definition and its qualifications until another
            # exact option header begins, or the bounded original slice ends.
            for j in range(i+1,min(i+7,len(units))):
                aa,bb=units[j]
                if option_label(s.content[aa:bb].strip()) or bb-a>1200:break
                end=bb
            if end-a<35 or not re.search(r"[.!?]",s.content[a:end]):continue
            plan=_plan(doc,[(s,a,end)],splitter,has_injection)
            if plan:opts.append((e,plan))
    return opts[0] if len(opts)==1 else None

def directive_pair(doc,query,ranked,splitter,has_injection):
    if doc.is_login_wall or doc.is_outdated or doc.xbrl_alternate:return None
    if not re.search(r"\b(?:and|both|compare|versus)\b",query,re.I):return None
    if re.search(r"\b(?:qualified|argument|parameter|exception|unless|what if|syntax)\b",query,re.I):return None
    # Explicitly named hyphenated terms must occur on either side of a
    # conjunction; a parent title such as Cache-Control is not a third term.
    symbols=[]
    for m in _HYPHEN.finditer(query):
        if m.start() and query[m.start()-1]=="-":continue
        symbols.append((m[0].casefold(),m.start(),m.end()))
    if len(symbols)<2 or len(symbols)>5:return None
    pair=None
    for a,b in zip(symbols,symbols[1:]):
        if re.fullmatch(r"\s*(?:and|versus|vs\.?)\s*",query[a[2]:b[1]],re.I):
            if pair is not None:return None
            pair=(a[0],b[0])
    if not pair or pair[0]==pair[1]:return None
    scope={x for x in _SCOPE if re.search(r"\b"+x+r"s?\b",query,re.I)}
    chosen=[]
    for symbol in pair:
        rows=[]
        for e in ranked:
            s=e.item
            label=_NUMBERED.sub("",s.title.strip()).strip(" #¶").casefold()
            if label!=symbol or not _safe(s,has_injection) or not passage_plan._safe(s,has_injection):continue
            if not re.search(r"(?<![\w-])"+re.escape(symbol)+r"(?![\w-])",s.content.split("\n",1)[-1],re.I):continue
            header=s.content.split("\n",1)[0].casefold()
            scoped=len(scope&set(re.findall(r"[a-z]+",header)))
            rows.append((scoped,e))
        if not rows:return None
        rows.sort(key=lambda v:v[0],reverse=True)
        if len(rows)>1 and (not scope or rows[0][0]<=rows[1][0]):return None
        chosen.append(rows[0][1])
    if chosen[0].item is chosen[1].item:return None
    parts=[]
    for symbol,e in zip(pair,chosen):
        s=e.item
        units=passage_plan._units(s.content,splitter)
        # Prefer the first substantive original paragraph defining the
        # exact term. Retain explicit conditions within the same paragraph.
        hit=None
        for i,(a,b) in enumerate(units):
            value=s.content[a:b]
            if len(value)>=45 and re.search(r"(?<![\w-])"+re.escape(symbol)+r"(?![\w-])",value,re.I):
                hit=i;break
        if hit is None:return None
        left,right=hit,hit
        while left>0 and "\n\n" not in s.content[units[left-1][1]:units[left][0]] and units[right][1]-units[left-1][0]<1000:left-=1
        while right+1<len(units) and "\n\n" not in s.content[units[right][1]:units[right+1][0]] and units[right+1][1]-units[left][0]<1000:right+=1
        parts.append((s,units[left][0],units[right][1]))
    plan=_plan(doc,parts,splitter,has_injection)
    return (chosen,plan) if plan else None
