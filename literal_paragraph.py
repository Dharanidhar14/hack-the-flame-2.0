"""Evidence selection for explicitly named literals in source paragraphs.

Exact case-preserving identifiers protect short SQL operators and underscored
parameters from lexical tokenization. Only original safe, contiguous text is
returned; an ambiguous match leaves ordinary ranking unchanged.
"""
import re
from urllib.parse import urlsplit
import passage_plan

_CAPS=re.compile(r"(?<![\w.-])[A-Z][A-Z0-9]{1,23}(?:[ \t]+[A-Z][A-Z0-9]{1,23}){0,3}(?![\w.-])")
_CODE=re.compile(r"(?<![\w.])[a-zA-Z][a-zA-Z0-9]*(?:_[a-zA-Z0-9]+)+(?![\w.])")
_PARAM=re.compile(r"(?<![\w.])([a-z][a-z0-9_]{3,50})\s+(?:argument|parameter|option|attribute)\b",re.I)
_SKIP={"SQL","HTTP","HTTPS","RFC","API","HTML","JSON","XML","URL","URI","TLS","CPU","GPU","IANA","PDF","CLI","FAQ"}
_FILLER={"what","which","when","where","why","how","does","do","is","are","was","were","can","could","would","should","will","the","a","an","and","or","for","of","in","on","to","be","as","with","if","it","their","they","them","ever","behave","behavior","difference","versus","compare","argument","parameter","option","attribute"}
_BAD=re.compile(r"\b(?:examples?|bibliography|references|navigation|contents|index)\b",re.I)

def literals(query):
    caps=[m[0] for m in _CAPS.finditer(query) if m[0] not in _SKIP]
    codes=_CODE.findall(query)
    names=list(dict.fromkeys(caps+codes+(_PARAM.findall(query) if codes else [])))
    if not 2<=len(names)<=4 or not re.search(r"\b(?:and|both|versus|compare)\b",query,re.I):return []
    return names

def _bag(text,tokenize):
    return {t for t in tokenize(text) if len(t)>2 and not t.isdigit() and t not in _FILLER}

def _all(text,names):
    # Exact identifiers, not substring matches inside a longer name.
    spans=[]
    for n in sorted(names,key=len,reverse=True):
        matches=[(m.start(),m.end()) for m in re.finditer(r"(?<![\w.-])"+re.escape(n)+r"(?![\w.-])",text)]
        fresh=[m for m in matches if not any(a<=m[0] and m[1]<=b for a,b in spans)]
        if not fresh:return False
        spans.extend(fresh)
    return True

def choose(doc,query,ranked,selected,tokenize,splitter,has_injection):
    if doc.is_login_wall or doc.is_outdated or doc.xbrl_alternate:return None
    names=literals(query)
    if not names or not selected or selected[0].item.kind!="section":return None
    u=urlsplit(doc.url)
    if u.scheme!="https" or u.query or u.username or u.password:return None
    terms=_bag(query,tokenize)-_bag(doc.page_title,tokenize)
    for n in names:terms-=_bag(n,tokenize)
    if not terms:return None
    first=selected[0].item
    if _all(first.content,names):return None
    choices=[]
    source_positions={id(s):i for i,s in enumerate(doc.slices)}
    for e in ranked[:40]:
        s=e.item
        if id(s) not in source_positions or _BAD.search(s.title) or not passage_plan._safe(s,has_injection) or any(w.get("code") in {"partial","outdated"} for w in s.warnings):continue
        offset=passage_plan._heading_offset(s.content)
        for m in re.finditer(r"\S[^\n]*(?:\n(?!\n)[^\n]+)*",s.content[offset:]):
            raw=m[0]
            if len(raw)<75 or len(raw)>1200 or not _all(raw,names):continue
            hits=_bag(raw,tokenize)&terms
            if len(hits)<min(2,len(terms)):continue
            a,b=offset+m.start(),offset+m.end()
            pid=f"{passage_plan.PREFIX}{source_positions[id(s)]}.{a}.{b}.{passage_plan._stamp(s)}"
            proof=passage_plan.reconstruct(doc,pid,splitter,has_injection)
            if proof:
                choices.append((len(hits),len(raw),e,pid,proof))
    choices.sort(key=lambda x:(-x[0],x[1]))
    if not choices:return None
    best=choices[0]
    if len(choices)>1 and choices[1][0]==best[0] and choices[1][4][1]!=best[4][1]:return None
    return best[2],best[3],best[4]
