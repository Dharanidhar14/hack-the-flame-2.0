"""Current Python library objects from the live official Sphinx inventory.

Use only inventory-derived names and canonical page paths. No query is sent to
the index endpoint and no inventory text is substituted for source evidence.
"""
import asyncio,re,time,threading
from collections import defaultdict
import aiohttp
import python_inventory as pi

INDEX="https://docs.python.org/3/objects.inv"
_VERSION=re.compile(rb"# Version: (3\.\d{1,2})\r?\n")
_SKIP=re.compile(r"\b(?:Python\s+(?:v(?:ersion\s*)?)?3\.\d+|PEP\s*\d+|historical|deprecated|as of|release date|release history|end.of.life|(?:19|20)\d{2})\b",re.I)
_OTHER_LANGUAGE=re.compile(r"\b(?:in|using|for)\s+(?:JavaScript|TypeScript|Java|Rust|Ruby|Go|Bash|PowerShell|C\+\+|C#)(?![\w])",re.I)
_WORD=re.compile(r"(?<![\w.])[A-Za-z_][A-Za-z0-9_]*(?![\w.])")
_DOT=pi.QUALIFIED
_GENERIC={"open","close","read","write","get","set","start","stop","run","join","wait","release","add","remove","copy","name","value","type","time","count","data","length","path","file","text","format","index","append","update","print","test","match","find"}
_lock=threading.Lock()
_cache=(0,[])
_cooldown=0

def parse(raw):
    m=_VERSION.search(raw[:256])
    if not m:return []
    return pi.parse_inventory(raw,m.group(1).decode())

def select(query,entries):
    if _SKIP.search(query) or _OTHER_LANGUAGE.search(query) or len(query)>400:return []
    exact=set(_DOT.findall(query))
    plain=set(_WORD.findall(_DOT.sub(" ",query)))
    explicit=bool(re.search(r"\bPython\b",query,re.I))
    by_name=defaultdict(list);by_leaf=defaultdict(list)
    for e in entries:
        by_name[e.name].append(e)
        by_leaf[e.name.split(".")[-1]].append(e)
    # Fully spelled object or unique qualified class method. Do not let
    # partial suffix matches accidentally select several unrelated classes.
    qualified=[]
    for name in exact:
        hits=by_name.get(name) or [e for e in entries if e.name.endswith("."+name)]
        pages={e.page for e in hits}
        if len(pages)==1:qualified.append(hits[0])
    if qualified:
        found={e.page:e for e in qualified}
        return list(found.values()) if len(found)<=2 else []
    # Plain named class/module + exact member, grounded in the SAME entry.
    offers=defaultdict(list)
    for leaf in plain:
        hits=by_leaf.get(leaf,[])
        if not hits:continue
        for e in hits:
            parts=e.name.split(".")
            if len(parts)<2 or e.role=="py:module":continue
            parent_matches=(set(parts[:-1]) - {leaf}) & plain
            if not parent_matches:continue
            strong_member=leaf.casefold() not in _GENERIC and len(leaf)>=4 and len({x.page for x in hits})==1
            typed_parent=any(x[:1].isupper() or "_" in x for x in parent_matches)
            if not (explicit or strong_member or typed_parent):continue
            # Without Python intent or exact CamelCase parent, insist on a
            # distinctive unique member, not a generic coincidental phrase.
            score=10+4*strong_member+3*typed_parent+len(parent_matches)
            offers[e.page].append((score,e))
    if offers:
        best_by_page={p:max(vals,key=lambda x:(x[0],len(x[1].name))) for p,vals in offers.items()}
        sorted_pages=sorted(best_by_page.values(),key=lambda x:-x[0])
        tied=[e for score,e in sorted_pages if score>=sorted_pages[0][0]-2]
        if len(tied)>1:
            # An exact class/member can exist in threading, multiprocessing
            # and asyncio. Return each plausible official page, rather than
            # invent a particular module from its name.
            names={tuple(e.name.split(".")[-2:]) for e in tied}
            return tied if 1<len(tied)<=3 and len(names)==1 else []
        return [sorted_pages[0][1]]
    # Distinctive unique identifiers may be unqualified. Require code shape,
    # not just a generic word which happens to be a library object.
    standalone=[]
    for word in plain:
        shaped=bool(re.search(r"(?<=[a-z0-9])[A-Z]|_|\d",word))
        if not shaped or len(word)<4:continue
        hits=[e for e in by_leaf.get(word,[]) if e.role in {"py:class","py:function","py:method"}]
        if len({e.page for e in hits})==1:standalone.extend(hits[:1])
    pages={e.page:e for e in standalone}
    if len(pages)==1:return list(pages.values())
    if explicit:
        # Explicit Python plus one unambiguous named class/function or
        # explicitly identified module. Generic verbs alone never qualify.
        candidates=[]
        for word in plain:
            if len(word)<4 or word.casefold() in _GENERIC or word.casefold()=="python":continue
            hits=by_leaf.get(word,[])
            if len({e.page for e in hits})==1:
                for e in hits:
                    module_cue=e.role=="py:module" and bool(re.search(r"\b(?:module\s+"+re.escape(word)+r"|"+re.escape(word)+r"\s+module)\b",query,re.I))
                    if module_cue or (e.role!="py:module" and (word[:1].isupper() or "_" in word)):
                        candidates.append(e)
        pages={e.page:e for e in candidates}
        if len(pages)==1:return list(pages.values())
    return []

async def _load(session,agent,deadline):
    global _cache,_cooldown
    with _lock:
        if _cache[0]>time.monotonic():return _cache[1]
        if _cooldown>time.monotonic():return []
    remain=deadline-time.monotonic()
    if remain<.3:return []
    try:
        async with asyncio.timeout(min(1.7,remain)):
            async with session.get(INDEX,allow_redirects=False,headers={"User-Agent":agent,"Accept":"application/octet-stream"}) as r:
                if r.status in (403,429,503):
                    after=r.headers.get("Retry-After","")
                    with _lock:_cooldown=time.monotonic()+max(60,min(900,int(after))) if after.isdigit() else time.monotonic()+120
                    return []
                if r.status!=200 or (r.content_length or 0)>pi.MAX_COMPRESSED:return []
                data=bytearray()
                async for buf in r.content.iter_chunked(16384):
                    if len(data)+len(buf)>pi.MAX_COMPRESSED:return []
                    data.extend(buf)
        entries=await asyncio.to_thread(parse,bytes(data))
        if entries:
            with _lock:_cache=(time.monotonic()+1800,entries)
        return entries
    except (TimeoutError,aiohttp.ClientError,OSError,ValueError):
        return []

async def resolve(session,query,deadline,agent,candidate_cls):
    if _SKIP.search(query) or _OTHER_LANGUAGE.search(query) or len(query)>400:return []
    # Cache can be searched locally for all public queries. First fetch only
    # when explicit language, syntactic object mention, or technical evidence
    # has some prospect of matching, keeping ordinary news queries fast.
    explicit=bool(re.search(r"\bPython\b",query,re.I) or _DOT.search(query)
        or re.search(r"\b(?:class|module|method|function|argument|parameter|exception|iterator|API)\b",query,re.I)
        or re.search(r"\b[A-Za-z][A-Za-z0-9]*[a-z0-9][A-Z][A-Za-z0-9]*\b|\b[A-Za-z]+_[A-Za-z]+\b|\b[a-z]{3,}\d+\b",query))
    with _lock:has_cache=_cache[0]>time.monotonic()
    if not (explicit or has_cache):return []
    entries=await _load(session,agent,deadline)
    selected=await asyncio.to_thread(select,query,entries)
    return [candidate_cls("https://docs.python.org/3/"+e.page,e.name) for e in selected]

def exact_class_slice(doc,query,ranked,has_injection):
    """An exact class definition beats a factory that merely mentions it."""
    from urllib.parse import urlsplit
    p=urlsplit(doc.url)
    if p.scheme!="https" or p.netloc!="docs.python.org" or not re.fullmatch(r"/3(?:\.\d+)?/library/[a-zA-Z0-9_.-]+\.html",p.path):return None
    requested=set(re.findall(r"(?<![\w.])([A-Z][A-Za-z0-9]*[a-z0-9][A-Z][A-Za-z0-9]*)(?![\w.])",query))
    if len(requested)!=1:return None
    name=next(iter(requested))
    subject=re.split(r"\b(?:when|if|and|but|after|unless)\b",query,maxsplit=1,flags=re.I)[0]
    if not re.search(r"(?<![\w.])"+re.escape(name)+r"(?![\w.])",subject):return None
    choices=[]
    for e in ranked:
        s=e.item
        if (s.kind!="section" or not s.anchor or s.anchor.split(".")[-1]!=name
                or not re.match(r"^class\s+",s.title)
                or s.tokens>950 or len(e.hits)<2 or has_injection(s.content)
                or any(w.get("code") in {"injection","partial"} for w in s.warnings)):continue
        # If the query names a member or asks for a method, retain normal
        # exact-method selection instead of promoting the class overview.
        if re.search(r"\b(?:method|attribute|property)\b",query,re.I):return None
        query_members=set(re.findall(r"\b[A-Za-z_][A-Za-z0-9_]*\b",query))
        if any(x.item.anchor.startswith(s.anchor+".")
               and x.item.anchor.split(".")[-1] in query_members
               and len(x.item.anchor.split(".")[-1])>=3 for x in ranked):
            return None
        choices.append(e)
    return choices[0] if len(choices)==1 else None


def verified_first_definition(url, symbol, html, query):
    """Return first-open source proof only for an exact named inventory object.

    The index is a lead; the sanitized document and its actual selected
    signature must independently establish the object and question evidence.
    """
    from urllib.parse import urlsplit
    import extract
    import shared_pipeline
    p=urlsplit(url)
    if (p.scheme!="https" or p.netloc!="docs.python.org" or p.query or p.fragment
            or not re.fullmatch(r"/3/library/[a-zA-Z0-9_.-]+\.html",p.path)
            or not re.fullmatch(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*){1,5}",symbol)):
        return None
    if _SKIP.search(query) or _OTHER_LANGUAGE.search(query):
        return None
    # Require an explicit qualified spelling, including an exact Class.method
    # reference. The inventory has already disambiguated the owning module.
    aliases={symbol,".".join(symbol.split(".")[-2:])}
    if not any(re.search(r"(?<![\w.])"+re.escape(alias)+r"(?![\w.])",query) for alias in aliases):
        return None
    proof=shared_pipeline.verify(url,html,query)
    if not proof:return None
    matches=[s for s in proof.doc.slices if s.slice_id==proof.slice_id and s.anchor==symbol]
    if len(matches)!=1:return None
    item=matches[0]
    if (item.kind!="section" or item.tokens>1200
            or extract._has_injection(item.content)
            or any(w.get("code") in {"injection","partial","outdated"} for w in item.warnings)):
        return None
    subject=set(extract._terms(query))-set(extract._terms(symbol))-{"python","what","does","happen","when","how","which","explain","tell","meaning","function","method","object"}
    body="\n".join(x for x in item.content.splitlines() if not x.startswith("#"))
    covered=subject&set(extract._terms(body))
    if subject and len(covered)<min(2,len(subject)):return None
    if not subject and not re.search(r"\b(?:what|meaning|define|describe|explain)\b",query,re.I):return None
    # Exact non-subject code identifiers distinguish the requested fact
    # from a nearby but different exception or parameter.
    specific=set(extract._terms(" ".join(re.findall(r"\b(?:[A-Za-z]+[a-z][A-Z][A-Za-z0-9]*|[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]+)\b",query))))-set(extract._terms(symbol))
    choices=[]
    for line in body.splitlines():
        if not line or line.startswith(("http","[","```")):continue
        for sentence in extract._split_sentences_quote_aware(line):
            sentence=sentence.strip()
            if not 24<=len(sentence)<=245 or sentence.endswith("?") or extract._has_injection(sentence):continue
            terms=set(extract._terms(sentence))
            hits=terms&subject
            if subject and not hits:continue
            choices.append((len(terms&specific),len(hits),-len(sentence),sentence))
    if not choices:return None
    best=max(choices)
    # A different exception/parameter is never a substitute. Fallback to
    # ordinary discovery if this exact identifier cannot be quoted safely.
    if specific and best[0]==0:return None
    return proof.doc,best[3]
