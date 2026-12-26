"""Bounded public Sphinx inventory lookup for explicit versioned Python API queries.

Inventory entries are source leads only, not factual evidence. Existing fetch,
rank, freshness and response limits remain in control.
"""
from __future__ import annotations
import re
import zlib
from dataclasses import dataclass
from urllib.parse import urlsplit

MAX_COMPRESSED=650_000
MAX_UNCOMPRESSED=4_000_000
MAX_ROWS=50_000
VERSION=re.compile(r"\bPython\s+(?:v(?:ersion\s*)?)?(3\.\d{1,2})(?![\d.])\b",re.I)
DOC_CUE=re.compile(r"\b(?:documentation|docs?|library|module|class|method|function|api|signature|parameter|argument|return|exception)\b",re.I)
IDENT=re.compile(r"^[A-Za-z_][A-Za-z_0-9]*(?:\.[A-Za-z_][A-Za-z_0-9]*)*$")
QUALIFIED=re.compile(r"(?<![\w.])([A-Za-z_][A-Za-z_0-9]*(?:\.[A-Za-z_][A-Za-z_0-9]*)+)(?![\w.])")
SAFE_PAGE=re.compile(r"(?:library|reference|c-api|howto|tutorial)/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\.html\Z")
ROLES={"py:module","py:class","py:function","py:method","py:attribute","py:data","py:exception","py:property","py:decorator"}

@dataclass(frozen=True)
class Entry:
    name:str
    role:str
    page:str

def requested_version(query:str)->str|None:
    versions=set(VERSION.findall(query))
    # Explicit one minor version only; don't conflate a patch-specific query
    # or a multi-version comparison with the current minor-version docs.
    if len(versions)!=1:return None
    if not (DOC_CUE.search(query) or QUALIFIED.search(query)):return None
    return versions.pop()

def parse_inventory(raw:bytes, version:str)->list[Entry]:
    if len(raw)>MAX_COMPRESSED:return []
    parts=raw.split(b"\n",4)
    if len(parts)!=5:return []
    header=[x.rstrip(b"\r") for x in parts[:4]]
    if header[0]!=b"# Sphinx inventory version 2" or header[1]!=b"# Project: Python" or header[2]!=f"# Version: {version}".encode() or b"zlib" not in header[3]:
        return []
    try:
        decoder=zlib.decompressobj()
        body=decoder.decompress(parts[4],MAX_UNCOMPRESSED+1)
        if len(body)>MAX_UNCOMPRESSED or not decoder.eof or decoder.unconsumed_tail or decoder.unused_data:return []
        rows=body.decode("utf-8",errors="strict").splitlines()
        if len(rows)>MAX_ROWS:return []
    except (ValueError,UnicodeError,zlib.error):return []
    out=[]
    for line in rows:
        if len(line)>1500:continue
        fields=line.split(maxsplit=4)
        if len(fields)!=5:continue
        name,role,priority,loc,_=fields
        if role not in ROLES or not IDENT.fullmatch(name):continue
        if not re.fullmatch(r"-?\d{1,3}",priority):continue
        page=loc.split("#",1)[0]
        if not SAFE_PAGE.fullmatch(page) or any(p in {".",".."} for p in page.split("/")):continue
        out.append(Entry(name,role,page))
    return out

def choose_entries(query:str, entries:list[Entry])->list[Entry]:
    written_tokens=set(re.findall(r"\b[A-Za-z_][A-Za-z_0-9]*\b",query))
    tokens={t.casefold() for t in written_tokens}
    qualified={q.casefold() for q in QUALIFIED.findall(query)}
    plain_tokens=set(re.findall(r"\b[A-Za-z_][A-Za-z_0-9]*\b",QUALIFIED.sub(" ",query).casefold()))
    qlow=query.casefold()
    by_page={}
    def offer(e,score):
        prev=by_page.get(e.page)
        if prev is None or score>prev[0]:by_page[e.page]=(score,e)
    # Full exact or unique qualified suffix match.  An ambiguous short suffix
    # never chooses a page unless a separately mentioned module disambiguates.
    for q in qualified:
        matches=[e for e in entries if e.name.casefold()==q or e.name.casefold().endswith("."+q)]
        exact=[e for e in matches if e.name.casefold()==q]
        if exact: matches=exact
        if len({e.page for e in matches})>1:
            matches=[e for e in matches if e.name.casefold().split(".")[0] in plain_tokens]
        if len({e.page for e in matches})==1:
            for e in matches:offer(e,100+len(q.split(".")))
    # Strong module evidence: a library module immediately specified with the
    # version, a quoted module token, or explicitly described as a module.
    # Do not promote generic words that merely happen to name Python modules.
    module_entries=[e for e in entries if e.role=="py:module"]
    version_match=VERSION.search(query)
    after=query[version_match.end():] if version_match else ""
    for e in module_entries:
        name=e.name.casefold()
        if len(name)<2:continue
        escaped=re.escape(name)
        nearby=bool(re.match(r"\s*[,;:]?\s*(?:the\s+)?"+escaped+r"(?![\w.])",after,re.I))
        explicit=bool(re.search(r"(?<![\w.])(?:"+escaped+r"\s+module|module\s+"+escaped+r")(?![\w.])|[`'\"]"+escaped+r"[`'\"]",qlow))
        if nearby or explicit:
            # If a named object is also in the query, use its actual page (e.g.
            # asyncio.TaskGroup rather than the generic asyncio index).
            children=[x for x in entries if x.name.casefold().startswith(name+".")
                      and x.name.split(".")[-1].casefold() in tokens
                      and len(x.name.split(".")[-1])>=4]
            # Explicit typed symbol beats common words which coincidentally name
            # other objects (e.g. a CamelCase class vs ordinary prose words).
            distinctive=[x for x in children if x.name.split(".")[-1] in written_tokens
                         and (any(c.isupper() for c in x.name.split(".")[-1])
                              or "_" in x.name.split(".")[-1])]
            if distinctive: children=distinctive
            unique_object_pages={x.page for x in children}
            if len(unique_object_pages)==1:
                for x in children:offer(x,60)
            else:offer(e,40)
    if not by_page:return []
    ranked=sorted(by_page.values(),key=lambda x:(-x[0],x[1].page))
    # If a qualified/explicit object outranks a generic module, retain only
    # high-confidence object sources. If competing equally strong unrelated
    # generic modules are named, leave to wide search rather than guessing.
    strongest=ranked[0][0]
    winners=[x[1] for x in ranked if x[0]>=strongest-3]
    if len(winners)>2:return []
    return winners[:2]

def lookup(query:str, raw:bytes)->list[tuple[str,str]]:
    version=requested_version(query)
    if not version:return []
    return [(f"https://docs.python.org/{version}/{e.page}",e.name) for e in choose_entries(query,parse_inventory(raw,version))]
