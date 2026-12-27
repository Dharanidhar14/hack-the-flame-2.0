"""Deterministic, source-preserving passage plans for public document evidence.

This is an independent implementation on TrustSearch's existing parsed slice
model. It never generates facts, follows links, or consumes credentials. The
wire ID encodes source slice position, contiguous sentence boundaries and a
content fingerprint; a changed page cannot silently resolve an old plan.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import blake2s
from collections import Counter
from math import log1p
import re
import os

PREFIX = 'ep1:'
MAX_PLAN_CHARS = 2400
MAX_FRAGMENT_CHARS = 1500
MAX_PARTS = 3
MAX_CANDIDATES = 24
_MULTI = re.compile(r'\b(?:and|both|compare|versus|respectively|as well as|along with)\b', re.I)
_NUMBER = re.compile(r'\b(?:how many|how much|number|count|amount|price|cost|limit|capacity|size|bits?|bytes?|rate|percent|duration|timestamp|counter|years?|dates?|when)\b', re.I)
_NUMBER_VALUE = re.compile(r'(?<!\w)[-+]?\d[\d,.]*(?:\s*[%$€£]|\b)')
_CONTEXT = re.compile(r'\b(?:unless|except|only if|provided that|however|otherwise|not|never|must|may not)\b', re.I)
_BAD_TITLE = re.compile(r'^(?:references|bibliography|table of contents|related links|further reading|contents|external links|footnotes|published specification)\b', re.I)
_META = re.compile(r'^\s*(?:stream|rfc|std|issn|doi|isbn|obsoletes|updates|category|published specification|copyright)\s*:', re.I)
_SAFE_TAG = re.compile(r'^[0-9a-f]{16}$')
_PART = re.compile(r'(\d{1,5})\.(\d{1,6})\.(\d{1,6})\.([0-9a-f]{16})')

@dataclass(frozen=True)
class Fragment:
    index: int
    start: int
    end: int
    stamp: str
    text: str
    hits: frozenset[str]
    rank: float
    heading_hits: frozenset[str]

    @property
    def key(self) -> str:
        return f'{self.index}.{self.start}.{self.end}.{self.stamp}'


def _stamp(sl) -> str:
    return blake2s((sl.slice_id + '\0' + sl.content).encode('utf-8'), digest_size=8).hexdigest()


def _safe(sl, has_injection) -> bool:
    # Do not split quarantined material, a quote from an article about attacks,
    # user submissions, or code; these have provenance/context semantics.
    return (sl.kind == 'section' and not sl.batch_group and not _BAD_TITLE.search(sl.title)
            and '```' not in sl.content and '[Provenance:' not in sl.content
            and '[quarantined' not in sl.content.casefold()
            and not any(w.get('code') == 'injection' for w in sl.warnings)
            and not has_injection(sl.content) and not has_injection(sl.title))


def _heading_offset(text: str) -> int:
    m = re.match(r'\A(?:#{1,6} [^\n]*\n\s*)', text)
    return m.end() if m else 0


def _units(text: str, splitter) -> list[tuple[int,int]]:
    """Offsets into the untouched source; never use regenerated sentence text."""
    offset = _heading_offset(text)
    out=[]
    for line in re.finditer(r'[^\n]+', text[offset:]):
        value=line.group(0); base=offset+line.start()
        if not value.strip():continue
        # Keep lists and quote-marked lines whole.
        chunks=[value.strip()] if value.lstrip().startswith(('-', '*', '>', '|')) else splitter(value)
        if (os.environ.get("TRUSTSEARCH_EXACT_DEFINITIONS","0")=="1"
                and re.search(r"\b(?:OPTIONS|Flags)\b",text[:_heading_offset(text)],re.I)):
            # HTML man pages sometimes flatten consecutive preformatted
            # option definitions into one sentence unit. Restore exact
            # boundaries at an option label following sentence punctuation.
            chunks=[piece for chunk in chunks for piece in
                    re.split(r"(?<=[.!?])\s+(?=-{1,2}[A-Za-z0-9])",chunk)]
        at=0
        for s in chunks:
            p=value.find(s,at)
            if p<0: # atypical whitespace: preserve the entire source line
                out.append((base,base+len(value)));break
            out.append((base+p,base+p+len(s)));at=p+len(s)
        if len(out)>=500:break
    return out


def _render(sl,start,end) -> str:
    heading=sl.content[:_heading_offset(sl.content)].strip()
    body=sl.content[start:end].strip()
    return (heading+'\n\n' if heading and start>=_heading_offset(sl.content) else '')+body


def _candidate(index,sl, start,end,terms,weights,tokenize,number_intent):
    raw=sl.content[start:end]
    body=raw[_heading_offset(raw):] if start==0 else raw
    hits=frozenset(set(tokenize(body)) & terms)
    hh=frozenset(set(tokenize(sl.title)) & terms)
    if not hits or (len(hits)<2 and not (hits & hh)):return None
    score=sum(weights.get(t,1) for t in hits)+0.18*sum(weights.get(t,1) for t in hh-hits)
    if number_intent and _NUMBER_VALUE.search(body):score+=0.25
    score/=1+len(body)/1600
    return Fragment(index,start,end,_stamp(sl),_render(sl,start,end),hits,score,hh)


def _best_fragment(index,sl,terms,weights,tokenize,splitter,number_intent):
    units=_units(sl.content,splitter)
    if not units:return None
    body_start=_heading_offset(sl.content)
    full=_candidate(index,sl,body_start,len(sl.content),terms,weights,tokenize,number_intent)
    if not full:return None
    if len(full.text)<=MAX_FRAGMENT_CHARS:return full
    candidates=[]
    for i,(a,b) in enumerate(units):
        for j in range(i,min(len(units),i+5)):
            end=units[j][1]
            if end-a>MAX_FRAGMENT_CHARS-200:break
            if j==i and not set(tokenize(sl.content[a:b]))&terms:continue
            f=_candidate(index,sl,a,end,terms,weights,tokenize,number_intent)
            if f:candidates.append(f)
    if not candidates:return None
    # Only compress when all substantive words seen in the full slice remain.
    # Never omit a relevant numerical/exception-bearing sentence, preserving
    # important qualifications instead of shortening blindly.
    for f in sorted(candidates,key=lambda x:(-x.rank,len(x.text),x.start)):
        if not full.hits<=f.hits:continue
        omitted=[sl.content[a:b] for a,b in units if not(f.start<=a and b<=f.end)]
        if any(set(tokenize(t))&terms and (_CONTEXT.search(t) or number_intent and _NUMBER_VALUE.search(t)) for t in omitted):continue
        if len(f.text)<0.8*len(sl.content):return f
    return None



# Explicit independent questions may need two proof-bearing spans, not merely
# the two highest lexical overlaps. Restrict this branch to clear conjunctions
# and verify each clause against its own source text.
_INTENT_FILLER = {'what','which','where','when','how','does','do','did','called','often','times','too','if','happen','happens','explain','compare','give','tell','describe','definition','control','taken'}
_EXCEPTION = re.compile(r'\b(?:exception|error|raises?)\b',re.I)
_ERROR_STATEMENT = re.compile(r'\brais(?:e|es|ed|ing)\s+(?:an?\s+)?(?:[\w.]+\s*)?(?:Error|Exception)\b',re.I)
_TIME_REL = re.compile(r'\b(?:as of|at the start|until|before|after|during|when|begins?|starts?)\b',re.I)
_NEGATIVE = re.compile(r'\b(?:not|never|cannot|doesn.t|does not|lost|except|without)\b',re.I)


def _expanded(words):
    out=set(words)
    for w in tuple(out):
        if len(w)>=4 and w.endswith('s'):out.add(w[:-1])
        if len(w)>6 and w.endswith('ship'):out.add(w[:-4])
    return out


# This normalization is used only to decide whether adding another section
# is necessary, never as evidence or to rewrite source text.
_PLAN_FILLER = {'behave','behavior','handle','mode','modes','result','results','test','non'}
_PLAN_EQUIV = {'changed':'change','changes':'change','changing':'change',
               'rounding':'round','rounded':'round','rounds':'round',
               'called':'call','calling':'call','raises':'raise','raised':'raise',
               'copied':'copy','copying':'copy','releasing':'release','released':'release'}

def _missing_facets(query, first, common, tokenize):
    def norm(t):
        return _PLAN_EQUIV.get(t,t)
    terms=_expanded(tokenize(query))-common-_INTENT_FILLER-_PLAN_FILLER-{
        'bit','bits','version','versions','number','numbers','date','dates','year','years'}
    terms={norm(t) for t in terms if not t.isdigit() and not(t.endswith('s') and t[:-1] in terms)}
    coverage={norm(t) for t in _expanded(tokenize(first))}
    if re.search(r"\b(?:does not exist|doesn.t exist|does not exist|nonexistent)\b",first,re.I):
        coverage.add('missing')
    return terms-coverage


def _facet_queries(query,tokenize,common):
    pieces=re.split(r'\band\s+(?=(?:what|which|when|where|how|why)\b)',query,flags=re.I)
    if len(pieces)==1:pieces=re.split(r'\b(?:and|as well as|along with)\b',query,flags=re.I)
    if not 2<=len(pieces)<=3:return []
    result=[]
    for p in pieces:
        raw=_expanded(tokenize(p))
        terms=raw-common-_INTENT_FILLER
        if not terms:terms=raw-_INTENT_FILLER
        if not terms:return []
        result.append((p,terms))
    if len(result)==2 and result[0][1]==result[1][1]:return []
    return result


def _facet_window(index,sl,clause,terms,global_terms,tokenize,splitter):
    units=_units(sl.content,splitter)
    if not units:return None
    heading=_expanded(tokenize(sl.title))
    matches=heading&terms
    context=heading&global_terms
    numeric=bool(_NUMBER.search(clause))
    exc=bool(_EXCEPTION.search(clause))
    time=bool(re.search(r'\b(?:when|time|snapshot)\b',clause,re.I))
    neg=bool(_NEGATIVE.search(clause))
    options=[]
    stamp=_stamp(sl)
    bags=[_expanded(tokenize(sl.content[a:b])) for a,b in units]
    for i,(start,_) in enumerate(units):
        body=set()
        for j in range(i,min(i+7,len(units))):
            end=units[j][1]
            raw=sl.content[start:end]
            if len(raw)>MAX_FRAGMENT_CHARS-300:break
            body.update(bags[j]); hits=body&terms
            if not hits:continue
            if len(hits)==1 and not matches and len(context)<2 and len(terms)>1:continue
            # A question containing its concrete answer type is scored by that type.
            # Exact heading words beat an unrelated sibling's passing reference.
            strength=2.1*len(hits)/max(1,len(terms))+2.8*len(matches)/max(1,len(terms))
            if re.search(r"\bexample(?:s)?\b", sl.title,re.I) or raw.lstrip().startswith("Example"):strength-=0.85
            strength+=.22*min(len(context),4)
            if exc:strength+=1.3 if _ERROR_STATEMENT.search(raw) else -.4
            if time:strength+=.65 if _TIME_REL.search(raw) else 0
            if numeric:strength+=.5 if _NUMBER_VALUE.search(raw) else 0
            if neg:strength+=.35 if _NEGATIVE.search(raw) else 0
            if raw.strip().endswith('?'):strength-=.7
            # Retain neighboring qualifying sentences in the same paragraph.
            left,right=i,j
            for k in (i-1,j+1):
                if 0<=k<len(units) and _CONTEXT.search(sl.content[units[k][0]:units[k][1]]):
                    if k<i and '\n\n' not in sl.content[units[k][1]:start]:left=k
                    elif k>j and '\n\n' not in sl.content[end:units[k][0]]:right=k
            a,b=units[left][0],units[right][1]
            text=_render(sl,a,b)
            if len(text)>MAX_FRAGMENT_CHARS:continue
            strength -= len(text)/2400
            options.append(Fragment(index,a,b,stamp,text,frozenset(hits),strength,frozenset(matches)))
    best=max(options,key=lambda f:(f.rank,len(f.hits),-len(f.text),-f.start),default=None)
    if best and len(sl.content)<=MAX_FRAGMENT_CHARS:
        a=_heading_offset(sl.content); text=_render(sl,a,len(sl.content))
        return Fragment(index,a,len(sl.content),stamp,text,best.hits,best.rank,best.heading_hits)
    return best


def _explicit_plan(doc,slices,query,tokenize,splitter,common):
    facets=_facet_queries(query,tokenize,common)
    if not facets:return None
    global_terms=_expanded(tokenize(query))-common-_INTENT_FILLER
    picks=[]
    for clause,terms in facets:
        found=[]
        for i,s,orig_score in slices[:MAX_CANDIDATES]:
            f=_facet_window(i,s,clause,terms,global_terms,tokenize,splitter)
            if f and f.rank>=1.2 and len(f.hits)>=1:found.append(f)
        if not found:return None
        if os.environ.get("TRUSTSEARCH_CLAUSE_COVERAGE","0")=="1":
            # An exact body match to every substantive clause term outranks
            # a heading-heavy fragment missing one of those terms.
            complete=[f for f in found if terms<=f.hits]
            if complete:found=complete
        best=max(found,key=lambda x:(x.rank,len(x.hits),-len(x.text),-x.index))
        if any(best.index==x.index for x in picks):return None  # a single existing slice should answer it
        picks.append(best)
    if len(picks)<2:return None
    if sum(len(p.text)+2 for p in picks)>MAX_PLAN_CHARS:return None
    return PREFIX+'+'.join(x.key for x in picks),'\n\n'.join(x.text for x in picks)

def choose(doc,selected,query,tokenize,splitter,has_injection):
    """Return a conservative plan or None. No changes to table/chart selections."""
    if not selected or not query.strip():return None
    first=selected[0].item
    if not _safe(first,has_injection):return None
    # An exact qualified API definition is already a stable atomic evidence
    # unit. Do not pull sibling definitions into that answer.
    qualified=re.findall(r"\b[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+\b",query)
    if len(qualified)==1 and first.anchor and (first.anchor==qualified[0] or first.anchor.endswith('.'+qualified[0])):
        return None
    raw_terms=set(tokenize(query))
    common=set(tokenize(doc.page_title))
    terms=raw_terms-common
    if len(terms)<2:terms=raw_terms
    # Removing document title terms makes the facts, not the page name, distinguish sections.
    if len(terms)<2:return None
    positional={id(s):i for i,s in enumerate(doc.slices)}
    if id(first) not in positional:return None
    slices=[(positional[id(e.item)],e.item,e.score) for e in selected[:MAX_CANDIDATES] if id(e.item) in positional and _safe(e.item,has_injection)]
    counts=Counter(t for _,s,_ in slices for t in set(tokenize(s.content))&terms)
    weights={t:log1p((len(slices)+1)/(counts[t]+1)) for t in terms}
    numeric=bool(_NUMBER.search(query))
    explicit=None
    missing = _missing_facets(query, first.content, common, tokenize)
    if missing:
        explicit=_explicit_plan(doc,slices,query,tokenize,splitter,common)
    if explicit:return explicit
    a=_best_fragment(positional[id(first)],first,terms,weights,tokenize,splitter,numeric)
    # A failed compression safety check must preserve the first section, not silently shorten it.
    if a is None:return None
    parts=[a];covered=set(a.hits)|set(a.heading_hits)
    if missing and _MULTI.search(query) and len(terms)>=3:
        others=[]
        for idx,s,score in slices[1:]:
            # Recover another explicitly named aspect. A merely incidental cross-reference
            # is insufficient: its own heading must identify the new field.
            f=_best_fragment(idx,s,terms,weights,tokenize,splitter,numeric)
            if not f:continue
            new=(set(f.hits)|set(f.heading_hits))-covered
            salient=new & set(f.heading_hits)
            # At least one requested aspect in its heading AND evidence in the actual body.
            if not salient or not (set(f.hits)&new or len(f.hits)>=2):continue
            if len(salient)==1 and len(next(iter(salient)))<4:continue
            others.append(f)
        for f in sorted(others,key=lambda x:(-sum(weights.get(t,1) for t in ((set(x.hits)|set(x.heading_hits))-covered)),-x.rank,x.index)):
            new=(set(f.hits)|set(f.heading_hits))-covered
            if not new or not new & set(f.heading_hits):continue
            if sum(len(x.text)+2 for x in parts)+len(f.text)>MAX_PLAN_CHARS:continue
            parts.append(f); covered|=set(f.hits)|set(f.heading_hits)
            if len(parts)>=MAX_PARTS:break
    if len(parts)==1 and len(a.text)>=0.8*len(first.content):return None
    return PREFIX+'+'.join(x.key for x in parts), '\n\n'.join(x.text for x in parts)


def reconstruct(doc,slice_id,splitter,has_injection):
    """Resolve without a query, cache or hidden state; reject stale or invalid coordinates."""
    if not slice_id.startswith(PREFIX) or len(slice_id)>200:return None
    pieces=slice_id[len(PREFIX):].split('+')
    if not 1<=len(pieces)<=MAX_PARTS:return None
    out=[];seen=set();warnings=[];title=None
    for p in pieces:
        m=_PART.fullmatch(p)
        if not m:return None
        i,a,b=map(int,m.groups()[:3]); sig=m[4]
        if i>=len(doc.slices) or i in seen:return None
        sl=doc.slices[i]
        if not _safe(sl,has_injection) or _stamp(sl)!=sig:return None
        units=_units(sl.content,splitter)
        starts={v[0] for v in units}|{_heading_offset(sl.content)}
        ends={v[1] for v in units}|{len(sl.content)}
        if a not in starts or b not in ends or not 0<=a<b<=len(sl.content):return None
        text=_render(sl,a,b)
        if not text or len(text)>MAX_FRAGMENT_CHARS:return None
        seen.add(i);out.append(text);warnings.extend(sl.warnings);title=title or sl.title
    content='\n\n'.join(out)
    if len(content)>MAX_PLAN_CHARS:return None
    return title,content,warnings
