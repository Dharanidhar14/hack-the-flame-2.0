"""Conservative promotion of exact printed SEC table row labels.

The title, units and date headers must come from the same real table slice.
Do not substitute tagged data or guess a printed statement line.
"""
from __future__ import annotations
import re
import sec_facts

_CUES = frozenset("assets liabilities equity revenue revenues income profit losses loss cash flow flows expenses expense expenditure debt earnings shares inventory inventories receivables payables capital margin dividend dividends".split())
_STOP = frozenset("a an the of for in at as on and or with to from".split())

def _words(text):
    return [t for t in re.findall(r"[a-z]+",text.casefold()) if t not in _STOP]

def select(doc,query,ranked):
    """Return a compact existing evidence item only for a uniquely aligned label."""
    if not sec_facts.parse_url(doc.url) or doc.xbrl_alternate:
        return None
    import extract
    years=set(re.findall(r"\b(?:19|20)\d{2}\b",query))
    if not years:
        return None
    qwords=_words(query)
    cue=set(qwords)&_CUES
    if not cue:
        return None
    qphrase=" "+" ".join(qwords)+" "
    scale=next((u for u in ("million","billion","thousand") if re.search(r"\b"+u+r"s?\b",query,re.I)),None)
    options=[]
    for e in ranked:
        item=e.item
        if item.kind!="table" or "--r" not in item.slice_id or item.tokens>600:
            continue
        if any(w.get("code") in {"partial","injection","login_required"} for w in item.warnings) or extract._has_injection(item.content):
            continue
        lines=item.content.splitlines()
        sep=next((i for i,s in enumerate(lines) if re.match(r"^\s*---\s*\|",s)),None)
        if sep is None:
            continue
        header=" ".join(lines[:sep]).casefold()
        if not years<=set(re.findall(r"\b(?:19|20)\d{2}\b",header)):
            continue
        if scale and not re.search(r"\b"+scale+r"s?\b",header):
            continue
        matches=[]
        for row in lines[sep+1:]:
            if "|" not in row:
                continue
            cells=[c.strip() for c in row.split("|")]
            label=cells[0].strip("* ")
            words=_words(label)
            if len(words)<2 or not set(words)&cue or not (" "+" ".join(words)+" " in qphrase):
                continue
            numbers=[c for c in cells[1:] if re.fullmatch(r"\s*[$€£]?\s*\(?[\d,.]+\s*\)?\s*%?\s*",c)]
            if len(numbers)<len(years):
                continue
            matches.append((tuple(words),tuple(numbers)))
        if not matches or not cue<=set().union(*(set(w) for w,_ in matches)):
            continue
        # Prefer a full longer printed label over a contained generic label.
        matched={w for w,_ in matches}
        specificity=sum(len(w) for w in matched)
        options.append((specificity,len(matched),-item.tokens,tuple(sorted(matches)),e))
    if not options:
        return None
    options.sort(key=lambda x:x[:3],reverse=True)
    best=options[0]
    # Two equally specific but conflicting printed rows are ambiguous.
    if any(x[0:2]==best[0:2] and x[3]!=best[3] for x in options[1:]):
        return None
    return best[-1]
