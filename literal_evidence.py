"""Literal identifiers and operator definitions from source-owned slices.

No benchmark-specific names or answer values. Match exact spelling and
preserve original rows/sections, including qualifiers and provenance.
"""
import re

_HYPHENATED = re.compile(r"(?<![\w-])[A-Z][A-Za-z0-9]*(?:-[A-Z][A-Za-z0-9]*){1,4}(?![\w-])")
_OPERATOR = re.compile(r"(?<![!<>=?@#|&+*/%~-])(?:->>|#>>|@>|<@|\?\||\?&|@@|@\?|->|#>|\|\||&&|!=|<>|>=|<=|==|\?)(?![!<>=?@#|&+*/%~-])")

def exact_section(doc,query,ranked,is_injection):
    symbols=set(_HYPHENATED.findall(query))
    if len(symbols)!=1:return None
    symbol=next(iter(symbols))
    # A complete numbered definition heading, not a near-neighbour that
    # merely cites the term. Preserve the existing original slice ID.
    pattern=re.compile(r"^(?:\d+(?:\.\d+)*\.?\s+)?"+re.escape(symbol)+r"(?:\s*¶|\s*#)?$",re.I)
    matches=[]
    for e in ranked:
        s=e.item
        if s.kind!="section" or not pattern.fullmatch(s.title.strip()) or s.tokens>1000:
            continue
        if not re.search(r"(?<![\w-])"+re.escape(symbol)+r"(?![\w-])",s.content.split("\n",1)[-1],re.I):
            continue
        if len(e.hits)<2 or any(w.get("code") in {"partial","injection"} for w in s.warnings) or is_injection(s.content):
            continue
        if "[quarantined" in s.content or "[Provenance: user-submitted content]" in s.content:continue
        matches.append(e)
    return matches[0] if len(matches)==1 else None

def exact_operator_rows(doc,query,resolve,is_injection,max_tokens):
    if not re.search(r"\boperators?\b",query,re.I):return None
    # A terminal question mark is punctuation, not a requested operator.
    symbols=set()
    for m in _OPERATOR.finditer(query):
        if m[0]=="?" and not re.match(r"(?:[\s`'\"),]+)(?:and\b|or\b|operators?\b)",query[m.end():],re.I) and not (m.start()>0 and query[m.start()-1]=="`"):
            continue
        symbols.add(m[0])
    if not 2<=len(symbols)<=4:return None
    results=[]
    for tbl in doc.tables_by_id.values():
        if tbl.parent_id or not any("operator" in h.casefold() for h in tbl.headers):continue
        found={s:[] for s in symbols}
        for idx,(cells,is_sub) in enumerate(tbl.entries,1):
            if is_sub or not cells:continue
            # PostgreSQL-like reference rows use a typed expression followed
            # by a result-type arrow. Other tables use a dedicated label cell.
            label=cells[0].strip().split("→",1)[0].strip()
            if len(label)>100:continue
            hits={m[0] for m in _OPERATOR.finditer(label)}
            for s in symbols&hits:found[s].append(idx)
        if not all(len(v)==1 for v in found.values()):continue
        indices=sorted({v[0] for v in found.values()})
        if len(indices)!=len(symbols):continue
        sid=tbl.base_id+"--r"+"-".join(map(str,indices))
        item=resolve(doc,sid)
        if (item and item.tokens<=max_tokens and not is_injection(item.content)
            and not any(w.get("code") in {"partial","injection"} for w in item.warnings)):
            results.append(item)
    return results[0] if len(results)==1 else None
