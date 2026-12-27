"""Exact named function rows, verified against source-owned reference tables."""
import re
from urllib.parse import urlsplit

_NAME=re.compile(r"(?<![\w.])[a-zA-Z][a-zA-Z0-9]*(?:_[a-zA-Z0-9]+)+(?![\w.])")
def requested(query):
    if not isinstance(query,str) or len(query)>400:return ()
    return tuple(dict.fromkeys(_NAME.findall(query)))

def choose(doc,query,resolve,has_injection,max_tokens=500):
    names=requested(query)
    if len(names)==1 and re.search(r"\b(?:compare|versus|vs\.?|difference between)\b",query,re.I):return None
    if not 1<=len(names)<=3 or doc.is_login_wall or doc.is_outdated or doc.xbrl_alternate:return None
    u=urlsplit(doc.url)
    if u.scheme!="https" or u.query or u.username or u.password:return None
    found={n:[] for n in names}
    for tbl in doc.tables_by_id.values():
        if tbl.parent_id or not tbl.headers:continue
        header=" ".join(tbl.headers).casefold()
        # Require a real function-description reference table, not a passing
        # mention in an example or an arbitrary database row.
        if not re.search(r"\bfunction\b",header) or not re.search(r"\b(?:description|meaning|behavior|return(?:s| value)?)\b",header):continue
        for i,(cells,sub) in enumerate(tbl.entries,1):
            if sub or not cells:continue
            for n in names:
                if re.match(r"\s*"+re.escape(n)+r"\s*\(",cells[0]):
                    found[n].append((tbl.base_id,i))
    if not all(len(v)==1 for v in found.values()):return None
    picked={v[0] for v in found.values()}
    if len({b for b,_ in picked})!=1:return None
    base=next(iter(picked))[0]
    sid=base+"--r"+"-".join(str(i) for _,i in sorted(picked))
    result=resolve(doc,sid)
    if (not result or result.tokens>max_tokens or has_injection(result.content)
        or any(w.get("code") in {"injection","partial","outdated"} for w in result.warnings)):return None
    import extract
    generic={"postgresql","postgres","sqlite","python","what","which","where","when","why","how","does","do","is","are","can","could","would","should","the","a","an","and","or","for","of","in","on","to","about","function","functions","return","returns","value","values","mean","means","meaning","work","works","happen","happens","use","used","definition","explain","compare","versus","difference","between","result","results"}
    terms=set(extract._terms(query))-set(extract._terms(doc.page_title))-generic
    for n in names:terms-=set(extract._terms(n))
    if terms and not terms&set(extract._terms(result.content)):return None
    return result

def index_proof(url,html,query,name):
    """Only the exact matched source-index identifier may ground this shortcut."""
    import extract
    if requested(query)!=(name,) or not isinstance(html,str) or len(html)>1_500_000:return None
    if extract._needs_browser_render(html):return None
    doc=extract.extract_document_from_html(html,url)
    if any(w.get("code") in {"injection","partial","login_required","outdated"} for w in doc.warnings):return None
    item=choose(doc,query,extract._resolve_row_slice,extract._has_injection)
    if not item:return None
    # The original row (never a search-provider snippet) must contain
    # meaningful requested detail beyond the function name for specific questions.
    terms=set(extract._terms(query))-set(extract._terms(name))-set(extract._terms(doc.page_title))-{"postgresql","postgres","sqlite","happen","happens","value","values","does","what","function","work","return","returns","use","used","definition","meaning","explain","how"}
    body=" ".join(item.content.splitlines()[3:])
    opts=[]
    for line in extract._split_sentences_quote_aware(body):
        line=line.strip()
        overlap=terms&set(extract._terms(line))
        if 24<=len(line)<=210 and not extract._has_injection(line) and not line.endswith("?") and (not terms or overlap):
            opts.append((len(overlap),len(line),line))
    if not opts:return None
    text=max(opts)[2]
    return doc,f"{name}: {text}"
