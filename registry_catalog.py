"""Public, source-derived Internet registry discovery and exact rows.

Discover the registry from IANA's own published directory, then match the
actual identifier in original source rows, never indexed snippets.
"""
import re,time,threading
from urllib.parse import urlsplit,urljoin,unquote
from lxml import html as lxml_html

INDEX="https://www.iana.org/protocols"
_CACHE=(0,[])
_LOCK=threading.Lock()
_STOP=set("iana registry registries what is are was were how many which give me find tell list show code number value values reference references status registered assigned assignment assignments official according source table row name names current latest and or for of in the a an with from on to by does do".split())
_ROW_GENERIC=_STOP|{"application","audio","video","text","image","message","model","font","example","multipart","other","unknown","permanent","provisional","reserved","unassigned","deprecated","obsolete","none","yes","no","http","https","tls","uri","scheme","types","type","field","entries","entry","extension","protocol","port","service","transport","internet"}

def wanted(query):
    if not isinstance(query,str) or len(query)>400 or not re.search(r"\bIANA\b",query,re.I):return False
    if re.search(r"\b(?:as of|historical|deprecated in|(?:19|20)\d{2})\b",query,re.I):return False
    return True

def terms(text):
    return {w[:-1] if len(w)>4 and w.endswith("s") and not w.endswith("ss") else w for w in re.findall(r"[a-z][a-z0-9]+",text.casefold()) if w not in _STOP}

def registry_path(url):
    try:p=urlsplit(url)
    except ValueError:return None
    if p.scheme!="https" or p.hostname!="www.iana.org" or p.username or p.password or p.query:return None
    m=re.fullmatch(r"/assignments/([a-z][a-z0-9-]{2,100})(?:/[a-z][a-z0-9-]{2,100}\.xhtml)?/?",p.path)
    return m[1] if m else None

def parse_index(raw):
    if isinstance(raw,str):raw=raw.encode("utf-8")
    if len(raw)>2_100_000:return []
    try:root=lxml_html.fromstring(raw,parser=lxml_html.HTMLParser(no_network=True,recover=True))
    except (ValueError,TypeError,lxml_html.etree.ParserError):return []
    out=[]
    for a in root.xpath("//a[@href]")[:18000]:
        href=a.get("href")
        addr=urljoin(INDEX,href)
        slug=registry_path(addr)
        title=" ".join(a.text_content().split())
        if not slug or not 3<=len(title)<=200:continue
        out.append((slug,title))
    return out

def select(query,rows):
    if not wanted(query):return []
    q=terms(query)
    best={}
    for slug,label in rows:
        label_terms=terms(label);path_terms=terms(slug)
        common=q&label_terms
        if len(common)<2:continue
        score=3.0*len(common)+2.0*len(q&path_terms)+2.0*len(common)/max(1,len(label_terms))-.4*len(label_terms-common)
        # Exact contiguous directory labels beat incidental references.
        if " ".join(label.casefold().split()) in " ".join(query.casefold().split()):score+=2
        old=best.get(slug)
        if not old or score>old[0]:best[slug]=(score,label)
    ranked=sorted(best.items(),key=lambda x:(-x[1][0],x[0]))
    if not ranked:return []
    top=ranked[0][1][0]
    return [(f"https://www.iana.org/assignments/{slug}",label) for slug,(score,label) in ranked[:2] if score>=top-2.5]

def cached_rows():
    with _LOCK:
        return _CACHE[1] if _CACHE[0]>time.monotonic() else []

def remember_rows(rows):
    global _CACHE
    if rows:
        with _LOCK:_CACHE=(time.monotonic()+1800,rows)

def select_rows(doc,query,resolve,has_injection,max_tokens):
    if not wanted(query) or not registry_path(doc.url) or doc.is_login_wall or doc.is_outdated:return None
    hits={}
    for tbl in doc.tables_by_id.values():
        if tbl.parent_id or not tbl.headers:continue
        for i,(cells,is_sub) in enumerate(tbl.entries,1):
            if is_sub or not cells:continue
            for value in cells[:2]:
                label=value.strip()
                if not 3<=len(label)<=85 or label.casefold() in _ROW_GENERIC or not re.search(r"[A-Za-z]",label):continue
                if re.search(r"(?<![\w-])"+re.escape(label)+r"(?![\w-])",query,re.I):
                    hits.setdefault(label.casefold(),set()).add((tbl.base_id,i))
    # If a full qualified name is present, its shorter alias is not another row.
    labels=[x for x in hits if not any(x!=y and re.search(r"(?<![\w-])"+re.escape(x)+r"(?![\w-])",y,re.I) for y in hits)]
    if not 1<=len(labels)<=4 or any(len(hits[x])!=1 for x in labels):return None
    selected={next(iter(hits[x])) for x in labels}
    table_ids={t for t,_ in selected}
    if len(table_ids)!=1:return None
    base=next(iter(table_ids))
    sid=base+"--r"+"-".join(str(i) for _,i in sorted(selected))
    item=resolve(doc,sid)
    if (not item or item.tokens>max_tokens or has_injection(item.content)
            or any(w.get("code") in {"injection","partial","outdated"} for w in item.warnings)):return None
    return item

def proof(url,html,query):
    import extract
    if not registry_path(url) or len(html)>1_500_000 or not html.lstrip().startswith("<"):return None
    if extract._needs_browser_render(html):return None
    doc=extract.extract_document_from_html(html,url)
    if any(w.get("code") in {"injection","partial","login_required","outdated"} for w in doc.warnings):return None
    item=select_rows(doc,query,extract._resolve_row_slice,extract._has_injection,extract.MAX_FOCUSED_TABLE_TOKENS)
    if not item:return None
    lines=[x.strip() for x in item.content.splitlines() if "|" in x]
    if len(lines)<3:return None
    # An original row and its corresponding header, not a generated assertion.
    quote=lines[0]+" / "+lines[2]
    if len(quote)>280 or extract._has_injection(quote):return None
    return doc,quote
