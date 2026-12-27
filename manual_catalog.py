"""Verified explicit public command-manual lookup, independent of web providers.

SQLite's PRAGMA source uses an empty anchor and a visible syntax paragraph
rather than HTML headings. Restore only that source-owned structure. Never
render hidden text as evidence or infer missing entries.
"""
import re
from urllib.parse import urlsplit

SQLITE="https://www.sqlite.org/pragma.html"
CURL="https://curl.se/docs/manpage.html"
PRAGMA=re.compile(r"\bPRAGMA\s+(?:[A-Za-z_]\w*\.)?([A-Za-z_][A-Za-z0-9_]{1,60})\b",re.I)
FLAG=re.compile(r"(?<![\w-])--[A-Za-z0-9][A-Za-z0-9-]{1,48}(?![\w-])")
_SKIP=re.compile(r"\b(?:as of|historical|deprecated|release date|version history|(?:19|20)\d{2}|compare|versus|difference between)\b",re.I)
_GENERIC={"sqlite","pragma","curl","what","does","do","how","meaning","explain","configure","controls","control","option","flag","purpose","effect","define"}


def request(query):
    if not isinstance(query,str) or len(query)>350 or _SKIP.search(query):return None
    if re.search(r"\bsqlite\b",query,re.I):
        names={x.casefold() for x in PRAGMA.findall(query)}
        if len(names)==1:return SQLITE,next(iter(names)),"sqlite"
    if re.search(r"\bcurl\b",query,re.I):
        flags=set(FLAG.findall(query))
        if len(flags)==1:return CURL,next(iter(flags)),"curl"
    return None


def restore_sqlite_headings(soup,url,has_injection):
    p=urlsplit(url)
    if p.scheme!="https" or p.hostname not in {"www.sqlite.org","sqlite.org"} or p.path!="/pragma.html" or p.query or p.fragment:return
    for anchor in list(soup.find_all("a",attrs={"name":re.compile(r"^pragma_[a-z][a-z0-9_]{1,60}$")},limit=120)):
        name=anchor["name"][7:]
        parent=anchor.parent
        if not parent:continue
        if parent.name=="p":
            border=parent.find_next_sibling()
        else:
            # Some legacy entries put the empty anchor directly in the body.
            # Ignore a following hidden custom h; it contributes no text.
            border=anchor.find_next_sibling()
            if border and border.name=="h" and border.get("_id")==anchor["name"]:
                border=border.find_next_sibling()
        syntax=border.find_next_sibling() if border and border.name=="hr" else None
        if not syntax or syntax.name!="p" or not syntax.find("b"):continue
        visible=" ".join(syntax.stripped_strings)
        if (not re.match(r"^PRAGMA\s+(?:schema\.\s*)?"+re.escape(name)+r"\s*(?=[;=(&]|$)",visible,re.I)
                or len(visible)>500 or has_injection(visible)):continue
        if any(x.has_attr("hidden") or x.has_attr("inert") or str(x.get("aria-hidden","")).casefold()=="true" or re.search(r"display\s*:\s*none|visibility\s*:\s*hidden",str(x.get("style","")),re.I) for x in (syntax,*syntax.parents) if hasattr(x,"get")):continue
        # Title is a literal substring of the visible syntax and the actual
        # anchor identifies the section. No hidden heading text is copied.
        title=soup.new_tag("h3",id=anchor["name"])
        title.string="PRAGMA "+name
        syntax.insert_before(title)


def proof(url,html,query,name,kind):
    import extract
    if len(html)>1_500_000 or not html.lstrip().startswith("<"):return None
    if extract._needs_browser_render(html):return None
    doc=extract.extract_document_from_html(html,url)
    if doc.is_login_wall or doc.is_outdated or any(w.get("code") in {"injection","partial","outdated","login_required"} for w in doc.warnings):return None
    _,selected=extract.select_source_evidence(doc,query,allow_plan=True)
    if not selected:return None
    item=selected[0].item
    if item.kind!="section" or item.tokens>1500 or extract._has_injection(item.content) or any(w.get("code") in {"injection","partial","outdated"} for w in item.warnings):return None
    if kind=="sqlite":
        if item.anchor!="pragma_"+name and not re.match(r"^PRAGMA "+re.escape(name)+r"(?: \(part \d+/\d+\))?$",item.title,re.I):return None
    else:
        if name not in FLAG.findall(item.title):return None
    subject=set(extract._terms(query))-set(extract._terms(name))-_GENERIC
    opts=[]
    for line in item.content.splitlines():
        if not line or line.startswith(("#","[","http","```","PRAGMA ")):continue
        if kind=="curl" and name in FLAG.findall(line) and len(line)<75 and not re.search(r"[.!?]",line):continue
        for sentence in extract._split_sentences_quote_aware(line):
            text=sentence.strip()
            if not 15<=len(text)<=240 or text.endswith("?") or extract._has_injection(text) or text==name:continue
            hits=set(extract._terms(text))&subject
            if subject and not hits:continue
            opts.append((len(hits),-len(text),text))
    if not opts:return None
    # For a generic definition, prefer the first substantive source sentence,
    # not a distant qualification selected purely for length.
    why=max(opts)[2] if subject else opts[0][2]
    return doc,why


def select_sqlite(doc,query,ranked,has_injection):
    """Select the requested visible PRAGMA section, not incidental mentions."""
    req=request(query)
    if not req or req[2]!="sqlite":return None
    _,name,_=req
    p=urlsplit(doc.url)
    if p.scheme!="https" or p.hostname not in {"sqlite.org","www.sqlite.org"} or p.path!="/pragma.html" or p.query or p.fragment:return None
    if doc.is_login_wall or doc.is_outdated:return None
    import extract
    terms=set(extract._terms(query))-set(extract._terms(name))-_GENERIC
    choices=[]
    for e in ranked:
        item=e.item
        if item.kind!="section" or not re.fullmatch(r"PRAGMA "+re.escape(name)+r"(?: \(part \d+/\d+\))?",item.title,re.I):continue
        if any(w.get("code") in {"injection","partial","outdated"} for w in item.warnings) or has_injection(item.content):continue
        words=set(extract._terms(item.content))
        if terms and not terms&words:continue
        choices.append((len(terms&words),-item.order,e))
    return max(choices,key=lambda x:x[:2])[-1] if choices else None
