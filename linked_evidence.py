"""One bounded second-stage hop from already fetched public documentation.

Only independently fetched and ranked pages can become results. Anchors,
surrounding text and URL slugs are lead signals, never proof of a fact.
"""
import re
from urllib.parse import urlsplit,urljoin,unquote
from lxml import html as lxml_html

_WORD=re.compile(r"[A-Za-z][A-Za-z0-9]{1,63}")
_STOP=set("compare difference differences between versus contrast and the what explain which how does should official documentation docs source about with for from using current latest version types type behavior behaviour details feature features".split())
_NAV=set("next previous prev home index contents navigation search menu top back more here link".split())
_SKIP_TAGS={"nav","header","footer","aside","form","script","style","noscript"}
_DOC=re.compile(r"(^|[./-])(?:docs?|documentation|manual|reference|library|standards|rfc)(?:[./-]|$)",re.I)
_RISK=re.compile(r"(?:^|[/.-])(?:login|logout|signin|signout|account|admin|auth|oauth|delete|remove|edit|subscribe|download|checkout|cart)(?:[/.-]|$)",re.I)

def words(s):
    return set(x.casefold() for x in _WORD.findall(s))-_STOP

def clauses(query):
    if len(query)>400 or not re.search(r"\b(?:compare|contrast|versus|vs\.?|difference(?:s)? between)\b",query,re.I):
        return None
    raw=re.sub(r"^\s*(?:compare|contrast|differences? between)\s+","",query,flags=re.I)
    pieces=re.split(r"\s+(?:and|versus|vs\.?)\s+",raw,flags=re.I)
    if len(pieces)!=2:return None
    a,b=map(words,pieces)
    shared=a&b
    left,right=a-shared,b-shared
    if not left or not right:return None
    if len(left)>8 or len(right)>8:return None
    return (a,left),(b,right)

def identity(url,title):
    p=urlsplit(url)
    return words((p.hostname or "")+" "+unquote(p.path)+" "+title)

def relevant(tokens, spec):
    full,distinct=spec
    return bool(tokens&distinct) and len(tokens&full)>=min(2,len(full))

def _safe(p):
    return (p.scheme=="https" and bool(p.netloc) and not p.username and not p.password
            and not p.query and not re.search(r"[%\\\x00-\x20]",p.path)
            and not _RISK.search(p.path) and not p.port and len(p.path)<=400)

def _document_site(p, query):
    return bool(_DOC.search(p.hostname+"/"+p.path.lstrip("/")) or
                (words(p.hostname)-{"www","com","org","net","io"}) & words(query))

def proposals(query, leads, pages, candidate_cls, has_injection):
    specs=clauses(query)
    if not specs:return []
    have=set(c.url.rstrip("/") for c in leads)
    loaded=[]
    for c,p in zip(leads,pages):
        if not p or p.truncated or p.replaced or p.superseded or not p.passages or not p.proof_html:continue
        try:
            u=urlsplit(p.final_url)
            if p.final_url!=c.url or not _safe(u) or not _document_site(u,query):
                continue
        except ValueError:continue
        ids=identity(p.final_url,p.title)
        if has_injection(p.title):continue
        loaded.append((c,p,ids))
    covered={i for i,spec in enumerate(specs) if any(relevant(ids,spec) for _,_,ids in loaded)}
    if len(covered)!=1:return []
    missing=1-next(iter(covered))
    spec=specs[missing]
    found={}
    for c,p,ids in loaded[:3]:
        if not relevant(ids,specs[1-missing]):continue
        try:
            root=lxml_html.fromstring(p.proof_html,parser=lxml_html.HTMLParser(no_network=True,recover=True))
        except (ValueError,TypeError,lxml_html.etree.ParserError):
            continue
        origin=urlsplit(p.final_url)
        for n,anchor in enumerate(root.iter("a")):
            if n>=2500:break
            if not anchor.get("href"):continue
            parents=list(anchor.iterancestors())
            navigation=any(parent.tag in _SKIP_TAGS or str(parent.get("role","")).casefold()=="navigation"
                   or any(re.search(r"(^|[-_])(?:nav|navbar|sidebar|toc|breadcrumb|dropdown)(?:$|[-_])",cls,re.I) for cls in parent.get("class","").split())
                   for parent in parents if isinstance(parent.tag,str))
            label=" ".join(anchor.text_content().split())
            if not label or len(label)>180 or has_injection(label) or label.casefold() in _NAV:continue
            try:
                u=urlsplit(urljoin(p.final_url,anchor.get("href")))
                if not _safe(u) or u.netloc!=origin.netloc:continue
                url=u._replace(fragment="").geturl()
            except (ValueError,TypeError):continue
            if url.rstrip("/") in have or not _document_site(u,query):continue
            pathwords=words(u.path)
            pathwords|={re.sub(r"v[0-9]+$","",w) for w in pathwords if re.search(r"[a-z]v[0-9]+$",w)}
            dest=identity(url,label)|pathwords
            slug=words(u.path.rsplit("/",1)[-1])-{"html","htm","md","php","index"}
            anchor_terms=words(label)
            exact=spec[1] <= slug|anchor_terms and bool(slug&spec[1]) and slug <= spec[0] and anchor_terms <= spec[0]
            if not (relevant(dest,spec) or exact) or not (pathwords&spec[1]):continue
            # A navigation link is only eligible if it names the missing
            # entity exactly, not a related article or a generic Next link.
            if navigation and not (spec[1] <= (slug|anchor_terms) and anchor_terms <= spec[0] and slug <= spec[0]):
                continue
            # At least one distinctive term must be in the link or its local
            # prose; a guessed path in a site navigation list is not enough.
            parent=next((p for p in parents if p.tag in {"p","li","dd","td"}),None)
            local=" ".join(parent.text_content().split())[:480] if parent is not None else label
            if has_injection(local) or not words(local)&spec[1]:continue
            s=4*len(dest&spec[1])+len(dest&spec[0])+len(anchor_terms&spec[1])-3*len(slug-spec[0])
            if url not in found or found[url][0]<s:
                found[url]=(s,label)
    ranked=sorted(found.items(),key=lambda item:(-item[1][0],len(item[0]),item[0]))
    if not ranked:return []
    return [candidate_cls(u,title) for u,(score,title) in ranked[:2] if score>=ranked[0][1][0]-2]
