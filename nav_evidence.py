"""Conservative navigation cleanup and exact command definition evidence.

Actual content is preserved. Link directories, provenance-bearing user posts,
forms and genuine data tables must not be mistaken for site chrome.
"""
import re
from urllib.parse import urlsplit,unquote
from bs4 import Tag

_NAV_HINT=re.compile(r"(?:^|[\s_-])(?:nav(?:bar|header|footer|igation|box)?|menu|menubar|sidebar|breadcrumb|dropdown|toc)(?:$|[\s_-])",re.I)
_NAV_WORDS={"prev","previous","next","home","up","menu","search","about","documentation","download","support"}
_NAV_TABLE_WORDS={"prev","previous","next","home","up"}
_CMP=re.compile(r"^\s*(?:compare|contrast|differences? between)\s+",re.I)
_DEF=re.compile(r"^([A-Za-z0-9_.+-]+)(?:\s+[A-Za-z0-9_.+-]+){0,3}\s+[-–—]\s+\S",re.ASCII)

def _labels(tag):
    return " ".join([str(tag.get("id") or ""), " ".join(tag.get("class") or []),str(tag.get("role") or "")])

def prune(soup, is_user, has_injection):
    """Return whether discarded navigational text contained an injection."""
    saw=False
    for tag in list(soup.find_all(["aside","div","section","ul","ol","table"])):
        if tag.attrs is None or tag.parent is None:continue
        marker=_labels(tag)
        if not _NAV_HINT.search(marker) or is_user(tag):continue
        if tag.find(["h1","main","article","form","pre","code","figure","canvas","svg","blockquote","q"]) is not None:continue
        # Do not treat documentation's own linked content hierarchy as chrome
        # except for marked menu/sidebar/dropdown containers.
        if len(tag.find_all("p",recursive=True,limit=4))>=3:continue
        anchors=tag.find_all("a",href=True,limit=300)
        anchors=[a for a in anchors if a["href"] and not str(a["href"]).startswith(("javascript:","#"))]
        if len(anchors)<4:continue
        if any(is_user(a) for a in anchors):continue
        labels=[" ".join(a.stripped_strings) for a in anchors]
        text=" ".join(tag.stripped_strings)
        if not text or len(text)>16000:continue
        link_chars=sum(len(x) for x in labels)
        # Preserve release histories, even when implemented as a dropdown.
        if len(re.findall(r"(?<!\d)\d{4}-\d{2}-\d{2}(?!\d)",text))>=2:continue
        if tag.find(["table"]) is not None or tag.name=="table":
            if len(tag.find_all("tr",limit=4))>3:continue
            nav_labels={x.casefold() for x in labels}&_NAV_TABLE_WORDS
            if not (len(nav_labels)>=3 and re.search(r"nav(?:header|footer|igation)",marker,re.I)):continue
        elif link_chars/max(1,len(text))<.72:
            continue
        # Large semantic content lists commonly have actual paragraphs. This
        # must be a compact navigation container, not the document body.
        if any(len(" ".join(p.stripped_strings))>120 for p in tag.find_all("p",limit=3)):continue
        if has_injection(text) or any(has_injection(str(a.get("title") or "")) for a in anchors):
            saw=True
        tag.decompose()
    return saw

def _tokens(s):
    return tuple(re.findall(r"[a-z0-9][a-z0-9_.+]*",s.casefold()))

def exact_name_definition(doc, query, ranked, has_injection):
    """For general two-command comparisons use the man page's real NAME.

    No substitution for queries asking options, dates, numeric parameters,
    examples or subcommands. Require exact command label and page slug.
    """
    q=_CMP.sub("",query.strip())
    if q==query.strip() and not re.search(r"\s+(?:versus|vs\.?)\s+",q,re.I):return None
    if not re.fullmatch(r"[A-Za-z0-9_.+\s-]{3,120}",q.rstrip("?")):return None
    parts=re.split(r"\s+(?:and|versus|vs\.?)\s+",q.rstrip("?"),flags=re.I)
    if len(parts)!=2:return None
    p=urlsplit(doc.url)
    if p.scheme!="https" or p.query or p.username or p.password:return None
    slug=unquote(p.path.rstrip("/").rsplit("/",1)[-1])
    slug=re.sub(r"\.[1-9]$","",re.sub(r"\.html?$","",slug))
    wanted=[_tokens(x) for x in parts]
    actual=_tokens(slug)
    if not actual or len(actual)>4 or actual not in wanted or wanted[0]==wanted[1]:return None
    if doc.is_login_wall or doc.is_outdated or doc.xbrl_alternate:return None
    choices=[]
    for e in ranked:
        s=e.item
        if s.kind!="section" or s.title.strip().casefold() not in {"name","name top"} or s.tokens>100:continue
        if any(w.get("code") in {"injection","partial","outdated"} for w in s.warnings):continue
        body=" ".join(line.strip() for line in s.content.splitlines() if line.strip() and not line.startswith("#"))
        m=re.split(r"\s+[-–—]\s+",body,maxsplit=1)
        if len(m)!=2 or not _DEF.match(body) or _tokens(m[0])!=actual or len(m[1])<12 or has_injection(s.content):
            continue
        choices.append(e)
    return choices[0] if len(choices)==1 else None

_BROAD_EXCLUDE=re.compile(r"\b(?:how|what|when|why|where|which|default|minimum|maximum|version|release|history|date|cost|pricing|price|security|performance|latency|timeout|parameter|option|flag|syntax|example|exception)\b|\d|\w+\(.*?\)",re.I)
_INTRO=re.compile(r"^(?:\d+(?:\.\d+)*\.?\s*)?(?:overview|introduction|description|summary)\s*[#¶]*$",re.I)
_LINK_LIST=re.compile(r"(?im)^\s*(?:table of contents|search documentation|skip to|menu|navigation)\b")
_FILLER={"the","a","an","of","for","to","in","on","with","and","or","official","documentation","docs","manual","reference","guide","compare","contrast","difference","differences","between"}
def _bag(s):
    return set(re.findall(r"[a-z][a-z0-9]+",s.casefold()))-_FILLER

def broad_comparison_section(doc,query,ranked,has_injection,first=None):
    """Return a source-aligned overview only for general subject comparisons."""
    q=_CMP.sub("",query.strip()).rstrip("?")
    if q==query.strip().rstrip("?") and not re.search(r"\s+(?:versus|vs\.?)\s+",q,re.I):return None
    if _BROAD_EXCLUDE.search(q):return None
    if any(w.casefold() not in doc.page_title.casefold() for w in re.findall(r"\b[A-Z][a-z]+[A-Z]\w*\b",q)):return None
    parts=re.split(r"\s+(?:and|versus|vs\.?)\s+",q,flags=re.I)
    if len(parts)!=2 or max(map(len,parts))>65:return None
    bags=list(map(_bag,parts))
    if not all(1<=len(x)<=6 for x in bags):return None
    diffs=[bags[0]-bags[1],bags[1]-bags[0]]
    if not all(diffs):return None
    if doc.is_login_wall or doc.is_outdated or doc.xbrl_alternate:return None
    u=urlsplit(doc.url)
    if u.scheme!="https" or u.query or u.username or u.password:return None
    slug=_bag(unquote(u.path.rsplit("/",1)[-1]))-{"html","htm","php","md"}
    slug|={re.sub(r"v\d+$","",w) for w in slug if re.search(r"[a-z]v\d+$",w)}
    title=_bag(doc.page_title)
    scores=[4*len(slug&d)+len(title&d) for d in diffs]
    i=max(range(2),key=lambda j:scores[j])
    if scores[i]<2 or scores[i]-scores[1-i]<2:return None
    own,other=diffs[i],diffs[1-i]
    if first is not None:
        current=first.item
        h=_bag(current.title)
        body=current.content.split("\n",1)[-1].strip()[:420]
        # An existing document-title overview is already source aligned.
        # Preserve it, including actual comparison lists rather than selecting
        # a matching but narrower secondary section.
        if (h and h <= title and h&own and _bag(body)&own
                and not _LINK_LIST.search(body) and current.kind=="section"
                and not has_injection(current.content)
                and not any(w.get("code") in {"injection","partial","outdated"} for w in current.warnings)):
            return None
    choices=[]
    valid_ids={id(s) for s in doc.slices}
    for e in ranked:
        s=e.item
        if id(s) not in valid_ids or s.kind!="section" or s.tokens<24 or s.tokens>1100 or s.batch_group:continue
        if any(w.get("code") in {"injection","partial","outdated"} for w in s.warnings) or has_injection(s.content):continue
        h=_bag(s.title)
        heading_matches=len(h&own)
        if heading_matches==0 and not _INTRO.match(s.title.strip()):continue
        if re.search(r"\b(?:example|history|changelog|prerequisites|configuration|limitations|troubleshoot)\b",s.title,re.I):continue
        paras=[x.strip() for x in re.split(r"\n\s*\n",s.content) if x.strip() and not x.startswith("#")]
        if not paras or _LINK_LIST.search("\n".join(paras[:3])):continue
        first=paras[0]
        if len(first)<55 or not re.search(r"[.!?]",first) or first.startswith(("-","|",chr(96)*3)):continue
        if not (_bag(first)&own):continue
        if not heading_matches and not (_bag("\n".join(paras[:3]))&other):continue
        if heading_matches and len(h&other)>heading_matches:continue
        extra=h-(bags[i]|{"overview","intro","introduction","description","summary"})
        points=5*heading_matches-1.8*len(extra)+2*len(h&bags[i])+1.0*bool(_bag(first)&other)
        if heading_matches==0:points=12 if _bag(first)&other else 2
        choices.append((points,-s.order,e.score,e))
    if not choices:return None
    return max(choices,key=lambda x:x[:3])[-1]

def intro_prefix(doc,e,splitter,has_injection):
    """Optional original contiguous paragraphs, using the standard cold-open ID."""
    import passage_plan
    s=e.item
    if not passage_plan._safe(s,has_injection) or len(s.content)<=1500:return None
    if re.search(r"\b(?:advantages? and disadvantages?|pros and cons)\b",s.content,re.I):return None
    start=passage_plan._heading_offset(s.content)
    body=s.content[start:]
    paras=list(re.finditer(r"\S[\s\S]*?(?=\n\s*\n|\Z)",body))
    if len(paras)<2:return None
    stop=0
    for m in paras[:3]:
        if m.group().lstrip().startswith(("-","|",chr(96)*3)):break
        if m.end()>1250:break
        stop=m.end()
    if stop<280 or stop>=len(body)*.8:return None
    remaining=body[stop:].lstrip()
    if re.match(r"(?i)(?:however|but|unless|except|otherwise|note that|in contrast)\b",remaining):return None
    end=start+stop
    units=passage_plan._units(s.content,splitter)
    if end not in {b for _,b in units}:return None
    idx=next((i for i,x in enumerate(doc.slices) if x is s),None)
    if idx is None:return None
    pid=f"{passage_plan.PREFIX}{idx}.{start}.{end}.{passage_plan._stamp(s)}"
    checked=passage_plan.reconstruct(doc,pid,splitter,has_injection)
    return (pid,checked) if checked else None
