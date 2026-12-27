"""Choose an original definitional paragraph over examples and incidental uses."""
import re
from urllib.parse import urlsplit
import passage_plan

_CAPS=re.compile(r"(?<![\w-])[A-Z]{2,15}(?:\s+[A-Z]{2,15}){1,3}(?![\w-])")
_DEF=re.compile(r"\b(?:is|are|means?|refers? to|specifies?|defines?|denotes?|represents?|describes?)\b",re.I)
_EXCLUDE=re.compile(r"\b(?:compare|versus|and|or|difference|default|how many|when|how much|latest|as of|version|which)\b",re.I)
_BAD=re.compile(r"\b(?:examples?|tutorial|references|bibliography|contents|navigation)\b",re.I)
_NUM=re.compile(r"^\s*\d+(?:\.\d+)*\.?\s+")
_PART=re.compile(r"\s*\(part \d+/\d+\)\s*$",re.I)
_FILLER={"what","is","are","does","do","in","a","an","the","of","for","to","meaning","define","explain","called","term"}
def _words(text):
    return tuple(w[:-1] if len(w)>4 and w.endswith("s") and not w.endswith("ss") else w for w in re.findall(r"[a-z][a-z0-9_]*",text.casefold()))
def _heading(text):
    return _PART.sub("",_NUM.sub("",text)).strip(" #¶")

def _paragraphs(s):
    off=passage_plan._heading_offset(s.content)
    # Blank-line separated original source paragraphs, no synthesized words.
    for m in re.finditer(r"\S[^\n]*(?:\n(?!\n)[^\n]+)*",s.content[off:]):
        if 55<=len(m[0])<=1350 and not m[0].startswith(("-","*","|",">")):
            yield off+m.start(),off+m.end(),m[0]
def _proof(doc,s,a,b,splitter,has_injection):
    if not passage_plan._safe(s,has_injection) or any(w.get("code") in {"partial","outdated"} for w in s.warnings):return None
    index=next((i for i,x in enumerate(doc.slices) if x is s),None)
    if index is None:return None
    pid=f"{passage_plan.PREFIX}{index}.{a}.{b}.{passage_plan._stamp(s)}"
    result=passage_plan.reconstruct(doc,pid,splitter,has_injection)
    return (pid,result) if result else None

def choose(doc,query,ranked,selected,splitter,has_injection):
    if doc.is_login_wall or doc.is_outdated or doc.xbrl_alternate or not selected or len(query)>180:return None
    u=urlsplit(doc.url)
    if u.scheme!="https" or u.query or u.username or u.password:return None
    if not re.search(r"\b(?:what\s+(?:is|are|does|do)|define|explain|meaning of)\b",query,re.I) or _EXCLUDE.search(query):return None
    # Single literal keyword action: require the full requested phrase in
    # the same original section, plus the definition starting with its label.
    caps=_CAPS.findall(query)
    action=None
    if len(caps)==1:
        parts=caps[0].split()
        if len(parts)>=3:action=(caps[0],parts[-1])
    # Otherwise use a simple definition question and exact normalized heading;
    # remove the source's own title words but no inferred entities.
    q=tuple(w for w in _words(query) if w not in _FILLER)
    title=set(_words(doc.page_title))
    remainder=tuple(w for w in q if w not in title)
    if not action and not (2<=len(remainder)<=5):return None
    matches=[]
    for e in ranked[:40]:
        s=e.item
        if _BAD.search(s.title) or not passage_plan._safe(s,has_injection):continue
        hdr=_heading(s.title)
        if action:
            full,label=action
            if not re.search(r"(?<!\w)"+re.escape(full)+r"(?!\w)",s.content):continue
            start=re.compile(r"^"+re.escape(label)+r"\s+(?:specifies?|means?|is|causes?|requires?|indicates?|prevents?|allows?)\b")
        else:
            heading_words=_words(hdr)
            if not 2<=len(heading_words)<=6 or not set(heading_words)<=set(q) or not (set(q)-set(heading_words))<=title:continue
            if " ".join(heading_words) not in " ".join(q):continue
            phrase=r"\b"+r"\s+".join(re.escape(w)+r"s?" for w in heading_words)+r"\b"
        for a,b,raw in _paragraphs(s):
            if action:
                if not start.search(raw):continue
                # Scope verb from requested phrase must be in the definition.
                scope=action[0].split()[1].casefold()
                if len(scope)>=4 and not re.search(r"\b"+re.escape(scope[:-1] if scope.endswith("e") else scope)+r"\w*\b",raw,re.I):continue
            else:
                if not (re.search(phrase,raw,re.I) or set(heading_words)<=set(_words(raw))) or not _DEF.search(raw):continue
            result=_proof(doc,s,a,b,splitter,has_injection)
            if result:matches.append((e,result))
    # Several genuine definitions could be different contexts; abstain.
    if len(matches)!=1:return None
    e,(pid,proof)=matches[0]
    if proof[1] in selected[0].item.content and selected[0].item.tokens<=200:return None
    return e,pid,proof
