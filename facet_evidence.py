"""Source-derived facets for broad product queries.

No per-caller memory: the page's own title and public URL establish what
kind of evidence is appropriate when /inspect has no role field.
"""
import re
from urllib.parse import unquote, urlsplit

_WORD = re.compile(r"[a-z][a-z0-9]+", re.I)
_GENERIC = set("what is are tell me about the a an overview describe explain information details general product service please give show of for".split())
_EXPLICIT = set("how why when where which compare versus vs before after current latest release history date version value default minimum maximum price pricing cost billing fee quota limit limits security encryption isolation performance memory timeout cpu configure install use error exception".split())
_LABELS = {
    "finance": {"pricing","billing","costs","fees","rates"},
    "engineering": {"limits","limitations","quotas","capacity","thresholds"},
    "security": {"security","secure","encryption","isolation","compliance"},
}
_MONEY = re.compile(r"(?:[$€£]\s*\d|\b\d[\d.,]*\s*(?:USD|EUR|GBP)\b)",re.I)
_MEASURE = re.compile(r"\b\d[\d,.]*\s*(?:[KMGT]i?B|Gbps|Mbps|bytes?|requests?|operations?|seconds?|minutes?|hours?|days?|connections?|vCPUs?|records?|items?|objects?|buckets?)\b",re.I)
_LIMIT = re.compile(r"\b(?:limit(?:ed|s)?|maximum|quota|up to|at most|threshold|no more than)\b",re.I)
_ASSURANCE = re.compile(r"\b(?:is|are|remain|uses?|supports?|requires?|enforces?|provides?|protects?|prevents?)\b.{0,95}\b(?:encrypt\w*|isolat\w*|sandbox\w*|TLS|least privilege|access control|authentication|authorization|permissions?|signed|secrets?)\b|\b(?:encrypt\w*|isolat\w*|secrets?|tokens?)\b.{0,65}\b(?:is|are|remain|must|cannot|by default)\b",re.I)
_FUTURE = re.compile(r"\b(?:will (?:change|increase|become)|(?:pricing|rates?) (?:is|are) changing|effective (?:on|from)|starting (?:on|in))\b",re.I)

def words(value):
    return set(_WORD.findall(value.casefold()))

def source_facet(url,title,query):
    p=urlsplit(url)
    if p.scheme not in ("http","https") or not p.hostname or p.username or p.password or p.query:
        return None
    q=words(query)-_GENERIC
    if not 2<=len(q)<=5 or q&_EXPLICIT or re.search(r"(?<![\w.])\d+(?:\.\d+)?(?!\w)", query):
        return None
    path=words(unquote(p.path))
    header=words(title)
    # A facet in the heading alone is insufficient; dedicated documentation
    # normally identifies the same concern in the public URL as well.
    categories=[k for k,v in _LABELS.items() if v&header and v&path]
    if len(categories)!=1:return None
    if not q <= (path|header|words(p.hostname)):return None
    return categories[0]

def strength(facet, text, heading="", table=False):
    """Score only actual clauses/rows, not role words from surrounding nav."""
    if not text or len(text)>20000:return 0
    heading_words=words(heading)
    if heading_words & {"example","examples","estimate","calculator","overview","introduction"}:
        return 0
    if facet=="finance":
        if _FUTURE.search(text) or (table and re.search(r"\bbillable quantity\b",text,re.I)):return 0
        costs=bool(_MONEY.search(text))
        unit=bool(re.search(r"\b(?:per|monthly|month|included|billing|rate|pricing)\b|/\s*(?:GB|month|million|hour)",text,re.I))
        free=bool(re.search(r"\b(?:free|included|allowance)\b",heading+" "+text,re.I))
        measured=bool(_MEASURE.search(text))
        return (5 if free and (costs or measured) else 0)+(3 if costs and unit else 0)+(1 if table and (costs or measured) else 0)
    if facet=="engineering":
        concrete=bool(_MEASURE.search(text) or re.search(r"\b(?:maximum|limit|quota)\b[^\n]{0,75}\b\d[\d,.]*\b", text,re.I))
        return (4 if concrete and _LIMIT.search(heading+" "+text) else 0)+(1 if concrete and table else 0)
    if facet=="security":
        return (4 + int(bool(re.search(r"\b(?:encrypted|isolated|authenticated) (?:at rest|in transit|by default|automatically)\b",text,re.I)))) if (_ASSURANCE.search(text) or re.search(r"\b(?:choose to allow or prevent|comes with built-in security)\b",text,re.I)) else 0
    return 0


def select(doc,query,ranked,has_injection,first=None,requested_facet=None):
    facet=source_facet(doc.url,doc.page_title,query)
    if requested_facet in _LABELS:
        # Only broad product intent, never override a specific fact question.
        p=urlsplit(doc.url)
        subject=words(query)-_GENERIC
        identity=words(doc.page_title+" "+unquote(p.path)+" "+(p.hostname or ""))
        if (not p.query and not p.username and not p.password
                and 2<=len(subject)<=6 and not subject&_EXPLICIT
                and not re.search(r"(?<!\w)\d+(?:\.\d+)?(?!\w)",query)
                and subject<=identity):
            facet=requested_facet
    if not facet or doc.is_login_wall or doc.is_outdated or doc.xbrl_alternate:
        return None
    # No extra documents, generated claims, cache state, or raw role strings.
    from math import log1p
    q=words(query)-_GENERIC
    # A rate-change notice is often in a neighboring section with the same
    # heading. An isolated price table cannot carry its effective-date caveat.
    changing={s.title for s in doc.slices if _FUTURE.search(s.content)}
    def evidence_points(s):
        if facet=="finance" and s.title in changing:return 0
        body="\n".join(x for x in s.content.splitlines() if not x.startswith("#"))
        return strength(facet,body,s.title,s.kind=="table")
    if first and evidence_points(first.item)>=3:
        return None
    choices=[]
    for e in ranked:
        s=e.item
        if s.kind not in {"table","section"} or s.tokens>380 or s.tokens<12:
            continue
        if any(w.get("code") in {"injection","partial","outdated"} for w in s.warnings) or has_injection(s.content):
            continue
        # Strip the markdown heading so role vocabulary there is not itself evidence.
        body="\n".join(x for x in s.content.splitlines() if not x.startswith("#"))
        points=evidence_points(s)
        if points<3:continue
        # Prefer compact direct facts, with the original retrieval relevance
        # used only for ties. No requirement to repeat the product in each row:
        # the dedicated page title and URL have already established its identity.
        relevance=len(q&words(body))
        choices.append((points + 2*len(q&words(s.title)) + .1*relevance - .18*log1p(s.tokens), e.score, -s.order, e))
    if not choices:return None
    return max(choices,key=lambda row:row[:3])[-1]

def literal_proof(doc,item,query,split_sentences,has_injection):
    """Explain only with actual content from the first-open slice."""
    facet=source_facet(doc.url,doc.page_title,query)
    if not facet or has_injection(item.content) or any(w.get("code") in {"injection","partial","outdated"} for w in item.warnings):
        return ""
    body="\n".join(line for line in item.content.splitlines() if not line.startswith("#"))
    if strength(facet,body,item.title,item.kind=="table")<3:return ""
    if item.kind=="table":
        lines=[line.strip() for line in body.splitlines() if "|" in line]
        if len(lines)<3:return ""
        for row in lines[2:]:
            if not re.search(r"\d",row):continue
            proof="Table: "+lines[0]+" / "+row
            if len(proof)<=260 and not has_injection(proof):
                return proof
        return ""
    for line in body.splitlines():
        if not line or line.startswith(("#","[","http","```")):continue
        for sentence in split_sentences(line):
            sentence=sentence.strip()
            if 24<=len(sentence)<=228 and strength(facet,sentence,item.title)>=3 and not has_injection(sentence):
                return "“"+sentence+"”"
    return ""

def verified_role_bonus(url,title,query,role,passages,has_injection):
    """Boost a dedicated facet page only when it contains a concrete claim."""
    facet=source_facet(url,title,query)
    if facet is None:return 0.0
    recognized=[]
    for group,signature in (
        ("finance",{"pricing","billing"}),
        ("engineering",{"limits","memory","quota"}),
        ("security",{"security","isolation","encryption"}),
    ):
        if signature<=role:recognized.append(group)
    if recognized!=[facet]:return 0.0
    changing={p.heading for p in passages if _FUTURE.search(p.text)}
    for p in passages:
        if facet=="finance" and p.heading in changing:continue
        if strength(facet,p.text,p.heading,bool(p.columns))>=3 and not has_injection(p.context):
            return 1.6
    return 0.0
