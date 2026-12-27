"""Direct, verified Caselaw Access Project reporter citation lookup.

The Harvard Caselaw Access Project makes case data available under CC0.
Only exact reporter metadata is used to route a query. The public HTML
opinion, not a predicted URL or search summary, supplies the returned text.
"""
from __future__ import annotations
import re
from html import escape
from datetime import date
from urllib.parse import urlsplit
from bs4 import BeautifulSoup
from yarl import URL

_REPORTERS={"us":"us","f":"f","f2d":"f2d","f3d":"f3d","fsupp":"f-supp","fsupp2d":"f-supp-2d","fsupp3d":"f-supp-3d"}
CITE=re.compile(r"\b(\d{1,4})\s+(U\.\s*S\.|F\.\s*Supp\.(?:\s*[23]d)?|F\.\s*[23]d|F\.)\s+(\d{1,4})\b",re.I)
_PATH=re.compile(r"^/(us|f|f2d|f3d|f-supp|f-supp-2d|f-supp-3d)/(\d{1,4})/html/(\d{4})-01\.html$")


def citation_key(s):
    m=CITE.search(s or "")
    if not m:return None
    slug=_REPORTERS.get(re.sub(r"[\s.]","",m[2]).casefold())
    return (slug,int(m[1]),int(m[3])) if slug and int(m[1])>0 and int(m[3])>0 else None


def parse_url(url):
    try:p=urlsplit(url)
    except (TypeError,ValueError):return None
    if p.scheme!="https" or p.netloc!="static.case.law" or p.query or p.fragment:return None
    m=_PATH.fullmatch(p.path)
    if not m:return None
    return m[1],int(m[2]),int(m[3])


def target(key):
    slug,volume,page=key
    base=f"https://static.case.law/{slug}/{volume}"
    name=f"{page:04d}-01"
    return base+"/cases/"+name+".json",base+"/html/"+name+".html"


def validate_case(data,key):
    if not isinstance(data,dict):return None
    cites=data.get("citations",[])
    if not any(isinstance(c,dict) and c.get("type")=="official" and citation_key(c.get("cite"))==key for c in cites):
        return None
    name=data.get("name_abbreviation")
    if not isinstance(name,str) or not 3<=len(name)<=180:return None
    try:stamp=date.fromisoformat(data.get("decision_date",""))
    except (ValueError,TypeError):return None
    if stamp>date.today():return None
    cite=next(c["cite"] for c in cites if c.get("type")=="official" and citation_key(c.get("cite"))==key)
    return name,cite,stamp


async def resolve(session,query,deadline,user_agent,candidate_cls,fetch_json):
    keys=[]
    for m in CITE.finditer(query):
        key=citation_key(m[0])
        if key and key not in keys:keys.append(key)
    out=[]
    for key in keys[:2]:
        meta,url=target(key)
        data=await fetch_json(session,meta,adapter="caselaw",deadline=deadline,user_agent=user_agent)
        verified=validate_case(data,key)
        if not verified:continue
        name,cite,stamp=verified
        lead=candidate_cls(url,f"{name}, {cite}",f"Harvard Caselaw Access Project; exact official reporter citation {cite}, decision date {stamp.isoformat()}.",stamp)
        setattr(lead,"verified_caselaw_catalog",True)
        out.append(lead)
    return out


def claim_query(url,query):
    """For a verified exact reporter citation, extract the user's asserted claim."""
    key=parse_url(url)
    m=CITE.search(query)
    if not key or not m or citation_key(m[0])!=key:return None
    tail=query[m.end():].strip()
    quoted=re.search(r'(?:claim|statement)\s*:\s*["“]([^"”]{8,700})["”]',tail,re.I)
    if quoted:return quoted[1]
    prose=re.search(r'\b(?:claim(?:s|ed|ing)?|assert(?:s|ed|ing)?)\s+that\s+(.{12,700}?)(?:[.!?](?:\s|$)|$)',tail,re.I)
    return prose[1].strip() if prose else None


def prepare_html(html,url):
    """Preserve reporter text and structurally distinguish court opinions."""
    key=parse_url(url)
    if not key:return html
    soup=BeautifulSoup(html,"lxml")
    body=soup.select_one(".casebody")
    if not body or body.get("data-firstpage")!=str(key[2]):return html
    head=body.select_one(".head-matter")
    party=head.select_one(".parties") if head else None
    if not party or not body.select_one("article.opinion"):return html
    main=soup.new_tag("main")
    h=soup.new_tag("h1");h.string=party.get_text(" ",strip=True);main.append(h)
    # Headnotes, when present, are editorial text and cannot be passed off as
    # the court's majority. Retain metadata separately for citation requests.
    if head:
        metadata=soup.new_tag("section")
        heading=soup.new_tag("h2");heading.string="Reporter metadata";metadata.append(heading)
        for p in head.select(".docketnumber,.decisiondate,.otherdate,.court")[:8]:
            t=soup.new_tag("p");t.string=p.get_text(" ",strip=True);metadata.append(t)
        main.append(metadata)
    types={"majority":"Majority opinion","concurrence":"Concurring opinion","dissent":"Dissenting opinion",
           "plurality":"Plurality opinion","per_curiam":"Per curiam opinion"}
    for article in list(body.select("article.opinion")):
        typ=article.get("data-type","").casefold()
        section=soup.new_tag("section")
        h2=soup.new_tag("h2");h2.string=types.get(typ,"Court opinion");section.append(h2)
        # Preserve all actual opinion text, including quotations, original
        # paragraphs and footnotes. No holding or words are invented.
        for child in list(article.contents):section.append(child.extract())
        main.append(section)
    if not main.select("section h2"):return html
    return "<html><head><title>"+escape(h.get_text(" ",strip=True))+"</title></head>"+str(main)+"</html>"


def holding_passage(doc,ranked,query):
    """Find a literal majority sentence/window for explicit claim-quote tasks.

    Never turn a lexical match into a support/contradiction verdict. If the
    requested statement is ambiguous, keep the existing whole source slice.
    """
    import extract,passage_plan
    if not parse_url(doc.url) or not re.search(r"(?:quote|exact sentence|exact passage)",query,re.I):
        return None
    m=re.search(r'(?:claim|statement)\s*:\s*["“]([^"”]{12,600})["”]',query,re.I)
    if not m:return None
    terms=set(extract._terms(m[1]))-{"court","opinion","claim","the","and","not"}
    if len(terms)<4:return None
    nonmajor=bool(re.search(r"(?:dissent|concurrence|concurring opinion)",query,re.I))
    options=[]
    positions={id(sl):i for i,sl in enumerate(doc.slices)}
    for e in ranked[:8]:
        sl=e.item
        if id(sl) not in positions or not passage_plan._safe(sl,extract._has_injection):continue
        majority="majority opinion" in sl.title.casefold() or "per curiam opinion" in sl.title.casefold()
        if not majority and not nonmajor:continue
        units=passage_plan._units(sl.content,extract._split_sentences_quote_aware)
        for i,(a,_) in enumerate(units):
            for j in range(i,min(i+3,len(units))):
                b=units[j][1]
                text=sl.content[a:b]
                if len(text)>1200 or len(text)<70 or extract._has_injection(text):continue
                hits=terms&set(extract._terms(text))
                if len(hits)<max(3,.62*len(terms)):continue
                if not re.search(r"(?:hold|held|rule|reject|must|need not|shall|may|should|cannot|does not|not|require|warranted|conclude)",text,re.I):continue
                # Adjacent complete sentences only; include qualifiers when
                # present rather than cutting an exception in half.
                end=j
                if j+1<len(units):
                    nxt=sl.content[units[j+1][0]:units[j+1][1]]
                    if len(text)+len(nxt)<1200 and re.search(r"^\s*(?:However|Unless|Except|This does not|But|In contrast)",nxt):
                        end=j+1;b=units[end][1];text=sl.content[a:b]
                score=4*len(hits)/len(terms)-len(text)/1800
                fragment=passage_plan._render(sl,a,b)
                key=f"{positions[id(sl)]}.{a}.{b}.{passage_plan._stamp(sl)}"
                options.append((score,e.score,fragment,"ep1:"+key))
    if not options:return None
    best=max(options,key=lambda t:(t[0],t[1],-len(t[2])))
    checked=passage_plan.reconstruct(doc,best[3],extract._split_sentences_quote_aware,extract._has_injection)
    if not checked or checked[1]!=best[2]:return None
    title,content,warnings=checked
    return extract.SliceData(best[3],"section",title,content,extract.estimate_tokens(content),warnings=warnings)
