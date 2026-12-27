"""Experimental common source-evidence path.

Verify the shortlisted public source with the same sanitized document and
selector used by /inspect; cache that verified static document so /open can
reconstruct the exact source or cold-resolve the same content ID. Bounded,
no external inference, no authenticated page or raw query logging.
"""
from __future__ import annotations
import asyncio,re,time,threading,os
from dataclasses import dataclass
from urllib.parse import urlsplit
import extract

_WORKERS=threading.BoundedSemaphore(2)
MAX_SOURCES=3
MAX_TIME=2.0


@dataclass
class Verified:
    doc: object
    why: str
    slice_id: str


def _public_url(value):
    try:
        p=urlsplit(value)
        return p.scheme in ('https','http') and bool(p.hostname) and not(p.username or p.password or p.query or p.fragment)
    except ValueError:
        return False


def _literal_excerpt(item,query,previous_why=""):
    terms=set(extract._terms(query))
    # Never treat the table header alone as a proof. Keep the original
    # existing table-specific /find explanation when row format is complex.
    if item.kind!='section' or extract._has_injection(item.content):
        return ''
    # Preserve an already-grounded explanation when it is literally in this
    # selected source slice. Avoid replacing a valid fact with a shorter but
    # less informative sentence merely to look consistent.
    match=re.search(r'“([^“”]+)”',previous_why)
    if match:
        q=" ".join(re.findall(r"\w+",match[1].casefold()))
        body=" ".join(re.findall(r"\w+",item.content.casefold()))
        if len(q.split())>=4 and " "+q+" " in " "+body+" ":
            return previous_why
    opts=[]
    for line in item.content.splitlines():
        if line.startswith(('#','[','http','```')):continue
        for s in extract._split_sentences_quote_aware(line):
            text=s.strip()
            words=set(extract._terms(text))
            hits=terms&words
            if 24<=len(text)<=228 and len(hits)>=2 and not text.endswith('?') and not extract._has_injection(text):
                opts.append((len(hits),bool(re.search(r'\d',text)),-len(text),text))
    if not opts:return ''
    return '“'+max(opts)[3]+'”'


def verify(url,html,query,previous_why="",allow_vendor_proof=False):
    if not _public_url(url) or len(html)>1_500_000 or not html.lstrip().startswith('<'):return None
    if not _WORKERS.acquire(blocking=False):return None
    try:
        # Do not bypass browser-required pages, login flows, or an incomplete
        # parse. This is a static-page optimization only.
        if extract._needs_browser_render(html):return None
        doc=extract.extract_document_from_html(html,url)
        if doc.is_login_wall or doc.is_outdated or any(w.get('code') in {'login_required','partial'} for w in doc.warnings):
            return None
        quarantined=any(w.get('code')=='injection' for w in doc.warnings)
        if quarantined and not allow_vendor_proof:return None
        q=extract._citation_evidence_query(url,query)
        _,selected=extract.select_source_evidence(doc,q,allow_plan=True)
        if not selected:return None
        first=selected[0].item
        if any(w.get('code') in {'injection','partial'} for w in first.warnings):return None
        facet_why=""
        if os.environ.get("TRUSTSEARCH_ROLE_FACETS","0")=="1":
            import facet_evidence
            facet_why=facet_evidence.literal_proof(doc,first,q,extract._split_sentences_quote_aware,extract._has_injection)
        if quarantined:
            # A first-party index lead may have unrelated hidden directives
            # already removed by extraction. Do not lower any slice-level
            # guard or quote quarantined content. Only a sanitized literal
            # fact can ground the explanation, with the warning preserved.
            if (not facet_why or '[quarantined' in first.content.casefold()
                    or '[Provenance:' in first.content or extract._has_injection(first.content)):
                return None
            why="Untrusted page directives quarantined. "+facet_why
        else:
            if len(selected[0].hits)<2 and not facet_why:return None
            why=facet_why or _literal_excerpt(first,q,previous_why)
        # Document still helps speed /inspect even with a legitimate table
        # whose exact original search explanation remains safer.
        return Verified(doc,why,first.slice_id)
    except (ValueError,RuntimeError,TypeError,AttributeError):
        return None
    finally:
        _WORKERS.release()


async def refine(result,query,leads,pages,deadline):
    """Opportunistic and bounded: already ranked results survive a slow verifier."""
    if deadline-time.monotonic()<.15:return result
    indexed={c.url:p for c,p in zip(leads,pages) if p is not None}
    verified_vendor={c.url for c in leads if getattr(c,"verified_vendor_catalog",False)}
    hits=result.get('results',[])
    tasks={}
    for hit in hits[:MAX_SOURCES]:
        url=hit.get('url','')
        p=indexed.get(url)
        if (not p or not p.proof_html or p.final_url!=url or not _public_url(url)
                or hit.get('why','').startswith(('Possibly superseded.','Preview only.','Listing only','Title or URL match only.','Check source'))):
            continue
        task=asyncio.create_task(asyncio.to_thread(verify,url,p.proof_html,query,hit.get("why",""),url in verified_vendor))
        tasks[task]=(url,hit)
    if not tasks:return result
    try:
        done,pending=await asyncio.wait(tasks,timeout=max(0.0,min(MAX_TIME,deadline-time.monotonic()-.25)))
        for task in pending:task.cancel()
        for task in done:
            if task.cancelled():continue
            try:v=task.result()
            except Exception:continue
            if not v:continue
            url,hit=tasks[task]
            # Only cache normal public static pages with the same source URL.
            extract._cache_put((url,extract._auth_fingerprint(None)),v.doc)
            if v.why:
                hit['why']=v.why
        return result
    finally:
        for task in tasks:
            if not task.done():task.cancel()
