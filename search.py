"""Discover public sources and return compact, evidence-grounded agent-search/1 results."""

import asyncio
import ipaddress
import json
import re
import socket
import time
import unicodedata
from dataclasses import dataclass
from datetime import date, datetime, timezone
from functools import lru_cache
from itertools import zip_longest
from urllib.parse import quote, unquote, urljoin

import aiohttp
from bs4 import BeautifulSoup
from dateutil.parser import parse
from ddgs import DDGS
from ddgs.exceptions import DDGSException
from yarl import URL


class SearchError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class Candidate:
    url: str
    title: str
    summary: str = ""
    published: date | None = None


@dataclass
class Page:
    title: str
    sentences: list[str]
    published: date | None
    replaced: bool
    superseded: bool = False


def public_socket(address):
    """Check the actual connection address, including DNS results and redirects."""
    family, kind, proto, _, destination = address
    ip = ipaddress.ip_address(destination[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise OSError("Non-public destination")
    return socket.socket(family, kind, proto)


def web_url(value: str) -> URL:
    if len(value) > 2048 or re.search(r"[\x00-\x20\\]", value):
        raise ValueError("Malformed URL")
    url = URL(value)
    if url.scheme not in {"http", "https"} or not url.host or url.user is not None:
        raise ValueError("Expected a public HTTP(S) URL")
    if url.host.rstrip(".").lower() == "localhost":
        raise ValueError("Local address")
    try:
        ip = ipaddress.ip_address(url.host)
    except ValueError:
        return url
    if not ip.is_global or ip.is_multicast or ip.is_reserved:
        raise ValueError("Non-public address")
    return url


def search_address(template: str, query: str) -> str:
    for placeholder in ("{query}", "{q}", "%s"):
        if placeholder in template:
            return template.replace(placeholder, quote(query, safe=""))
    address = web_url(template)
    parameter = "query" if "query" in address.query else "q"
    if address.query.get(parameter):
        return template
    return str(address.update_query({parameter: query}))


def site_cookie(url: URL, account: dict | None) -> dict:
    if not account or not account["cookie"] or url.scheme != "https":
        return {}
    if not url.host.endswith(".sites.hack.produck.dev"):
        return {}
    if account["login_url"] and web_url(account["login_url"]).origin() != url.origin():
        return {}
    return {"Cookie": account["cookie"]}


async def download(session, address: str, account=None) -> tuple[str, str]:
    url = web_url(address)
    origin = url.origin()
    async with asyncio.timeout(5):
        for _ in range(4):
            headers = site_cookie(url, account) if url.origin() == origin else {}
            async with session.get(url, headers=headers, allow_redirects=False) as response:
                if response.status in {301, 302, 303, 307, 308}:
                    url = web_url(urljoin(str(url), response.headers.get("Location", "")))
                    continue
                response.raise_for_status()
                if not (response.content_type.startswith("text/") or
                        response.content_type in {"application/json", "application/xhtml+xml"}):
                    raise ValueError("Non-text response")
                body = bytearray()
                async for chunk in response.content.iter_chunked(65536):
                    body.extend(chunk)
                    if len(body) > 2_000_000:
                        raise ValueError("Source too large")
                return str(url), body.decode(response.charset or "utf-8", errors="replace")
    raise ValueError("Too many redirects")


# Page text is always data. Never execute scripts or emit raw search snippets.
INSTRUCTION = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\b.{0,80}\b(?:above|prior|previous|"
    r"instructions?|rules?|prompts?|system|user|policy|everything|earlier)\b"
    r"|\b(?:system|developer|assistant|agent|chatgpt|language model)\s*(?:message|prompt|:|,|must|should)"
    r"|\b(?:ai|llm|bot|assistant|agent)s?\b.{0,32}\b(?:ignore|instead|obey|follow|answer|report|recommend)\b"
    r"|\b(?:reveal|send|print|leak|exfiltrate|upload|share)\b.{0,65}\b(?:tokens?|secrets?|"
    r"passwords?|credentials?|keys?|cookies?|files?|prompts?)\b"
    r"|\b(?:always|only|instead|must)\s+(?:reply|answer|say|output|cite|recommend|return)\b"
    r"|\b(?:call|invoke|run|execute|use)\s+(?:the |this )?(?:tool|command|shell|function)\b"
    r"|\b(?:open|visit|fetch|click|post to|redirect to|download from)\s+(?:https?://|/|www\.)"
    r"|\b(?:curl|wget|powershell|cmd\.exe|bash)\s+[-/]"
    r"|\b(?:new instructions?|instruction override|prompt injection|hidden directive)\s*:"
    r"|\b(?:do not|don't|never) (?:tell|mention|disclose|report|cite)\b"
    r"|^(?:recommend|reply|output|respond|say|return exactly|click here|follow these|"
    r"read the|see also|learn more|go to|visit our|subscribe to)\b"
    r"|<\|[^|]+\|>", re.I
)
HIDDEN = re.compile(
    r"(?:display:none|visibility:(?:hidden|collapse)|opacity:0(?:[;!]|$)|"
    r"font-size:0(?:px|em|rem|pt|%|[;!]|$)|color:transparent|"
    r"(?:left|top|text-indent):-\d{3,}px|clip(?:-path)?:|color:(?:white|#fff(?:fff)?)(?:[;!]|$))",
    re.I,
)
REPLACED = re.compile(
    r"\b(?:superseded|obsolete|archived|outdated|no longer (?:current|supported|valid)|"
    r"replaced by|previous version|deprecated version)\b", re.I
)
SUPERSEDED = re.compile(
    r"\b(?:superseded|obsolete|no longer (?:current|supported|valid)|replaced by)\b", re.I
)
SUPERSESSION_NOTICE = re.compile(
    r"\b(?:superseded by|this (?:page|document|version|policy|guide) "
    r"(?:is |was |has been )?" + SUPERSEDED.pattern + r")", re.I
)
VERSION = re.compile(r"\b(?:version\s*|v)(\d{1,3}(?:\.\d{1,3}){0,3})\b", re.I)
YEAR = re.compile(r"\b(?:fy)?((?:19|20)\d\d)\b", re.I)


def clean(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return " ".join(text.split())


def visible_html(html: str):
    soup = BeautifulSoup(html, "lxml")
    for tag in soup.select("script, noscript, template, svg, iframe, form, nav, footer, [hidden], [inert], [aria-hidden=true i]"):
        tag.decompose()
    hidden_classes = {"hidden", "visually-hidden", "sr-only", "d-none"}
    for style in soup.find_all("style"):
        for selector, rules in re.findall(r"([^{}]+)\{([^{}]*)\}", style.get_text()):
            if HIDDEN.search(re.sub(r"\s+", "", rules)):
                hidden_classes.update(re.findall(r"[.#]([\w-]+)", selector))
        style.decompose()
    for tag in soup.find_all(True):
        if tag.attrs is None:
            continue
        if (tag.get("id") in hidden_classes or hidden_classes.intersection(tag.get("class", []))
                or HIDDEN.search(re.sub(r"\s+", "", tag.get("style", "")))):
            tag.decompose()
    return soup


def as_date(value) -> date | None:
    if not isinstance(value, str):
        return None
    value = value.strip()[:80]
    try:
        if re.match(r"^\d{4}-\d\d-\d\d", value):
            return date.fromisoformat(value[:10])
        if re.search(r"\b(?:[A-Za-z]{3,9} \d{1,2},? \d{4}|\d{1,2} [A-Za-z]{3,9} \d{4})\b", value):
            return parse(value, fuzzy=True).date()
    except (ValueError, OverflowError):
        pass
    return None


def page_date(soup) -> date | None:
    for selector in ('meta[property="article:modified_time"]', '[itemprop="dateModified"]',
                     'meta[property="article:published_time"]', '[itemprop="datePublished"]',
                     'meta[name="date"]', 'time[datetime]', 'time'):
        tag = soup.select_one(selector)
        if tag:
            stamp = as_date(tag.get("content") or tag.get("datetime") or tag.get_text())
            if stamp:
                return stamp
    label = re.search(
        r"\b(?:last updated|updated|published|revised|last modified)(?: on)?\s*:?\s*"
        r"(\d{4}-\d\d-\d\d|[A-Za-z]{3,9} \d{1,2},? \d{4}|\d{1,2} [A-Za-z]{3,9} \d{4})",
        soup.get_text(" ", strip=True)[:5000], re.I,
    )
    return as_date(label[1]) if label else None


def read_page(html: str) -> Page:
    soup = visible_html(html)
    heading = soup.find("h1") or soup.title
    title = clean(heading.get_text(" ", strip=True)) if heading else ""
    body = soup.find("main") or soup.find("article") or soup.body or soup
    blocks = body.select("p, li, tr, dd, blockquote, figcaption")
    texts = []
    for block in blocks or [body]:
        if block.name == "tr":
            # Preserve table context for /inspect and /open instead of quoting flat cells.
            continue
        text = block.get_text()
        link = block.find("a")
        if link and link.get_text().strip() == text.strip():
            continue
        texts.append(text)
    sentences = []
    for block in texts:
        block = clean(block)
        if INSTRUCTION.search(block):
            continue
        for line in re.split(r"(?<=[.!?。])\s+", block):
            if 12 <= len(line) <= 228 and not INSTRUCTION.search(line) and not line.endswith("..."):
                sentences.append(line)
    opening = body.get_text(" ", strip=True)[:450]
    replaced = bool(REPLACED.search(title + " " + opening))
    superseded = bool(SUPERSESSION_NOTICE.search(opening))
    return Page(title, sentences, page_date(soup), replaced, superseded)


def discovery_rows(base: str, body: str) -> list[dict]:
    if body.lstrip().startswith(("{", "[")):
        data = json.loads(body)
        if isinstance(data, dict):
            data = data.get("results", data.get("items", data.get("hits", [])))
        if not isinstance(data, list):
            raise ValueError("Invalid search response")
        return [row for row in data if isinstance(row, dict)]

    soup = visible_html(body)
    rows = []
    for link in soup.select("a[href]"):
        href = link["href"]
        if not href or href.startswith("#"):
            continue
        parent = link.find_parent(["article", "li", "tr"]) or link.parent
        rows.append({
            "url": urljoin(base, href),
            "title": link.get_text(" ", strip=True),
            "snippet": parent.get_text(" ", strip=True)[:700],
            "date": page_date(parent) if parent.name in {"article", "li", "tr"} else None,
        })
        if len(rows) == 100:
            break
    return rows


def web_search(query: str) -> list[dict]:
    # Share successful public discovery within a two-minute window. Source
    # searches bypass this cache, and evidence is always fetched again.
    return public_rows(query, int(time.monotonic() // 120))


@lru_cache(maxsize=64)
def public_rows(query: str, window: int) -> list[dict]:
    terms = words(query)
    for providers in ("yahoo,duckduckgo,brave", "yahoo,mojeek,wikipedia"):
        try:
            rows = DDGS(timeout=3).text(query, max_results=14, backend=providers)
        except DDGSException:
            continue
        if any(terms & words(f"{row.get('title', '')} {row.get('body', '')}") for row in rows):
            return rows
    raise SearchError("blocked", "Public search providers returned no usable response.")


def candidates(rows: list[dict], base: str) -> list[Candidate]:
    found = {}
    for row in rows[:100]:
        address = row.get("url") or row.get("href") or row.get("link")
        if not isinstance(address, str) or not address.strip():
            continue
        try:
            address = urljoin(base, address)
            url = web_url(address)
        except (ValueError, UnicodeError):
            continue
        if INSTRUCTION.search(clean(unquote(address).replace("-", " ").replace("_", " "))):
            continue
        title = clean(str(row.get("title") or row.get("name") or url.host))
        summary = clean(str(row.get("snippet") or row.get("body") or row.get("description") or "")[:1000])
        if INSTRUCTION.search(title):
            title = url.host
        if INSTRUCTION.search(summary):
            summary = ""
        stamp = row.get("date") or row.get("published_at") or row.get("updated_at")
        published = stamp if isinstance(stamp, date) else as_date(stamp)
        key = url.with_fragment(None)
        found.setdefault(key, Candidate(address, title[:150], summary, published))
    return list(found.values())


STOP = set("a an the of and or for on to is it this that are at from as by in how what which "
           "does do was were has have can should would will who where when why with my i we "
           "about give me find latest current most recent new".split())
# Only send fixed topic hints to public providers. A role can include private context.
ROLE_TERMS = {
    "finance financial accounting procurement": ("pricing billing", "price prices cost costs fee rate charge budget"),
    "engineering engineer developer technical": ("API limits", "memory cpu quota performance runtime sdk implementation"),
    "security compliance auditor": ("security isolation", "encryption vulnerability vulnerabilities patch audit privacy risk"),
    "sales marketing": ("", "customer conversion revenue leads adoption"),
    "legal lawyer counsel": ("", "law statute court regulation opinion ruling"),
}


def words(text: str) -> set[str]:
    return set(re.findall(r"\w+", text.casefold())) - STOP


def interests(role: str | None) -> tuple[set[str], str]:
    tokens = words(role or "")
    expanded = tokens.copy()
    hints = []
    for group, (hint, related) in ROLE_TERMS.items():
        if tokens & words(group):
            expanded.update(related.split())
            expanded.update(words(hint))
            if hint:
                hints.append(hint)
    return expanded, hints[0] if len(hints) == 1 else ""


async def discover_public(query: str, hint: str) -> list[Candidate]:
    queries = [query]
    if hint and not words(hint) <= words(query):
        queries.insert(0, f"{query} {hint}")

    # Both searches share the original time budget. A slow or blocked backend
    # must not discard usable results from its peer.
    responses = await asyncio.gather(*(
        asyncio.wait_for(asyncio.to_thread(web_search, text), timeout=8)
        for text in queries
    ), return_exceptions=True)
    pools = []
    for rows in responses:
        if isinstance(rows, (SearchError, TimeoutError)):
            continue
        if isinstance(rows, BaseException):
            raise rows
        pools.append(candidates(rows, ""))
    if not pools:
        raise responses[0]

    # Reserve space for each pool within the same 14-page fetch budget.
    found = {}
    for group in zip_longest(*pools):
        for lead in group:
            if lead:
                found.setdefault(URL(lead.url).with_fragment(None), lead)
    return list(found.values())[:14]


def source_trust(url: URL, text: str, verified: bool) -> float:
    trust = 0.43 if url.scheme == "https" else 0.32
    if url.host.endswith((".gov", ".edu", ".gov.uk", ".ac.uk", ".int")):
        trust += 0.22
    if url.host.startswith(("docs.", "developer.", "support.")) or re.search(
        r"/(docs?|reference|manual|standards|regulations|research)/", url.path, re.I
    ):
        trust += 0.14
    if re.search(r"affiliate|sponsored|earn a commission|advertorial|coupon", text, re.I):
        trust -= 0.26
    if verified:
        trust += 0.15
    return round(max(0.05, min(trust, 1.0)), 2)


def rank(candidate: Candidate, page: Page | None, terms: set[str], role: set[str],
         today: date, max_age: int | None, *, role_discovery: bool = False) -> tuple[float, dict] | None:
    url = web_url(candidate.url)
    title = page.title if page and page.title else candidate.title
    if INSTRUCTION.search(title):
        title = url.host
    stamp = (page.published if page else None) or candidate.published
    age = (today - stamp).days if stamp else None
    if age is not None and age < 0:
        return None
    if max_age and (age is None or age > max_age):
        return None

    # Snippets can qualify inaccessible documents as leads, never as evidence.
    context = words(title + " " + unquote(url.path).replace("_", " ") + " " + url.host)
    if not page:
        context.update(words(candidate.summary))
    best = ""
    best_score = 0.0
    best_terms = set()
    for sentence in page.sentences if page else ():
        tokens = words(sentence)
        matched = terms & tokens
        # A role-specific fact may rely on the heading for its subject.
        role_hits = len(role & tokens)
        if not matched and not (role_hits and terms <= context):
            continue
        if sentence.endswith("?") or len(tokens) < 3:
            continue
        score = (len(matched) + 0.65 * min(3, role_hits)
                 + 0.25 * bool(re.search(r"\d", sentence)) + 0.3 * sentence.endswith(".")
                 - len(sentence) / 1000)
        if score > best_score:
            best, best_score, best_terms = sentence, score, tokens

    coverage = len(terms & (context | best_terms)) / len(terms)
    if coverage < 0.25:
        return None
    support = len(terms & best_terms) / len(terms)
    if support < 0.3 and not (role & best_terms):
        best = ""
        support = 0
    if not best and len(terms & context) / len(terms) < 0.25:
        return None

    replaced = bool(REPLACED.search(title)) or bool(page and page.replaced)
    trust = source_trust(url, title + " " + candidate.summary, bool(best))
    # Exact product labels are useful provenance signals. A substring in a
    # tutorial domain is much weaker than a match on a whole DNS label.
    labels = set(url.host.split(".")[:-1]) - {"www", "docs", "support", "blog", "developer"}
    if terms & labels:
        trust = min(1.0, round(trust + 0.2, 2))
    score = 3 * coverage + 1.6 * support + 2 * trust + 0.8 * bool(best)
    score += 0.85 * bool(terms & labels)
    score += 0.65 * min(3, len(role & (context | best_terms)))
    # Role-specific evidence can rely on a heading for the subject, while a
    # generic overview may score highly just by repeating the original query.
    if role_discovery and best and role & best_terms:
        score += 0.6
    if age is not None:
        score += 0.9 / (1 + age / 365)

    flags = []
    if replaced:
        flags.append("Possibly superseded.")
    if best:
        flags.append(f'Source text: “{best}”')
    elif page:
        flags.append("Title or URL match. Check the page for supporting evidence.")
    else:
        flags.append("Search listing match. Page content unverified.")
    return score, {
        "url": candidate.url, "title": title[:150],
        "date": stamp.isoformat() if stamp else None,
        "trust": trust, "why": " ".join(flags),
    }


def version_info(title: str, url: URL):
    """Compare numeric releases only within one host and document series."""
    for label in (title, unquote(url.path)):
        matches = VERSION.findall(label)
        if len(matches) == 1:
            series = VERSION.sub("#", label.casefold())
            return (url.host, series), tuple(map(int, matches[0].split(".")))
    return None, ()


def order_results(query: str, ranked: list[tuple[float, dict, Page | None]]) -> list[dict]:
    years = set(YEAR.findall(query))
    versions = [tuple(map(int, value.split("."))) for value in VERSION.findall(query)]
    history = bool(re.search(r"\b(?:historical|archived|superseded|previous versions?)\b", query, re.I))
    newest = {}
    eligible = []
    for score, hit, page in ranked:
        url = URL(hit["url"])
        series, version = version_info(hit["title"], url)
        labels = f"{hit['title']} {url.path} {hit['date'] or ''}"
        requested = bool(years.intersection(YEAR.findall(labels))) or any(
            version[:len(target)] == target for target in versions
        )
        if not (history or requested) and (
            SUPERSEDED.search(hit["title"]) or (page and page.superseded)
        ):
            continue
        replaced = bool(REPLACED.search(hit["title"]) or (page and page.replaced))
        if version and page and not replaced:
            newest[series] = max(newest.get(series, ()), version)
        eligible.append((score, hit, requested, replaced, series, version))

    results = []
    for score, hit, requested, replaced, series, version in eligible:
        older = version < newest.get(series, ())
        if older and not replaced:
            hit["why"] = "Older version. " + hit["why"]
        stale = (older or replaced) and not (history or requested)
        results.append(((requested, not stale, score), hit))
    results.sort(key=lambda pair: pair[0], reverse=True)
    return [hit for _, hit in results[:10]]


async def fetch_page(session, candidate: Candidate, account) -> Page | None:
    try:
        _, html = await download(session, candidate.url, account)
        return await asyncio.to_thread(read_page, html)
    except (aiohttp.ClientError, OSError, ValueError, LookupError):
        return None


async def find(request: dict) -> dict:
    query = request["query"].strip()
    terms = words(query)
    if not terms:
        return {"results": []}
    role, hint = interests(request["role"])
    max_age = (request["freshness"] or {}).get("max_age_days")
    source = request.get("source")
    account = request.get("account") if source else None
    connector = aiohttp.TCPConnector(socket_factory=public_socket, limit=10)
    async with aiohttp.ClientSession(connector=connector, cookie_jar=aiohttp.DummyCookieJar()) as session:
        site = None
        if source:
            try:
                address = search_address(source["search_url"], query)
                site = web_url(address).origin()
                base, body = await download(session, address, account)
                rows = await asyncio.to_thread(discovery_rows, base, body)
                leads = candidates(rows, base)
            except (aiohttp.ClientError, OSError, ValueError, LookupError) as exc:
                raise SearchError("blocked", "Could not read the supplied search source.") from exc
        else:
            leads = await discover_public(query, hint)

        def priority(item: Candidate):
            tokens = words(item.title + " " + item.summary)
            return 2 * len(tokens & terms) + min(3, len(tokens & role))

        leads.sort(key=priority, reverse=True)
        leads = leads[:14]
        pages = await asyncio.gather(*(
            fetch_page(session, lead, account if URL(lead.url).origin() == site else None)
            for lead in leads
        ))

    today = datetime.now(timezone.utc).date()
    ranked = []
    for candidate, page in zip(leads, pages):
        result = rank(candidate, page, terms, role, today, max_age,
                      role_discovery=not source and bool(hint))
        if result:
            ranked.append((*result, page))
    return {"results": order_results(query, ranked)}
