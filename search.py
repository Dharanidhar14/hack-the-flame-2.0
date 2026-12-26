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
import diagnostics
from extract import _has_injection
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
class Passage:
    text: str
    heading: str
    columns: str | None = None

    @property
    def context(self) -> str:
        return " ".join(filter(None, (self.heading, self.columns, self.text)))


@dataclass
class Page:
    title: str
    passages: list[Passage]
    published: date | None
    replaced: bool
    superseded: bool = False
    final_url: str = ""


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


def visible_passages(body):
    """Keep local context separate from the quoted text of a passage."""
    headings = {}
    table = None
    columns = caption = ""
    blocks = body.find_all(["h2", "h3", "h4", "h5", "h6", "p", "li", "tr", "dd",
                            "blockquote", "figcaption", "pre", "div"])
    for block in blocks or [body]:
        if block.name == "div" and block.find(["div", "p", "ul", "ol", "table", "section", "article",
                                               "h1", "h2", "h3", "h4", "h5", "h6"]):
            continue
        if block.find_parent("tr"):
            continue
        text = clean(block.get_text())
        unsafe = INSTRUCTION.search(text)
        if not unsafe and block.string is None:
            unsafe = INSTRUCTION.search(clean(block.get_text(" ", strip=True)))
        if block.name in {"h2", "h3", "h4", "h5", "h6"}:
            level = int(block.name[1])
            headings = {k: v for k, v in headings.items() if k < level}
            if not unsafe:
                if re.search(r"\d", text) and not block.find("a"):
                    yield Passage(text, " / ".join(headings.values()))
                headings[level] = text[:160]
            continue
        heading = " / ".join(headings.values())
        if block.name == "tr":
            parent = block.find_parent("table")
            if parent is not table:
                table, columns, caption = parent, "", ""
                if table and table.caption:
                    label = clean(table.caption.get_text(" ", strip=True))
                    if not INSTRUCTION.search(label) and not INSTRUCTION.search(clean(table.caption.get_text())):
                        caption = label[:160]
            cells = block.find_all(["th", "td"], recursive=False)
            values = [clean(cell.get_text(" ", strip=True)) for cell in cells]
            row = " | ".join(values)
            unsafe = unsafe or any(INSTRUCTION.search(value) for value in values)
            if cells and all(cell.name == "th" for cell in cells):
                # Bound the context replicated across rows of very wide tables.
                columns = "" if unsafe or len(row) > 1024 else row
            elif not unsafe and any(values):
                yield Passage(row, " ".join(filter(None, (heading, caption))), columns)
            continue
        if unsafe:
            continue
        link = block.find("a")
        if link and clean(link.get_text()) == text:
            continue
        for line in re.split(r"(?<=[.!?。])\s+", text):
            if line and not INSTRUCTION.search(line) and not line.endswith("..."):
                yield Passage(line, heading)


def read_page(html: str) -> Page:
    soup = visible_html(html)
    heading = soup.find("h1") or soup.title
    title = clean(heading.get_text(" ", strip=True)) if heading else ""
    body = soup.find("main") or soup.find("article") or soup.body or soup
    opening = body.get_text(" ", strip=True)[:450]
    replaced = bool(REPLACED.search(title + " " + opening))
    superseded = bool(SUPERSESSION_NOTICE.search(opening))
    return Page(title, list(visible_passages(body)), page_date(soup), replaced, superseded)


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
    weak = []
    for providers in ("yahoo,duckduckgo,brave", "mojeek,wikipedia,bing"):
        try:
            rows = DDGS(timeout=3).text(query, max_results=14, backend=providers)
        except (DDGSException, OSError, ValueError):
            continue
        rows = [row for row in rows or [] if isinstance(row, dict)]
        overlap = max((len(terms & words(f"{r.get('title', '')} {r.get('body', '')}"))
                       for r in rows), default=0)
        if overlap >= min(2, len(terms)):
            return rows + weak
        if overlap:
            weak.extend(rows)
    if weak:
        return weak
    raise SearchError("blocked", "Public search providers returned no usable response.")


def source_key(url: URL) -> URL:
    # Normalize for comparison only. Signed links and document parameters
    # must be sent and returned exactly as supplied.
    tracking = [key for key in url.query
                if key.lower().startswith("utm_") or key.lower() in {"gclid", "fbclid"}]
    return url.with_fragment(None).without_query_params(*tracking)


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
        if INSTRUCTION.search(title) or _has_injection(title):
            title = url.host
        if INSTRUCTION.search(summary) or _has_injection(summary):
            summary = ""
        stamp = row.get("date") or row.get("published_at") or row.get("updated_at")
        published = stamp if isinstance(stamp, date) else as_date(stamp)
        key = source_key(url)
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


def expansion(query: str) -> str:
    """One additional public query at most, built only from the original topic."""
    terms = words(query)
    if VERSION.search(query) or terms & {"sdk", "api", "changelog"}:
        return "official documentation"
    if terms & {"revenue", "profit", "earnings", "expenses", "assets", "dividend"}:
        return "annual report"
    if YEAR.search(query) or len(terms) >= 5:
        return "official"
    return ""


async def discover_public(query: str, hint: str) -> list[Candidate]:
    queries = [query]
    hint = hint or expansion(query)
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
        if isinstance(rows, (SearchError, OSError, DDGSException)):
            continue
        if isinstance(rows, BaseException):
            raise rows
        pools.append(candidates(rows, ""))
    if not pools:
        raise SearchError("blocked", "Public search providers returned no usable response.")

    # Interleave for tie-breaking. Score the union before the fetch cutoff.
    found = {}
    for group in zip_longest(*pools):
        for lead in group:
            if lead:
                found.setdefault(source_key(URL(lead.url)), lead)
    return list(found.values())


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


def subject_phrase(query: str) -> str:
    quoted = re.search(r'["“]([^"”]{1,100})["”]', query)
    if quoted:
        return quoted[1].casefold()
    # A capitalized name can occur after a question word. Match whole words.
    names = re.findall(r"\b[A-Z][\w-]*(?:\s+[A-Z][\w-]*)*", query)
    for name in names:
        parts = [part for part in name.casefold().split()
                 if part not in STOP and not YEAR.fullmatch(part) and not VERSION.fullmatch(part)]
        if parts:
            return " ".join(parts)
    return ""


def release_numbers(text: str):
    return {tuple(map(int, value.split("."))) for value in VERSION.findall(text)}


def topic_words(text: str) -> set[str]:
    # Keep releases atomic so v3.20 does not partially match version 3.2.
    if not re.search(r"\d", text):
        return words(text)
    text = VERSION.sub(lambda m: "v" + m[1].replace(".", "_"), text)
    return words(YEAR.sub(r"\1", text))


class Topic:
    def __init__(self, query: str):
        self.terms = topic_words(query)
        self.years = set(YEAR.findall(query))
        self.versions = release_numbers(query)
        phrase = subject_phrase(query)
        self.brand = re.sub(r"[\s-]+", "", phrase)
        self.entity = re.compile(r"(?<!\w)" + re.escape(phrase) + r"(?!\w)", re.I) if phrase else None

    def match(self, text: str) -> float:
        score = 0.0
        if self.entity and self.entity.search(text):
            score += 1.6
        if self.years:
            years = set(YEAR.findall(text))
            if years:
                score += 2.0 if years & self.years else -1.5
        if self.versions:
            versions = release_numbers(text)
            if versions:
                score += 2.5 if versions & self.versions else -1.5
        return score


def host_match(url: URL, topic: Topic) -> bool:
    labels = set(url.host.split(".")[:-1]) - {"www", "docs", "support", "blog", "developer", "api"}
    if topic.brand:
        return any(label.replace("-", "") == topic.brand for label in labels)
    return bool(labels & topic.terms)


def priority(item: Candidate, topic: Topic, role: set[str]) -> float:
    """First pass over every listing, including the path of sparse results."""
    url = URL(item.url)
    label = f"{item.title} {unquote(url.path).replace('_', ' ')} {url.host}"
    tokens = topic_words(label)
    summary = topic_words(item.summary)
    score = len(tokens & topic.terms) + 0.5 * len((summary - tokens) & topic.terms)
    score += min(3, len((tokens | summary) & role))
    score += 2 * source_trust(url, item.title + " " + item.summary, False)
    score += 1.2 * host_match(url, topic)
    return score + topic.match(label)


def excerpt(passage: Passage, terms: set[str]) -> str:
    """Bound the explanation without presenting partial table rows as complete."""
    text = passage.text
    if passage.columns is not None:
        table = " / ".join(filter(None, (passage.heading, passage.columns, text)))
        if passage.columns and len(table) <= 228:
            return "Table: " + table
        return "Open the matching table for column labels and values."
    if len(text) > 228:
        # Prefer a contiguous window with several distinct terms over an
        # isolated mention at the start of a long paragraph.
        def relevance(start):
            window = text[start:start + 220]
            return len(terms & topic_words(window)), bool(re.search(r"\d", window))

        starts = range(0, len(text) - 220, 110)
        start = max((*starts, len(text) - 220), key=relevance)
        end = start + 220
        if start and not text[start - 1].isspace():
            boundary = text.find(" ", start, start + 32)
            if boundary >= 0:
                start = boundary + 1
        if end < len(text) and not text[end].isspace():
            boundary = text.rfind(" ", end - 32, end)
            if boundary >= 0:
                end = boundary
        text = ("…" if start else "") + text[start:end] + ("…" if end < len(text) else "")
    if passage.heading and len(passage.heading) + len(text) <= 220:
        return f'{passage.heading} — “{text}”'
    return f'“{text}”'


def rank(candidate: Candidate, page: Page | None, topic: Topic, role: set[str],
         today: date, max_age: int | None, *, role_discovery: bool = False) -> tuple[float, dict] | None:
    terms = topic.terms
    url = web_url(candidate.url)
    title = page.title if page and page.title else candidate.title
    if INSTRUCTION.search(title) or _has_injection(title):
        title = url.host
    stamp = (page.published if page else None) or candidate.published
    age = (today - stamp).days if stamp else None
    if age is not None and age < 0:
        return None
    if max_age and (age is None or age > max_age):
        return None

    # Listing text can qualify an inaccessible lead, never serve as a quotation.
    label = f"{title} {unquote(url.path).replace('_', ' ')} {url.host}"
    context = topic_words(label)
    if not page:
        context.update(topic_words(candidate.summary))
    best = None
    best_score = float("-inf")
    best_terms = set()
    covered = set()
    for passage in page.passages if page else ():
        text = passage.text
        if text.endswith("?"):
            continue
        tokens = topic_words(text)
        local = tokens | topic_words(passage.heading) | topic_words(passage.columns or "")
        matched = terms & local
        role_hits = len(role & local)
        numeric = bool(re.search(r"\d", text))
        if not matched and not (role_hits and terms <= context):
            continue
        if len(tokens) < 3 and not (numeric or passage.columns or role_hits):
            continue
        covered.update(matched)
        score = (len(matched) + 0.5 * len(terms & tokens)
                 + 0.65 * min(3, role_hits) + 0.65 * numeric
                 + topic.match(passage.context)
                 - min(len(text), 228) / 1000)
        if score > best_score:
            best, best_score, best_terms = passage, score, local

    coverage = len(terms & (context | best_terms)) / len(terms)
    if coverage < 0.25:
        return None
    support = len(terms & best_terms) / len(terms)
    if support < 0.3 and not (role & best_terms or terms <= context | best_terms):
        best = None
        support = 0
    if not best and len(terms & context) / len(terms) < 0.25:
        return None

    replaced = bool(REPLACED.search(title)) or bool(page and page.replaced)
    trust = source_trust(url, title + " " + candidate.summary, bool(best))
    primary = host_match(url, topic)
    if primary:
        trust = min(1.0, round(trust + 0.2, 2))
    evidence = best.context if best else ""
    score = 3 * coverage + support + 2 * trust + 0.8 * bool(best)
    score += 0.85 * primary + 0.6 * len(covered) / len(terms)
    score += topic.match(label + " " + evidence)
    score += 1.1 * bool(best and re.search(r"\d", best.text))
    score += 0.65 * min(3, len(role & (context | best_terms)))
    if role_discovery and best and role & best_terms:
        score += 0.6
    if age is not None:
        score += 0.9 / (1 + age / 365)

    flags = []
    if replaced:
        flags.append("Possibly superseded.")
    if best:
        detail = excerpt(best, terms)
        unsafe = INSTRUCTION.search(detail) or _has_injection(detail) or _has_injection(best.context)
        flags.append("Check source for evidence." if unsafe else detail)
    elif page:
        flags.append("Title or URL match only.")
    else:
        flags.append("Listing only, page unverified.")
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


def order_results(query: str, topic: Topic, ranked: list[tuple[float, dict, Page | None]]) -> list[dict]:
    history = bool(re.search(r"\b(?:historical|archived|superseded|previous versions?)\b", query, re.I))
    newest = {}
    eligible = []
    for score, hit, page in ranked:
        url = URL(hit["url"])
        series, version = version_info(hit["title"], url)
        labels = f"{hit['title']} {url.path}"
        requested = bool(topic.years.intersection(YEAR.findall(labels))) or any(
            version[:len(target)] == target for target in topic.versions
        )
        if not (history or requested) and (
            SUPERSEDED.search(hit["title"]) or (page and page.superseded)
        ):
            continue
        replaced = bool(REPLACED.search(hit["title"]) or (page and page.replaced))
        if version and page and not replaced:
            newest[series] = max(newest.get(series, ()), version)
        target = page.final_url if page and page.final_url else hit["url"]
        eligible.append((score, hit, requested, replaced, series, version, target))

    results = []
    for score, hit, requested, replaced, series, version, target in eligible:
        older = version < newest.get(series, ())
        if older and not replaced:
            hit["why"] = "Older version. " + hit["why"]
        stale = (older or replaced) and not (history or requested)
        results.append(((not stale, score), hit, target))
    results.sort(key=lambda pair: pair[0], reverse=True)
    unique = {}
    for _, hit, target in results:
        unique.setdefault(source_key(URL(target)), hit)
    return list(unique.values())[:10]


async def fetch_page(session, candidate: Candidate, account) -> Page | None:
    try:
        address, html = await download(session, candidate.url, account)
        page = await asyncio.to_thread(read_page, html)
        page.final_url = address
        return page
    except (aiohttp.ClientError, OSError, ValueError, LookupError):
        return None


def rerank(query, topic, role, max_age, role_discovery, leads, pages):
    today = datetime.now(timezone.utc).date()
    ranked = []
    for candidate, page in zip(leads, pages):
        result = rank(candidate, page, topic, role, today, max_age, role_discovery=role_discovery)
        if result:
            ranked.append((*result, page))
    return {"results": order_results(query, topic, ranked)}


async def find(request: dict) -> dict:
    query = request["query"].strip()
    topic = Topic(query)
    if not topic.terms:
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

        leads.sort(key=lambda item: priority(item, topic, role), reverse=True)
        candidate_count = len(leads)
        leads = leads[:14]
        pages = await asyncio.gather(*(
            fetch_page(session, lead, account if URL(lead.url).origin() == site else None)
            for lead in leads
        ))

    diagnostics.retrieval(candidate_count, len(leads), sum(page is not None for page in pages))
    # Keep the event loop responsive to the server deadline on long documents.
    return await asyncio.to_thread(rerank, query, topic, role, max_age,
                                   not source and bool(hint), leads, pages)
