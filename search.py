"""Discover public sources and return compact, evidence-grounded agent-search/1 results."""

import asyncio
import html as html_mod
import inspect
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from datetime import date, datetime, timezone
from functools import lru_cache
from itertools import zip_longest
from urllib.parse import quote, unquote, urljoin

import aiohttp
import diagnostics
import http_identity
import official
import tavily
import api_catalog
from extract import _has_injection
from bs4 import BeautifulSoup
from dateutil.parser import parse
from ddgs import DDGS
from ddgs.exceptions import DDGSException, RatelimitException, TimeoutException
from yarl import URL


# Bounded public search execution & download limits (leaves headroom inside 18s server deadline).
SEARCH_MAX_WORKERS = 4
SEARCH_MAX_QUEUED = 4
FIND_TOTAL_BUDGET_SECONDS = 15.5
DISCOVERY_BUDGET_SECONDS = 8.0
INITIAL_SEARCH_TIMEOUT_SECONDS = 6.0
MIN_FALLBACK_SECONDS = 2.0
PROVIDER_CALL_TIMEOUT_SECONDS = 3.0
COOLDOWN_TRANSIENT_SECONDS = 8.0
COOLDOWN_RATELIMIT_SECONDS = 30.0
COOLDOWN_TRANSIENT_THRESHOLD = 2
DOWNLOAD_TIMEOUT_SECONDS = 5.0
PDF_DOWNLOAD_TIMEOUT_SECONDS = 8.0
MAX_HTML_PREVIEW_BYTES = 2_000_000
MAX_PDF_BYTES = 8_000_000
MAX_PDF_PAGES = 120
DEFAULT_USER_AGENT = "TrustSearch/1.0 (+agent-search/1)"

# Available ddgs 9.x text backends (note: 'bing' is absent in ddgs 9.16.1).
PROVIDER_BATCHES = (
    "yahoo,duckduckgo,brave",
    "mojeek,startpage,wikipedia",
)

_FUTURE_DATE_LABEL = re.compile(
    r"\b(?:effective(?:\s+date)?|expires?|expiration|end\s+of\s+life|eol|"
    r"final\s+release|sunset|retir(?:es?|ing)|due(?:\s+date)?|valid\s+until|"
    r"scheduled(?:\s+for)?|deadline|maturity|review\s+by|next\s+review)\b",
    re.I,
)
_LINK_HUB_PATH = re.compile(
    r"/(?:download-center|downloads?|sitemap|index\.html?|hub|resources|archives?)/?$",
    re.I,
)
_DOMAIN_TOKEN = re.compile(
    r"\b(?:[a-z0-9-]+\.)+(?:com|org|net|gov|edu|io|dev|uk|int|ai)\b",
    re.I,
)
_SECTION_REF = re.compile(
    r"\b(?:section|sec\.?|chapter|appendix|part)\s+\d+(?:\.\d+)*\b",
    re.I,
)
_RELAX_DROP = frozenset({
    "table", "dates", "date", "exact", "compare", "quote", "list", "show",
    "please", "per", "give", "doc", "devel",
})


class SearchError(Exception):
    def __init__(self, code: str, message: str, *, reason: str | None = None):
        super().__init__(message)
        self.code = code
        self.reason = reason or code


class _AccessDeniedError(Exception):
    def __init__(self, status: int):
        super().__init__(f"Access denied (HTTP {status}).")
        self.status = status


@dataclass
class _ProviderReport:
    attempted: int = 0
    succeeded: int = 0
    failed: int = 0
    clean_empty: int = 0
    cooldown_skips: int = 0
    errors: list[str] = field(default_factory=list)


class _BoundedSearchExecutor:
    """Dedicated executor whose capacity is released only when the worker actually exits."""

    def __init__(self, max_workers: int, max_queued: int):
        self._max_workers = max_workers
        self._max_queued = max_queued
        self._lock = threading.Lock()
        self._active = 0
        self._queued = 0
        self._executor = ThreadPoolExecutor(
            max_workers=max_workers,
            thread_name_prefix="trustsearch-search",
        )

    def snapshot(self) -> tuple[int, int]:
        with self._lock:
            return self._active, self._queued

    def reset_for_tests(self, max_workers: int | None = None, max_queued: int | None = None) -> None:
        with self._lock:
            if max_workers is not None:
                self._max_workers = max_workers
                self._executor.shutdown(wait=False, cancel_futures=True)
                self._executor = ThreadPoolExecutor(
                    max_workers=max_workers,
                    thread_name_prefix="trustsearch-search",
                )
                self._active = 0
                self._queued = 0
            if max_queued is not None:
                self._max_queued = max_queued

    async def run(self, fn, *args, deadline: float, report: _ProviderReport | None = None):
        timeout = deadline - time.monotonic()
        if timeout <= 0:
            raise SearchError("blocked", "Public search providers timed out.", reason="timeout")

        with self._lock:
            if self._active + self._queued >= self._max_workers + self._max_queued:
                raise SearchError(
                    "blocked",
                    "Public search capacity is temporarily exhausted.",
                    reason="overloaded",
                )
            self._queued += 1

        cancel_event = threading.Event()

        def _worker():
            started = False
            with self._lock:
                if cancel_event.is_set():
                    self._queued -= 1
                    return None
                self._queued -= 1
                self._active += 1
                started = True
            _CALL_STATE.deadline = deadline
            _CALL_STATE.cancelled = cancel_event
            _CALL_STATE.report = report
            try:
                return fn(*args)
            finally:
                _CALL_STATE.deadline = None
                _CALL_STATE.cancelled = None
                _CALL_STATE.report = None
                if started:
                    with self._lock:
                        self._active -= 1

        try:
            future = self._executor.submit(_worker)
        except Exception:
            with self._lock:
                self._queued -= 1
            raise

        def _consume_exception(f):
            if not f.cancelled():
                f.exception()

        future.add_done_callback(_consume_exception)
        wrapped = asyncio.wrap_future(future)
        wrapped.add_done_callback(_consume_exception)

        try:
            done, _ = await asyncio.wait({wrapped}, timeout=timeout)
        except asyncio.CancelledError:
            cancel_event.set()
            if future.cancel():
                with self._lock:
                    self._queued -= 1
            raise

        if wrapped not in done:
            cancel_event.set()
            if future.cancel():
                with self._lock:
                    self._queued -= 1
            raise SearchError("blocked", "Public search providers timed out.", reason="timeout")

        return wrapped.result()


_SEARCH_POOL = _BoundedSearchExecutor(SEARCH_MAX_WORKERS, SEARCH_MAX_QUEUED)
_CALL_STATE = threading.local()
_COOLDOWN_LOCK = threading.Lock()
_PROVIDER_COOLDOWNS: dict[str, tuple[float, str]] = {}
_PROVIDER_FAIL_STREAK: dict[str, int] = {}


def _reset_search_state(max_workers: int | None = None, max_queued: int | None = None) -> None:
    """Clear cooldowns and optionally reconfigure pool limits (for deterministic tests)."""
    with _COOLDOWN_LOCK:
        _PROVIDER_COOLDOWNS.clear()
        _PROVIDER_FAIL_STREAK.clear()
    public_rows.cache_clear()
    if max_workers is not None or max_queued is not None:
        _SEARCH_POOL.reset_for_tests(max_workers=max_workers, max_queued=max_queued)


def _cooldown_reason(provider: str, now: float | None = None) -> str | None:
    ts = time.monotonic() if now is None else now
    with _COOLDOWN_LOCK:
        entry = _PROVIDER_COOLDOWNS.get(provider)
        if not entry:
            return None
        until, reason = entry
        if ts >= until:
            del _PROVIDER_COOLDOWNS[provider]
            return None
        return reason


def _record_cooldown(provider: str, reason: str, duration: float | None = None) -> None:
    with _COOLDOWN_LOCK:
        if reason == "rate_limited":
            _PROVIDER_FAIL_STREAK[provider] = 0
            dur = COOLDOWN_RATELIMIT_SECONDS if duration is None else duration
            _PROVIDER_COOLDOWNS[provider] = (time.monotonic() + dur, reason)
            return
        streak = _PROVIDER_FAIL_STREAK.get(provider, 0) + 1
        _PROVIDER_FAIL_STREAK[provider] = streak
        if streak >= COOLDOWN_TRANSIENT_THRESHOLD:
            dur = COOLDOWN_TRANSIENT_SECONDS if duration is None else duration
            _PROVIDER_COOLDOWNS[provider] = (time.monotonic() + dur, reason)
            _PROVIDER_FAIL_STREAK[provider] = 0


def _clear_cooldown(provider: str) -> None:
    with _COOLDOWN_LOCK:
        _PROVIDER_COOLDOWNS.pop(provider, None)
        _PROVIDER_FAIL_STREAK.pop(provider, None)


def _is_clean_empty_exception(exc: Exception) -> bool:
    return isinstance(exc, DDGSException) and "no results found" in str(exc).lower()


def _classify_provider_error(exc: Exception) -> str:
    if isinstance(exc, RatelimitException):
        return "rate_limited"
    if isinstance(exc, (TimeoutException, TimeoutError)):
        return "timeout"
    msg = str(exc).lower()
    if "429" in msg or "rate limit" in msg or "ratelimit" in msg or "too many requests" in msg:
        return "rate_limited"
    if "403" in msg or "401" in msg or "forbidden" in msg or "unauthorized" in msg:
        return "access_denied"
    if "timed out" in msg or "timeout" in msg:
        return "timeout"
    return "transport_error"


def _error_for_reason(reason: str) -> SearchError:
    messages = {
        "timeout": "Public search providers timed out.",
        "rate_limited": "Public search providers are rate-limited.",
        "access_denied": "Access denied by search provider.",
        "overloaded": "Public search capacity is temporarily exhausted.",
        "transport_error": "Public search providers encountered a transport failure.",
    }
    if reason == "quota_exceeded":
        return SearchError("blocked", "Public search provider quota reached.", reason="quota_exceeded")
    return SearchError("blocked", messages.get(reason, "Public search providers returned no usable response."), reason=reason)


def _search_user_agent() -> str:
    override = os.environ.get("TRUSTSEARCH_USER_AGENT", "").strip()
    if override:
        safe = re.sub(r"[\x00-\x1f\x7f]+", " ", override).strip()[:160]
        if safe:
            return safe
    contact = os.environ.get("TRUSTSEARCH_CONTACT", "").strip()
    if contact:
        safe = re.sub(r"[\x00-\x1f\x7f]+", " ", contact).strip()[:120]
        if safe:
            return f"TrustSearch/1.0 ({safe})"
    return DEFAULT_USER_AGENT


@lru_cache(maxsize=1)
def _ssl_context() -> ssl.SSLContext:
    try:
        import certifi
        ctx = ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _request_headers(url: URL, origin: URL, account: dict | None) -> dict[str, str]:
    headers = {
        "User-Agent": http_identity.user_agent_for_url(url, default=_search_user_agent()),
        "Accept": "text/html,application/xhtml+xml,application/pdf,application/json,text/plain;q=0.9,*/*;q=0.5",
    }
    if url.origin() == origin:
        headers.update(site_cookie(url, account))
    return headers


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
    truncated: bool = False
    catalog_symbol: str = ""
    catalog_passages: list[Passage] = field(default_factory=list)
    published_month: date | None = None
    resolved_release: tuple[str, date] | None = None
    role_links: list[Candidate] = field(default_factory=list)
    clause_links: dict[int, Candidate] = field(default_factory=dict)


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


def _trim_html_preview(data: bytes, charset: str | None) -> str:
    """Keep only complete markup/lines from a bounded HTML prefix."""
    cut = max(data.rfind(b">"), data.rfind(b"\n"))
    if cut > len(data) // 2:
        data = data[:cut + 1]
    return data.decode(charset or "utf-8", errors="replace")


def _pdf_to_html(data: bytes) -> str:
    """Extract text from a complete downloaded PDF into escaped, untrusted-safe HTML paragraphs."""
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data))
    if getattr(reader, "is_encrypted", False):
        raise ValueError("Encrypted PDF")
    pages = reader.pages[:MAX_PDF_PAGES]
    parts: list[str] = []
    title = ""
    meta = getattr(reader, "metadata", None)
    if meta and getattr(meta, "title", None):
        title = html_mod.escape(str(meta.title).strip()[:160])
    if title:
        parts.append(f"<h1>{title}</h1>")
    for idx, pdf_page in enumerate(pages, start=1):
        text = (pdf_page.extract_text() or "").strip()
        if not text:
            continue
        parts.append(f"<h2>Page {idx}</h2>")
        for para in re.split(r"\n{2,}", text):
            cleaned = clean(para)
            if cleaned:
                parts.append(f"<p>{html_mod.escape(cleaned)}</p>")
    if not parts:
        raise ValueError("No readable PDF text")
    return "<html><body>" + "\n".join(parts) + "</body></html>"


async def _download_ex(
    session,
    address: str,
    account=None,
    *,
    timeout_seconds: float | None = None,
    no_redirect=False,
) -> tuple[str, str, bool]:
    """Download HTML (bounded preview), text/JSON, or complete PDF with verified TLS and no bypasses."""
    url = web_url(address)
    origin = url.origin()
    is_pdf_hint = url.path.lower().endswith(".pdf")
    budget = timeout_seconds if timeout_seconds is not None else (
        PDF_DOWNLOAD_TIMEOUT_SECONDS if is_pdf_hint else DOWNLOAD_TIMEOUT_SECONDS
    )
    budget = max(0.5, min(budget, PDF_DOWNLOAD_TIMEOUT_SECONDS))
    async with asyncio.timeout(budget):
        for _ in range(4):
            headers = _request_headers(url, origin, account)
            async with session.get(url, headers=headers, allow_redirects=False) as response:
                if response.status in {301, 302, 303, 307, 308}:
                    if no_redirect:
                        raise ValueError("Catalog redirect")
                    location = response.headers.get("Location", "")
                    if not location:
                        raise ValueError("Redirect missing Location")
                    url = web_url(urljoin(str(url), location))
                    continue
                if response.status in {401, 403}:
                    raise _AccessDeniedError(response.status)
                response.raise_for_status()
                ctype = (response.content_type or "").lower()
                is_pdf = ctype == "application/pdf" or (
                    url.path.lower().endswith(".pdf") and ctype in {"application/octet-stream", ""}
                )
                is_html = ctype in {"text/html", "application/xhtml+xml"}
                if is_pdf:
                    body = bytearray()
                    async for chunk in response.content.iter_chunked(65536):
                        body.extend(chunk)
                        if len(body) > MAX_PDF_BYTES:
                            raise ValueError("PDF exceeds download limit")
                    html_doc = await asyncio.to_thread(_pdf_to_html, bytes(body))
                    return str(url), html_doc, False
                if not (ctype.startswith("text/") or ctype in {"application/json", "application/xhtml+xml"}):
                    raise ValueError("Non-text response")
                body = bytearray()
                truncated = False
                async for chunk in response.content.iter_chunked(65536):
                    remaining = MAX_HTML_PREVIEW_BYTES - len(body)
                    if len(chunk) > remaining:
                        if is_html or ctype == "text/plain":
                            body.extend(chunk[:remaining])
                            truncated = True
                            break
                        raise ValueError("Source too large")
                    body.extend(chunk)
                if truncated:
                    return str(url), _trim_html_preview(bytes(body), response.charset), True
                return str(url), body.decode(response.charset or "utf-8", errors="replace"), False
    raise ValueError("Too many redirects")


async def download(session, address: str, account=None) -> tuple[str, str]:
    final_url, body, _ = await _download_ex(session, address, account)
    return final_url, body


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


def _looks_like_future_non_pub_date(tag) -> bool:
    """Skip table cells or time elements labeled as future effective/EOL/deadline dates."""
    if tag.find_parent("table") is not None:
        return True
    chunks = [tag.get_text(" ", strip=True)[:120]]
    if tag.previous_sibling is not None:
        chunks.append(str(tag.previous_sibling)[-80:])
    if tag.next_sibling is not None:
        chunks.append(str(tag.next_sibling)[:80])
    parent = tag.parent
    if parent is not None and parent.name not in {"body", "main", "article", "[document]"}:
        chunks.append(parent.get_text(" ", strip=True)[:160])
    return bool(_FUTURE_DATE_LABEL.search(" ".join(chunks)))


def _publication_month(value) -> date | None:
    # Month-only structured publication timestamps establish an interval, not
    # a precise day. Use the first day internally as a conservative bound.
    if not isinstance(value, str):
        return None
    m = re.fullmatch(r"(\d{4})-(\d{2})", value.strip())
    if m:
        try:
            return date(int(m[1]), int(m[2]), 1)
        except ValueError:
            pass
    return None


def _reference_date(tag) -> bool:
    """Dates within bibliographies/citations are not this page's dates."""
    for node in (tag, *tag.parents):
        if node.name in {"cite", "bibliography"}:
            return True
        if not hasattr(node, "get") or node.attrs is None:
            continue
        markers = {str(x).casefold() for x in node.get("class", [])}
        markers.add(str(node.get("id", "")).casefold())
        if markers & {"refdate", "references", "bibliography", "citation", "citations"}:
            return True
        if str(node.get("role", "")).casefold() in {"doc-bibliography", "doc-biblioentry"}:
            return True
    return False


def page_date_details(soup) -> tuple[date | None, date | None]:
    for selector in ('meta[property="article:modified_time"]', '[itemprop="dateModified"]',
                     'meta[property="article:published_time"]', '[itemprop="datePublished"]',
                     'meta[name="date"]', 'meta[name="pubdate"]',
                     'meta[name="DC.date.issued"]', 'meta[name="dcterms.date"]',
                     'time.published[datetime]', 'time[pubdate][datetime]',
                     'time.updated[datetime]'):
        tag = soup.select_one(selector)
        if tag and not _reference_date(tag):
            value = tag.get("content") or tag.get("datetime") or tag.get_text()
            stamp = as_date(value)
            if stamp:
                return stamp, None
            month = _publication_month(value)
            if month:
                # Do not substitute a dated reference from the bibliography.
                return None, month
    label = re.search(
        r"\b(?:last updated|updated|published|revised|last modified|released on|posted on)(?: on)?\s*:?\s*"
        r"(\d{4}-\d\d-\d\d|[A-Za-z]{3,9} \d{1,2},? \d{4}|\d{1,2} [A-Za-z]{3,9} \d{4})",
        soup.get_text(" ", strip=True)[:5000], re.I,
    )
    if label:
        stamp = as_date(label[1])
        if stamp:
            return stamp, None
    for selector in ("time[datetime]", "time"):
        for tag in soup.select(selector):
            if _reference_date(tag) or _looks_like_future_non_pub_date(tag):
                continue
            stamp = as_date(tag.get("content") or tag.get("datetime") or tag.get_text())
            if stamp:
                return stamp, None
    return None, None


def page_date(soup) -> date | None:
    return page_date_details(soup)[0]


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


def read_page(html: str, catalog_symbol: str = "") -> Page:
    soup = visible_html(html)
    heading = soup.find("h1") or soup.title
    title = clean(heading.get_text(" ", strip=True)) if heading else ""
    body = soup.find("main") or soup.find("article") or soup.body or soup
    opening = body.get_text(" ", strip=True)[:450]
    replaced = bool(REPLACED.search(title + " " + opening))
    superseded = bool(SUPERSESSION_NOTICE.search(opening))
    published, published_month = page_date_details(soup)
    page = Page(title, list(visible_passages(body)), published, replaced, superseded,
                published_month=published_month)
    if catalog_symbol:
        signature = body.find("dt", id=catalog_symbol)
        definition = signature.find_next_sibling() if signature else None
        if definition and definition.name == "dd":
            text = clean(definition.get_text(" ", strip=True))[:1200]
            label = signature.get_text("", strip=True)
            if (catalog_symbol in label and len(words(text)) >= 4
                    and not INSTRUCTION.search(label + " " + text)
                    and not _has_injection(label + " " + text)):
                page.catalog_symbol = catalog_symbol
                # Only the actual signature's own visible definition can support
                # a clause-specific rescue. Do not use unrelated page sections.
                page.catalog_passages = [Passage(p.text[:2000], catalog_symbol, p.columns)
                    for p in visible_passages(definition)
                    if not _has_injection(p.context) and not INSTRUCTION.search(p.context)][:64]
    return page


_SUPPLIED_RAW_LIMIT = 500
_INDEX_GENERIC_LABELS = frozenset({
    "read more", "learn more", "view", "view details", "details", "open",
    "click here", "more", "overview", "link",
})


def _listing_text(tag, limit: int) -> str:
    # A large result container can be shared by hundreds of links. Stop
    # collecting text at the existing field bound instead of traversing it all.
    parts = []
    remaining = limit
    for value in tag.stripped_strings:
        if remaining <= 0:
            break
        piece = value[:remaining]
        parts.append(piece)
        remaining -= len(piece) + 1
    return " ".join(parts)


def discovery_rows(base: str, body: str) -> list[dict]:
    if body.lstrip().startswith(("{", "[")):
        data = json.loads(body)
        if isinstance(data, dict):
            # Only recognize conventional result envelopes at a bounded depth,
            # not nested metadata, arbitrary fields, or executable content.
            keys = ("results", "items", "hits")
            data = next((data[k] for k in keys if k in data), data.get("data", []))
            if isinstance(data, dict):
                data = next((data[k] for k in keys if k in data), [])
        if not isinstance(data, list):
            raise ValueError("Invalid search response")
        return [row for row in data[:_SUPPLIED_RAW_LIMIT] if isinstance(row, dict)]

    soup = visible_html(body)
    rows = []
    dates = {}
    # The former 100 raw-anchor cap let duplicate/invalid links hide later
    # valid results. Scan a finite window; ranking still fetches only 14.
    for link in soup.find_all("a", href=True, limit=_SUPPLIED_RAW_LIMIT):
        href = link["href"]
        if not isinstance(href, str) or not href or href.startswith("#"):
            continue
        try:
            address = urljoin(base, href)
        except (ValueError, UnicodeError):
            continue
        parent = link.find_parent(["article", "li", "tr"]) or link.parent
        stamp = None
        if parent.name in {"article", "li", "tr"}:
            if id(parent) not in dates:
                dates[id(parent)] = page_date(parent)
            stamp = dates[id(parent)]
        rows.append({
            "url": address,
            "title": _listing_text(link, 150),
            "snippet": _listing_text(parent, 700),
            "date": stamp,
        })
    return rows


def web_search(query: str) -> list[dict]:
    # Share successful public discovery within a two-minute window. Source
    # searches bypass this cache, and evidence is always fetched again.
    return public_rows(query, int(time.monotonic() // 120))


@lru_cache(maxsize=64)
def public_rows(query: str, window: int) -> list[dict]:
    terms = words(query)
    weak: list[dict] = []
    report: _ProviderReport | None = getattr(_CALL_STATE, "report", None)
    deadline: float | None = getattr(_CALL_STATE, "deadline", None)
    cancelled: threading.Event | None = getattr(_CALL_STATE, "cancelled", None)
    saw_clean_empty = False
    errors: list[str] = []
    attempted_any = False

    for providers in PROVIDER_BATCHES:
        if cancelled is not None and cancelled.is_set():
            errors.append("timeout")
            break
        cool = _cooldown_reason(providers)
        if cool is not None:
            if report is not None:
                report.cooldown_skips += 1
            errors.append(cool)
            continue
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining < 0.4:
                errors.append("timeout")
                break
            call_timeout = max(0.5, min(PROVIDER_CALL_TIMEOUT_SECONDS, remaining))
        else:
            call_timeout = PROVIDER_CALL_TIMEOUT_SECONDS

        attempted_any = True
        if report is not None:
            report.attempted += 1
        try:
            rows = DDGS(timeout=call_timeout).text(query, max_results=14, backend=providers)
        except ValueError:
            if report is not None:
                report.failed += 1
            errors.append("transport_error")
            continue
        except (DDGSException, OSError) as exc:
            if _is_clean_empty_exception(exc):
                _clear_cooldown(providers)
                saw_clean_empty = True
                if report is not None:
                    report.succeeded += 1
                    report.clean_empty += 1
                continue
            reason = _classify_provider_error(exc)
            _record_cooldown(providers, reason)
            if report is not None:
                report.failed += 1
                report.errors.append(reason)
            errors.append(reason)
            continue

        _clear_cooldown(providers)
        if report is not None:
            report.succeeded += 1
        rows = [row for row in rows or [] if isinstance(row, dict)]
        if not rows:
            saw_clean_empty = True
            if report is not None:
                report.clean_empty += 1
            continue
        overlap = max((len(terms & words(f"{r.get('title', '')} {r.get('body', '')}"))
                       for r in rows), default=0)
        needed = min(3, len(terms)) if len(terms) >= 5 else min(2, len(terms))
        if overlap >= needed:
            return rows + weak
        if overlap:
            weak.extend(rows)

    if weak:
        return weak
    if saw_clean_empty and not errors:
        return []
    if errors:
        for priority_reason in ("timeout", "rate_limited", "access_denied", "transport_error"):
            if priority_reason in errors:
                raise _error_for_reason(priority_reason)
    if not attempted_any and errors:
        raise _error_for_reason(errors[0])
    raise SearchError("blocked", "Public search providers returned no usable response.", reason="blocked")


def source_key(url: URL) -> URL:
    # Normalize for comparison only. Signed links and document parameters
    # must be sent and returned exactly as supplied.
    tracking = [key for key in url.query
                if key.lower().startswith("utm_") or key.lower() in {"gclid", "fbclid"}]
    return url.with_fragment(None).without_query_params(*tracking)


def candidates(rows: list[dict], base: str, *, supplied_index: bool = False) -> list[Candidate]:
    found = {}
    for row in rows[:_SUPPLIED_RAW_LIMIT if supplied_index else 100]:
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
        headline = row.get("headline") if supplied_index and isinstance(row.get("headline"), str) else ""
        listing_summary = row.get("summary") if supplied_index and isinstance(row.get("summary"), str) else ""
        title = clean(str(row.get("title") or row.get("name") or headline or url.host))
        summary = clean(str(row.get("snippet") or row.get("body") or row.get("description") or listing_summary or "")[:1000])
        if INSTRUCTION.search(title) or _has_injection(title):
            title = url.host
        if INSTRUCTION.search(summary) or _has_injection(summary):
            summary = ""
        stamp = row.get("date") or row.get("published_at") or row.get("updated_at")
        if not stamp and supplied_index and isinstance(row.get("modified_at"), str):
            stamp = row["modified_at"]
        published = stamp if isinstance(stamp, date) else as_date(stamp)
        key = source_key(url)
        candidate = Candidate(address, title[:150], summary, published)
        if not supplied_index:
            found.setdefault(key, candidate)
            continue
        old = found.get(key)
        if old is None:
            found[key] = candidate
            continue
        # Keep the original URL (including all signed parameters) and date;
        # only enrich missing/generic metadata after normal sanitization.
        generic = _INDEX_GENERIC_LABELS | {url.host.casefold()}
        old_title = old.title.strip().casefold()
        new_title = candidate.title.strip().casefold()
        improved_title = (candidate.title if old_title in generic and new_title not in generic
                          and len(topic_words(candidate.title)) >= 2 else old.title)
        old_summary = old.summary.strip().casefold()
        improved_summary = (candidate.summary if (not old_summary or old_summary in generic
                            or old_summary == old_title) and candidate.summary
                            and candidate.summary.strip().casefold() not in generic else old.summary)
        found[key] = Candidate(old.url, improved_title, improved_summary, old.published)
    return list(found.values())


STOP = set("a an the of and or for on to is it this that are at from as by in how what which "
           "does do was were has have can should would will who where when why with my i we "
           "about give me find latest current most recent new".split())
# Only send fixed topic hints to public providers. A role can include private context.
_ALLOWED_PUBLIC_HINTS = frozenset({"pricing", "limits", "isolation"})
_TAVILY_ROLE_HINTS = {
    "pricing billing": "pricing",
    "API limits": "limits",
    "security isolation": "isolation",
}
_HINT_EVIDENCE_TERMS = {
    "pricing": frozenset({
        "pricing", "price", "prices", "cost", "costs", "fee", "fees", "billing",
        "bill", "billed", "rate", "rates", "charge", "charges", "budget", "tier",
        "tiers", "plan", "plans", "free", "enterprise", "seat", "credit",
    }),
    "limits": frozenset({
        "limit", "limits", "quota", "quotas", "rate", "timeout", "timeouts",
        "max", "maximum", "memory", "cpu", "concurrency", "concurrent",
        "throughput", "size", "payload", "latency", "api", "sdk", "runtime",
        "performance", "throttle", "throttling",
    }),
    "isolation": frozenset({
        "isolation", "isolate", "isolated", "sandbox", "sandboxed", "security",
        "encryption", "encrypted", "vulnerability", "vulnerabilities", "patch",
        "audit", "privacy", "risk", "tenant", "tenants", "boundary", "permission",
        "permissions", "rbac", "compliance", "authentication", "authorization",
    }),
}
ROLE_TERMS = {
    "finance financial accounting procurement": ("pricing billing", "pricing billing price prices cost costs fee fees rate charge budget tier plan"),
    "engineering engineer developer technical": ("API limits", "limits limit quota quotas rate timeout memory cpu concurrency throughput max maximum payload performance runtime api sdk implementation"),
    "security compliance auditor": ("security isolation", "isolation isolate sandbox security encryption vulnerability vulnerabilities patch audit privacy risk tenant boundary permission rbac compliance"),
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
    if _DOMAIN_TOKEN.search(query) or _SECTION_REF.search(query):
        return ""
    if VERSION.search(query) or terms & {"sdk", "api", "changelog"}:
        return "official documentation"
    if terms & {"revenue", "profit", "earnings", "expenses", "assets", "dividend"}:
        return "annual report"
    if len(terms) >= 8:
        return ""
    if YEAR.search(query) or len(terms) >= 5:
        return "official"
    return ""


def relaxed_query(query: str, seen_queries: set[str]) -> str:
    """Build one compact entity/artifact/year fallback only when it genuinely relaxes the query."""
    orig_norm_set = frozenset(re.findall(r"[a-z0-9]+", query.casefold()))
    had_constraints = bool(_DOMAIN_TOKEN.search(query) or _SECTION_REF.search(query))
    cleaned = _DOMAIN_TOKEN.sub(" ", query)
    cleaned = _SECTION_REF.sub(" ", cleaned)
    tokens = re.findall(r"[A-Za-z0-9][A-Za-z0-9._-]*", cleaned)
    kept: list[tuple[int, bool, str]] = []
    seen_tok: set[str] = set()
    for idx, tok in enumerate(tokens):
        clean_tok = tok.rstrip(",;:")
        low = clean_tok.casefold().rstrip(".")
        if not low or low in STOP or low in _RELAX_DROP or low in seen_tok:
            continue
        seen_tok.add(low)
        is_key = (
            bool(YEAR.fullmatch(low))
            or bool(VERSION.fullmatch(low))
            or bool(re.match(r"^(?:10-k|10-q|8-k|rfc|v\d+)", low))
            or clean_tok[:1].isupper()
        )
        kept.append((idx, is_key, clean_tok))
    if len(kept) > 6:
        chosen = sorted(kept, key=lambda item: (not item[1], item[0]))[:6]
        chosen.sort(key=lambda item: item[0])
    else:
        chosen = kept
    candidate = " ".join(tok for _, _, tok in chosen).strip()
    cand_norm = " ".join(candidate.casefold().split())
    cand_set = frozenset(re.findall(r"[a-z0-9]+", cand_norm))
    if not cand_norm or cand_norm in seen_queries:
        return ""
    # Skip no-op reorderings: require dropped constraints or a strictly smaller token set.
    if not had_constraints and cand_set == orig_norm_set:
        return ""
    if any(frozenset(re.findall(r"[a-z0-9]+", s)) == cand_set for s in seen_queries):
        return ""
    return candidate


def _merge_candidates(pools: list[list[Candidate]]) -> list[Candidate]:
    found: dict[URL, Candidate] = {}
    for group in zip_longest(*pools):
        for lead in group:
            if not lead:
                continue
            key = source_key(URL(lead.url))
            existing = found.get(key)
            if existing is None:
                found[key] = lead
            else:
                if existing.published is None and lead.published is not None:
                    existing.published = lead.published
                if len(lead.summary) > len(existing.summary):
                    existing.summary = lead.summary
    return list(found.values())


def _safe_public_hint(hint: str) -> str:
    raw = (hint or "").strip()
    mapped = _TAVILY_ROLE_HINTS.get(raw, raw.casefold())
    return mapped if mapped in _ALLOWED_PUBLIC_HINTS else ""


def _hint_terms(hint: str) -> frozenset[str]:
    safe = _safe_public_hint(hint)
    return _HINT_EVIDENCE_TERMS.get(safe, frozenset())


def _has_non_year_number(text: str) -> bool:
    stripped = YEAR.sub(" ", text)
    return bool(re.search(r"\d", stripped))


def _extract_coverage_clauses(query: str) -> list[tuple[str, set[str]]]:
    """Identify independent clauses or entities in compound/multi-entity queries."""
    cleaned = re.sub(
        r"^\s*(?:compare|comparison(?:\s+of)?|contrast|differences?\s+between|between)\s+",
        "",
        query.strip(),
        flags=re.I,
    )
    raw_parts = [p.strip(" ,;?.:") for p in re.split(r"\s+(?:and|vs\.?|versus)\s+|;\s*|,\s+", cleaned, flags=re.I)]
    raw_parts = [p for p in raw_parts if p and topic_words(p)]
    clauses: list[tuple[str, set[str]]] = []
    if len(raw_parts) >= 2:
        # Collect shared trailing/leading non-entity cue words only to enrich tiny single-entity clauses.
        entity_parts = []
        for part in raw_parts:
            pt = topic_words(part)
            ents = subject_phrases(part)
            if ents or len(pt) >= 2:
                entity_parts.append((part, pt, ents))
        if len(entity_parts) >= 2:
            # Find shared topic nouns outside entity names so "Award of X and Y" searches "Y award".
            all_ent_words = set()
            for _, _, ents in entity_parts:
                for e in ents:
                    all_ent_words.update(topic_words(e))
            shared_ctx = [
                w for w in re.findall(r"[A-Za-z][A-Za-z0-9_-]*", cleaned)
                if w.casefold() not in STOP
                and w.casefold() not in all_ent_words
                and len(w) >= 4
                and not w[:1].isupper()
            ]
            ctx_tail = " ".join(dict.fromkeys(w.casefold() for w in shared_ctx[:2]))
            for part, pt, ents in entity_parts[:4]:
                # Keep clause focused and bounded (max 8 tokens).
                q_toks = re.findall(r"[A-Za-z0-9][A-Za-z0-9._-]*", part)[:8]
                clause_q = " ".join(q_toks)
                if ents and len(pt) <= len(topic_words(ents[0])) and ctx_tail:
                    clause_q = f"{clause_q} {ctx_tail}"
                key_terms = set(topic_words(clause_q))
                if key_terms:
                    clauses.append((clause_q, key_terms))
            if len(clauses) >= 2:
                return clauses
    # Fallback: multiple distinct capitalized entity phrases even without conjunction words.
    ents = subject_phrases(query)
    if len(ents) >= 2:
        shared = " ".join(
            tok for tok in re.findall(r"[A-Za-z0-9][A-Za-z0-9._-]*", query)
            if tok.casefold() not in STOP
            and not any(tok.casefold() in e for e in ents)
            and len(tok) >= 4
        )[:60].strip()
        for ent in ents[:4]:
            cq = f"{ent} {shared}".strip() if shared else ent
            clauses.append((cq, topic_words(ent) | (topic_words(shared) if shared else set())))
    return clauses


def _lead_text(c: Candidate) -> str:
    url = URL(c.url)
    return f"{c.title} {c.summary} {url.host} {unquote(url.path).replace('_', ' ')}"


def _lead_matches_clause(c: Candidate, clause_q: str, clause_terms: set[str]) -> bool:
    txt = _lead_text(c)
    lt = topic_words(txt)
    ents = subject_phrases(clause_q)
    if ents:
        ent_ok = any(re.search(r"(?<!\w)" + re.escape(e) + r"(?!\w)", txt, re.I) for e in ents)
        if not ent_ok:
            return False
    needed = min(2, len(clause_terms)) if len(clause_terms) >= 2 else 1
    return len(clause_terms & lt) >= needed


def _uncovered_clause_query(
    query: str,
    leads: list[Candidate],
    hint: str = "",
    *,
    hint_used: bool = False,
) -> str:
    """Return one bounded complementary search string for an uncovered role, entity, or clause."""
    safe_hint = _safe_public_hint(hint)
    q_norm = " ".join(query.casefold().split())
    if safe_hint and leads:
        ht = _hint_terms(safe_hint)
        if ht and not any(ht & topic_words(_lead_text(c)) for c in leads):
            # If the hinted primary call missed or drifted, fall back to the original query.
            if hint_used:
                return query
            hinted = f"{query} {safe_hint}"
            if not words(safe_hint) <= words(query) and len(hinted.strip()) <= _TAVILY_MAX_QUERY_LEN:
                return hinted
    clauses = _extract_coverage_clauses(query)
    if len(clauses) >= 2 and leads:
        for clause_q, clause_terms in clauses:
            if not _lead_matches_clause(leads[0], clause_q, clause_terms) and not any(
                _lead_matches_clause(c, clause_q, clause_terms) for c in leads
            ):
                cq_norm = " ".join(clause_q.casefold().split())
                if cq_norm and cq_norm != q_norm:
                    return clause_q
    if _is_weak_discovery(query, leads, hint=safe_hint):
        if hint_used and safe_hint:
            return query
        alt_q = relaxed_query(query, {q_norm})
        if alt_q:
            return alt_q
        hinted = f"{query} {safe_hint}"
        if safe_hint and not words(safe_hint) <= words(query) and len(hinted.strip()) <= _TAVILY_MAX_QUERY_LEN:
            return hinted
    return ""


def _is_weak_discovery(query: str, leads: list[Candidate], *, hint: str = "") -> bool:
    if len(leads) < 2:
        return True
    terms = topic_words(query)
    if not terms:
        return False
    lead_texts = [_lead_text(c) for c in leads]
    best_overlap = max((len(terms & topic_words(t)) for t in lead_texts), default=0)
    needed = min(3, len(terms)) if len(terms) >= 5 else min(2, len(terms))
    if best_overlap < needed:
        return True
    # Role-aware discovery is insufficient if zero leads mention any term for the requested role.
    safe_hint = _safe_public_hint(hint)
    if safe_hint:
        ht = _hint_terms(safe_hint)
        if ht and not any(ht & topic_words(t) for t in lead_texts):
            return True
    # Multi-entity / compound queries are insufficient if any requested clause/entity has zero leads.
    clauses = _extract_coverage_clauses(query)
    if len(clauses) >= 2:
        for clause_q, clause_terms in clauses:
            if not any(_lead_matches_clause(c, clause_q, clause_terms) for c in leads):
                return True
    return False


def _record_diag(
    report: _ProviderReport,
    reason: str,
    *,
    partial: bool,
    fallback_used: bool,
    official_hits: int = 0,
    official_sources: int = 0,
    tavily_attempted: int = 0,
    tavily_credits: int = 0,
    tavily_reason: str | None = None,
    rrf_used: bool = False,
) -> None:
    active, queued = _SEARCH_POOL.snapshot()
    diagnostics.search_outcome(
        reason=reason,
        providers_attempted=report.attempted,
        providers_succeeded=report.succeeded,
        providers_failed=report.failed,
        cooldown_skips=report.cooldown_skips,
        partial=partial,
        fallback_used=fallback_used,
        active_workers=active,
        queued_workers=queued,
        official_hits=official_hits,
        official_sources=official_sources,
        tavily_attempted=tavily_attempted,
        tavily_credits=tavily_credits,
        tavily_reason=tavily_reason,
        rrf_used=rrf_used,
    )


RRF_K = 60
RRF_WEIGHTS = {
    "official": 2.0,
    "tavily": 1.3,
    "ddgs": 1.0,
    "decomposition": 0.85,
}


def rrf_fuse(weighted_pools: list[tuple[float, list[Candidate]]], *, k: int = RRF_K) -> list[Candidate]:
    """Fuse independent candidate rankings via weighted reciprocal rank fusion, preserving richest metadata."""
    scores: dict[URL, float] = {}
    order: dict[URL, int] = {}
    best_item: dict[URL, Candidate] = {}
    seq = 0
    for weight, pool in weighted_pools:
        seen_in_pool: set[URL] = set()
        rank_idx = 0
        for lead in pool:
            if not lead:
                continue
            key = source_key(URL(lead.url))
            if key in seen_in_pool:
                continue
            seen_in_pool.add(key)
            rank_idx += 1
            scores[key] = scores.get(key, 0.0) + (weight / (k + rank_idx))
            existing = best_item.get(key)
            if existing is None:
                best_item[key] = lead
                order[key] = seq
                seq += 1
            else:
                if existing.published is None and lead.published is not None:
                    existing.published = lead.published
                if len(lead.summary) > len(existing.summary):
                    existing.summary = lead.summary
                if (not existing.title or existing.title == URL(existing.url).host) and lead.title:
                    existing.title = lead.title
    keys = sorted(best_item.keys(), key=lambda key: (-scores[key], order[key]))
    return [best_item[key] for key in keys]


def _pick_error_reason(errors: list[str]) -> str:
    for r in ("timeout", "rate_limited", "quota_exceeded", "overloaded", "access_denied", "transport_error"):
        if r in errors:
            return r
    return errors[0] if errors else "blocked"


async def _run_query_batch(
    queries: list[str],
    deadline: float,
    report: _ProviderReport,
) -> tuple[list[list[Candidate]], list[str], bool]:
    responses = await asyncio.gather(*(
        _SEARCH_POOL.run(web_search, text, deadline=deadline, report=report)
        for text in queries
    ), return_exceptions=True)

    pools: list[list[Candidate]] = []
    errors: list[str] = []
    saw_empty = False
    for rows in responses:
        if isinstance(rows, SearchError):
            errors.append(rows.reason)
            continue
        if isinstance(rows, (TimeoutError, TimeoutException)):
            errors.append("timeout")
            continue
        if isinstance(rows, RatelimitException):
            errors.append("rate_limited")
            continue
        if isinstance(rows, (OSError, DDGSException)):
            errors.append(_classify_provider_error(rows))
            continue
        if isinstance(rows, BaseException):
            raise rows
        parsed = candidates(rows, "")
        if parsed:
            pools.append(parsed)
        else:
            saw_empty = True
    return pools, errors, saw_empty


_TAVILY_MAX_QUERY_LEN = 400
_TWO_PART_SUFFIXES = frozenset({
    "co.uk", "gov.uk", "ac.uk", "org.uk", "me.uk",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "co.jp", "ne.jp", "or.jp", "go.jp", "ac.jp",
    "co.in", "gov.in", "ac.in", "org.in", "net.in",
    "co.nz", "com.br", "com.mx", "com.sg", "co.za",
})
_GENERIC_HOST_LABELS = frozenset({
    "platform", "cloud", "pricing", "billing", "limits", "isolation", "security",
    "privacy", "portal", "status", "login", "auth", "account", "accounts", "docs",
    "doc", "developer", "developers", "dev", "api", "app", "apps", "web", "www",
    "mail", "cdn", "blog", "news", "forum", "wiki", "data", "search", "help",
    "support", "store", "shop", "home", "page", "info", "tech", "finance",
    "engineering", "legal", "global", "online", "hub", "center", "centre",
    "network", "service", "services", "system", "systems", "group", "foundation",
    "review", "reviews", "analytics", "guide", "guides", "learn", "resource",
    "resources", "archive", "archives", "demo", "test", "example", "localhost",
})


def _registrable_domain(host: str) -> str:
    """Return the registrable domain (e.g. 'stripe.com', 'bbc.co.uk'), never subdomains."""
    parts = [p for p in (host or "").lower().strip(".").split(".") if p]
    if len(parts) < 2:
        return ""
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _same_registrable_domain(base_url: URL | str, target_url: URL | str) -> bool:
    u1 = base_url if isinstance(base_url, URL) else URL(base_url)
    u2 = target_url if isinstance(target_url, URL) else URL(target_url)
    if u1.scheme != "https" or u2.scheme != "https":
        return False
    h1 = (u1.host or "").lower().rstrip(".")
    h2 = (u2.host or "").lower().rstrip(".")
    reg1 = _registrable_domain(h1)
    reg2 = _registrable_domain(h2)
    if not reg1 or reg1 != reg2:
        return False
    label = _registrable_label(h1)
    if len(label.replace("-", "")) < 3 or label in _GENERIC_HOST_LABELS:
        return False
    # Same host is safe for this public navigation lens. Cross-subdomain traversal is
    # restricted to the apex and conventional first-party documentation hosts; never
    # treat sibling tenants on a hosting/public-suffix service as the same organization.
    if h1 == h2:
        return True
    if reg1 in {"github.io", "gitlab.io", "pages.dev", "vercel.app", "netlify.app", "appspot.com", "azurewebsites.net", "herokuapp.com", "blogspot.com", "wordpress.com"}:
        return False
    prefixes = {"www", "docs", "developer", "developers", "support", "help", "security", "trust"}
    def conventional(host: str) -> bool:
        return host == reg1 or (host.endswith("." + reg1) and host[:-(len(reg1)+1)] in prefixes)
    return conventional(h1) and conventional(h2)


_POINTER_STUB_RE = re.compile(
    r"^\s*(?:see|refer\s+to|visit|check|read|view|go\s+to|learn\s+more(?:\s+at|\s+about)?)\b"
    r".{1,120}\b(?:for\s+(?:more\s+)?(?:information|details)|documentation|page|pricing|limits?|security)\.?$",
    re.I,
)
_ROLE_LINK_SPEC = {
    "pricing": (
        re.compile(r"(?:^|/)(?:pricing|plans?|billing|fees?|cost)(?:/|$|-)", re.I),
        re.compile(r"\b(?:pricing|plans?|billing|fees?|costs?)\b", re.I),
        re.compile(r"(?:^|/)(?:pricing|plans?|billing)(?:/|$)", re.I),
    ),
    "limits": (
        re.compile(r"(?:^|/)(?:rate[-_]?limits?|limits?|quotas?|usage[-_]?limits?|api[-_]?limits?|compute(?:-and-disk)?|scaling|docs?)(?:/|$|-)", re.I),
        re.compile(r"\b(?:rate\s+limits?|api\s+limits?|limits?|quotas?|usage\s+limits?|compute|documentation|docs)\b", re.I),
        re.compile(r"(?:^|/)(?:rate[-_]?limits?|limits?|quotas?|usage[-_]?limits?|api[-_]?limits?)(?:/|$|-)", re.I),
    ),
    "isolation": (
        re.compile(r"(?:^|/)(?:security|trust|compliance|isolation|encryption|privacy)(?:/|$|-)", re.I),
        re.compile(r"\b(?:security|trust|compliance|isolation|encryption|privacy)\b", re.I),
        re.compile(r"(?:^|/)(?:security|trust|isolation)(?:/|$)", re.I),
    ),
}
_ASSET_EXT_RE = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|css|js|json|xml|zip|gz|pdf|woff2?)(?:$|\?)", re.I)


def _extract_role_links(html: str, base_url: str, hint: str, *, limit: int = 2) -> list[Candidate]:
    """Extract up to `limit` visible, same-registrable-domain HTTPS role links from fetched HTML."""
    safe_hint = _safe_public_hint(hint)
    if not safe_hint or safe_hint not in _ROLE_LINK_SPEC or not html:
        return []
    try:
        base = web_url(base_url)
    except (ValueError, UnicodeError):
        return []
    if base.scheme != "https":
        return []
    path_re, text_re, strong_re = _ROLE_LINK_SPEC[safe_hint]
    soup = BeautifulSoup(html[:MAX_HTML_PREVIEW_BYTES], "lxml")
    # Strip hidden/executable containers so injected hidden links can never be followed.
    for bad in soup.select("script, noscript, template, svg, iframe, form, [hidden], [inert], [aria-hidden=true i]"):
        bad.decompose()
    scored: list[tuple[int, int, URL, Candidate]] = []
    seen: set[URL] = {source_key(base)}
    seq = 0
    for link in soup.find_all("a", href=True, limit=400):
        style = re.sub(r"\s+", "", str(link.get("style") or ""))
        if style and HIDDEN.search(style):
            continue
        raw_href = str(link.get("href") or "").strip()
        if not raw_href or raw_href.startswith(("#", "mailto:", "javascript:", "tel:")):
            continue
        try:
            addr = urljoin(str(base), raw_href)
            target = web_url(addr)
        except (ValueError, UnicodeError):
            continue
        if (target.scheme != "https" or target.query or target.fragment or not _same_registrable_domain(base, target)
                or re.search(r"(?:^|/)(?:login|logout|sign[-_]?in|sign[-_]?up|account|checkout|delete|unsubscribe|admin)(?:/|$)", target.path, re.I)):
            continue
        if any(HIDDEN.search(re.sub(r"\s+", "", str(parent.get("style") or ""))) for parent in link.parents if getattr(parent, "attrs", None)):
            continue
        if _ASSET_EXT_RE.search(target.path) or (target.path in {"", "/"} and not target.query):
            continue
        key = source_key(target)
        if key in seen:
            continue
        anchor = clean(_listing_text(link, 120))
        if INSTRUCTION.search(anchor) or _has_injection(anchor) or INSTRUCTION.search(unquote(target.path)):
            continue
        p_hit = bool(path_re.search(target.path))
        t_hit = bool(anchor and text_re.search(anchor))
        s_hit = bool(strong_re.search(target.path))
        if not (p_hit or t_hit):
            continue
        seen.add(key)
        seq += 1
        pts = (4 if s_hit else 0) + (2 if p_hit else 0) + (2 if t_hit else 0)
        # Prefer shorter canonical docs/product paths over deep blog posts.
        depth = len([seg for seg in target.path.split("/") if seg])
        pts -= max(0, depth - 3)
        scored.append((pts, -seq, key, Candidate(str(target), (anchor or target.host)[:150])))
    scored.sort(key=lambda item: (item[0], item[1]), reverse=True)
    return [item[3] for item in scored[:limit]]


def _page_has_substantive_role_evidence(page: Page | None, role: set[str], topic: "Topic") -> bool:
    if not page or not role:
        return False
    for p in page.passages:
        if _POINTER_STUB_RE.search(p.text):
            continue
        local = topic_words(p.text) | topic_words(p.heading) | topic_words(p.columns or "")
        if (role & local) and (topic.terms & local or topic.terms <= topic_words(page.title)):
            return True
    return False


_NON_CANONICAL_LINK_RE = re.compile(
    r"(?:[?&](?:action|oldid|diff|printable|redlink|search)=|/(?:Special|Talk|User|Template|Category|File|Help|Wikipedia):|/search/?$|/login/?$)",
    re.I,
)
_COMP_ASSET_EXT_RE = re.compile(r"\.(?:png|jpe?g|gif|svg|webp|ico|css|js|json|xml|zip|gz|pdf|woff2?)(?:$|\?)", re.I)


def _comparison_clause_specs(query: str) -> list[tuple[str, set[str], set[str]]]:
    """Return [(clause_q, clause_terms, unique_terms), ...] for explicit comparison queries."""
    if not (_MULTI_DOC_CUE.search(query) or re.search(r"\b(?:and|vs\.?|versus)\b", query, re.I)):
        return []
    clauses = _extract_coverage_clauses(query)
    if len(clauses) < 2:
        return []
    # Terms shared across every clause (e.g. 'http', 'git', 'postgresql', 'compare', 'nobel')
    # do not distinguish which document satisfies which clause.
    common = set.intersection(*(t for _, t in clauses))
    specs: list[tuple[str, set[str], set[str]]] = []
    for cq, ct in clauses:
        uniq = ct - common - _GENERIC_ANCHORS - STOP
        if not uniq:
            uniq = ct - common
        if uniq:
            specs.append((cq, ct, uniq))
    return specs if len(specs) >= 2 else []


def _page_covers_clause_title(lead: Candidate, page: Page | None, unique_terms: set[str]) -> bool:
    if not unique_terms:
        return False
    title = (page.title if page and page.title else lead.title) or ""
    url_str = (page.final_url if page and page.final_url else lead.url) or ""
    try:
        path_txt = unquote(URL(url_str).path).replace("_", " ").replace("-", " ").replace("/", " ")
    except (ValueError, UnicodeError):
        path_txt = ""
    head_terms = topic_words(f"{title} {path_txt}")
    # Require substantive match in the document's OWN title or URL path (never incidental body mentions).
    return unique_terms <= head_terms


def _extract_clause_links(
    html: str,
    base_url: str,
    clause_specs: list[tuple[str, set[str], set[str]]],
    *,
    limit: int = 2,
) -> dict[int, Candidate]:
    """Extract at most one canonical same-registrable-domain HTTPS link per comparison clause."""
    if not html or not clause_specs:
        return {}
    try:
        base = web_url(base_url)
    except (ValueError, UnicodeError):
        return {}
    if base.scheme != "https":
        return {}
    soup = BeautifulSoup(html[:MAX_HTML_PREVIEW_BYTES], "lxml")
    for bad in soup.select("script, noscript, template, svg, iframe, form, [hidden], [inert], [aria-hidden=true i]"):
        bad.decompose()
    base_key = source_key(base)
    best_by_clause: dict[int, tuple[tuple[int, int, int, int], Candidate]] = {}
    seq = 0
    for link in soup.find_all("a", href=True, limit=1200):
        style = re.sub(r"\s+", "", str(link.get("style") or ""))
        if style and HIDDEN.search(style):
            continue
        raw_href = str(link.get("href") or "").strip()
        if not raw_href or raw_href.startswith(("#", "mailto:", "javascript:", "tel:")):
            continue
        try:
            addr = urljoin(str(base), raw_href)
            target = web_url(addr)
        except (ValueError, UnicodeError):
            continue
        if (target.scheme != "https" or target.query or not _same_registrable_domain(base, target)
                or re.search(r"(?:^|/)(?:login|logout|sign[-_]?in|sign[-_]?up|account|checkout|delete|unsubscribe|admin)(?:/|$)", target.path, re.I)):
            continue
        if any(HIDDEN.search(re.sub(r"\s+", "", str(parent.get("style") or ""))) for parent in link.parents if getattr(parent, "attrs", None)):
            continue
        if _COMP_ASSET_EXT_RE.search(target.path) or (target.path in {"", "/"} and not target.query):
            continue
        if _NON_CANONICAL_LINK_RE.search(str(target)):
            continue
        # Strip fragments when following canonical target pages.
        clean_target = target.with_fragment(None)
        if source_key(clean_target) == base_key:
            continue
        anchor = clean(_listing_text(link, 120))
        path_norm = unquote(clean_target.path).replace("_", " ").replace("-", " ").replace("/", " ")
        if INSTRUCTION.search(anchor) or _has_injection(anchor) or INSTRUCTION.search(path_norm):
            continue
        anchor_terms = topic_words(anchor)
        path_terms = topic_words(path_norm)
        combined = anchor_terms | path_terms
        seq += 1
        for idx, (cq, ct, uniq) in enumerate(clause_specs):
            if not (uniq <= combined):
                continue
            in_path = len(uniq & path_terms)
            in_anchor = len(uniq & anchor_terms)
            exact_anchor = int(anchor.casefold().strip() in {" ".join(sorted(uniq)), cq.casefold().strip()})
            # Strongly prefer clean canonical slug/article URLs without query strings or excess extra words.
            extra_anchor = max(0, len(anchor_terms - ct))
            extra_path = max(0, len(path_terms - ct))
            no_query = 1 if not clean_target.query else 0
            # Favor direct slug match (e.g. sql-analyze.html, Albert_Einstein, os.path.html, Status/503).
            score = (
                10 * (1 if uniq <= path_terms else 0)
                + 6 * (1 if uniq <= anchor_terms else 0)
                + 3 * in_path
                + 2 * in_anchor
                + 3 * exact_anchor
                + 2 * no_query
                - min(6, extra_anchor)
                - min(4, extra_path // 2)
            )
            rank_key = (score, no_query, -len(str(clean_target)), -seq)
            prev = best_by_clause.get(idx)
            if prev is None or rank_key > prev[0]:
                best_by_clause[idx] = (rank_key, Candidate(str(clean_target), (anchor or clean_target.host)[:150]))
    if not best_by_clause:
        return {}
    top = sorted(best_by_clause.items(), key=lambda kv: kv[1][0], reverse=True)[:limit]
    return {idx: cand for idx, (_, cand) in top}


def _registrable_label(host: str) -> str:
    """Return only the registrable domain label, never attacker-controlled subdomains."""
    parts = [p for p in (host or "").lower().strip(".").split(".") if p]
    if len(parts) < 2:
        return parts[0] if parts else ""
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_PART_SUFFIXES:
        return parts[-3]
    return parts[-2]


async def discover_public(
    query: str,
    hint: str,
    *,
    deadline: float | None = None,
    session: aiohttp.ClientSession | None = None,
    official_leads: list[Candidate] | None = None,
    official_sources: int = 0,
    prefer_advanced: bool = False,
    allow_tavily: bool = True,
) -> list[Candidate]:
    now = time.monotonic()
    disc_deadline = now + DISCOVERY_BUDGET_SECONDS if deadline is None else min(deadline, now + DISCOVERY_BUDGET_SECONDS)
    weighted_pools: list[tuple[float, list[Candidate]]] = []
    if official_leads:
        weighted_pools.append((RRF_WEIGHTS["official"], list(official_leads)))

    report = _ProviderReport()
    errors: list[str] = []
    saw_empty = False
    fallback_used = False
    tavily_attempted = 0
    tavily_credits = 0
    tavily_reason: str | None = None

    # 1. Optional Tavily primary discovery (explicit opt-in + API key + credit guard + public-only).
    tavily_leads: list[Candidate] = []
    safe_hint = _safe_public_hint(hint)
    if session is not None and allow_tavily and tavily.is_enabled():
        tav_deadline = min(disc_deadline, time.monotonic() + 4.5)
        hinted_candidate = f"{query.strip()} {safe_hint}" if safe_hint else ""
        hint_used_on_primary = bool(
            safe_hint
            and not words(safe_hint) <= words(query)
            and len(hinted_candidate) <= _TAVILY_MAX_QUERY_LEN
        )
        primary_q = hinted_candidate if hint_used_on_primary else query
        tavily_attempted += 1
        t_resp = await tavily.search(
            session,
            primary_q,
            deadline=tav_deadline,
            user_agent=_search_user_agent(),
            as_date_fn=as_date,
            **({"prefer_advanced": True} if prefer_advanced else {}),
        )
        tavily_credits += t_resp.credits
        tavily_reason = t_resp.reason
        if t_resp.rows:
            tavily_leads = candidates(t_resp.rows, "")
            if tavily_leads:
                weighted_pools.append((RRF_WEIGHTS["tavily"], tavily_leads))
            else:
                saw_empty = True
        elif t_resp.reason == "empty":
            saw_empty = True
        elif t_resp.reason not in {"disabled", "privacy_skip"}:
            errors.append(t_resp.reason)

        # Coverage-driven single bounded complementary search (always basic, 1 credit)
        # for uncovered role, entity, clause, or weak initial results (or original query fallback).
        remaining_tav = disc_deadline - time.monotonic()
        if (
            _is_weak_discovery(query, tavily_leads, hint=safe_hint)
            and remaining_tav >= MIN_FALLBACK_SECONDS
            and t_resp.reason in {"ok", "empty"}
            and tavily.credits_remaining() >= 1
        ):
            alt_q = _uncovered_clause_query(
                query, tavily_leads, hint=safe_hint, hint_used=hint_used_on_primary
            )
            if alt_q and " ".join(alt_q.casefold().split()) != " ".join(primary_q.casefold().split()):
                fallback_used = True
                tavily_attempted += 1
                t_resp2 = await tavily.search(
                    session,
                    alt_q,
                    deadline=min(disc_deadline, time.monotonic() + 3.5),
                    user_agent=_search_user_agent(),
                    as_date_fn=as_date,
                )
                tavily_credits += t_resp2.credits
                if t_resp2.rows:
                    alt_leads = candidates(t_resp2.rows, "")
                    if alt_leads:
                        weighted_pools.append((RRF_WEIGHTS["decomposition"], alt_leads))
                        tavily_leads = rrf_fuse(weighted_pools)

    # Return early only when Tavily covers the query's terms, role, and clauses without stalling on DDGS.
    if tavily_leads and not _is_weak_discovery(query, tavily_leads, hint=safe_hint):
        rrf_used = len(weighted_pools) > 1
        fused = rrf_fuse(weighted_pools) if rrf_used else _merge_candidates([tavily_leads])
        _record_diag(
            report,
            "ok",
            partial=bool(errors),
            fallback_used=fallback_used,
            official_hits=len(official_leads or ()),
            official_sources=official_sources,
            tavily_attempted=tavily_attempted,
            tavily_credits=tavily_credits,
            tavily_reason=tavily_reason,
            rrf_used=rrf_used,
        )
        return fused

    # 2. Preserve DDGS fallback when Tavily is disabled, fails, or returns weak/empty/incomplete candidates.
    remaining_ddgs = disc_deadline - time.monotonic()
    if remaining_ddgs >= 0.5:
        queries = [query]
        eff_hint = hint or expansion(query)
        if eff_hint and not words(eff_hint) <= words(query):
            queries.insert(0, f"{query} {eff_hint}")
        seen_queries = {" ".join(q.casefold().split()) for q in queries}
        initial_deadline = min(disc_deadline, time.monotonic() + INITIAL_SEARCH_TIMEOUT_SECONDS)

        pools, ddgs_errors, ddgs_empty = await _run_query_batch(queries, initial_deadline, report)
        for p in pools:
            weighted_pools.append((RRF_WEIGHTS["ddgs"], p))
        errors.extend(ddgs_errors)
        saw_empty = saw_empty or ddgs_empty
        leads_so_far = rrf_fuse(weighted_pools) if len(weighted_pools) > 1 else _merge_candidates(pools)

        # At most one compact complementary/relaxed fallback when initial discovery is weak/incomplete.
        remaining = disc_deadline - time.monotonic()
        all_cooled_down = report.attempted == 0 and report.cooldown_skips > 0 and not ddgs_empty and not pools
        if (
            not fallback_used
            and _is_weak_discovery(query, leads_so_far, hint=safe_hint)
            and remaining >= MIN_FALLBACK_SECONDS
            and not all_cooled_down
            and "overloaded" not in ddgs_errors
            and "rate_limited" not in ddgs_errors
        ):
            alt = _uncovered_clause_query(
                query,
                leads_so_far,
                hint=safe_hint,
                hint_used=bool(safe_hint and eff_hint and not words(eff_hint) <= words(query)),
            )
            if alt and " ".join(alt.casefold().split()) in seen_queries:
                alt = ""
            if not alt:
                alt = relaxed_query(query, seen_queries)
            if alt:
                fallback_used = True
                fb_pools, fb_errors, fb_empty = await _run_query_batch([alt], disc_deadline, report)
                for p in fb_pools:
                    weighted_pools.append((RRF_WEIGHTS["decomposition"], p))
                errors.extend(fb_errors)
                saw_empty = saw_empty or fb_empty

    rrf_used = len(weighted_pools) > 1
    leads = rrf_fuse(weighted_pools) if rrf_used else _merge_candidates([p for _, p in weighted_pools])
    partial = bool(errors or report.failed or report.cooldown_skips)
    if leads:
        _record_diag(
            report,
            "ok",
            partial=partial,
            fallback_used=fallback_used,
            official_hits=len(official_leads or ()),
            official_sources=official_sources,
            tavily_attempted=tavily_attempted,
            tavily_credits=tavily_credits,
            tavily_reason=tavily_reason,
            rrf_used=rrf_used,
        )
        return leads
    if saw_empty and not errors and not report.failed:
        _record_diag(
            report,
            "empty",
            partial=False,
            fallback_used=fallback_used,
            official_hits=len(official_leads or ()),
            official_sources=official_sources,
            tavily_attempted=tavily_attempted,
            tavily_credits=tavily_credits,
            tavily_reason=tavily_reason,
            rrf_used=False,
        )
        return []
    reason = _pick_error_reason(errors or report.errors)
    _record_diag(
        report,
        reason,
        partial=partial,
        fallback_used=fallback_used,
        official_hits=len(official_leads or ()),
        official_sources=official_sources,
        tavily_attempted=tavily_attempted,
        tavily_credits=tavily_credits,
        tavily_reason=tavily_reason,
        rrf_used=False,
    )
    raise _error_for_reason(reason)


def source_trust(url: URL, text: str, verified: bool) -> float:
    trust = 0.43 if url.scheme == "https" else 0.32
    if url.host.endswith((".gov", ".edu", ".gov.uk", ".ac.uk", ".int")):
        trust += 0.22
    if url.host.startswith(("docs.", "developer.", "support.", "devguide.", "investor.", "ir.")) or re.search(
        r"/(docs?|reference|manual|standards|regulations|research|support|edgar|rfc|versions?|release)/",
        url.path, re.I,
    ):
        trust += 0.14
    if re.search(r"affiliate|sponsored|earn a commission|advertorial|coupon", text, re.I):
        trust -= 0.26
    if verified:
        trust += 0.15
    return round(max(0.05, min(trust, 1.0)), 2)


def _is_link_hub(url: URL, title: str, page: Page | None = None, has_evidence: bool = False) -> bool:
    if not _LINK_HUB_PATH.search(url.path):
        return False
    if has_evidence:
        return False
    if page is not None and len(page.passages) > 8:
        return False
    return True


def _explicit_host_match(url: URL, query: str) -> bool:
    host = (url.host or "").lower().rstrip(".")
    for raw in _DOMAIN_TOKEN.findall(query):
        dom = raw.lower().rstrip(".")
        if host == dom or host.endswith("." + dom):
            return True
    return False


def _exact_host_match(url: URL, query: str) -> bool:
    host = (url.host or "").lower().rstrip(".")
    for raw in _DOMAIN_TOKEN.findall(query):
        dom = raw.lower().rstrip(".")
        if host == dom or host == f"www.{dom}":
            return True
    return False


def subject_phrases(query: str) -> list[str]:
    """Extract up to 4 distinct quoted or capitalized entity phrases from a query."""
    found: list[str] = []
    seen: set[str] = set()
    for m in re.finditer(r'["“]([^"”]{1,100})["”]', query):
        val = " ".join(m.group(1).casefold().split())
        if val and val not in seen:
            seen.add(val)
            found.append(val)
    for name in re.findall(r"\b[A-Z][\w-]*(?:\s+[A-Z][\w-]*)*", query):
        parts = [
            part for part in name.casefold().split()
            if part not in STOP and not YEAR.fullmatch(part) and not VERSION.fullmatch(part)
            and part not in _GENERIC_ANCHORS
        ]
        val = " ".join(parts)
        if val and val not in seen:
            seen.add(val)
            found.append(val)
        if len(found) >= 4:
            break
    return found


def subject_phrase(query: str) -> str:
    phrases = subject_phrases(query)
    if phrases:
        return phrases[0]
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
        phrases = subject_phrases(query)
        phrase = phrases[0] if phrases else subject_phrase(query)
        self.brand = re.sub(r"[\s-]+", "", phrase)
        self.brands = {re.sub(r"[\s-]+", "", p) for p in phrases} if phrases else ({self.brand} if self.brand else set())
        self.entity = re.compile(r"(?<!\w)" + re.escape(phrase) + r"(?!\w)", re.I) if phrase else None
        self.entities = [
            re.compile(r"(?<!\w)" + re.escape(p) + r"(?!\w)", re.I)
            for p in phrases
        ]

    def matched_entities(self, text: str) -> set[int]:
        if not self.entities:
            return set()
        return {i for i, pat in enumerate(self.entities) if pat.search(text)}

    def match(self, text: str) -> float:
        score = 0.0
        if self.entities:
            hits = len(self.matched_entities(text))
            if hits:
                score += 1.6 if hits == 1 else 1.6 + 0.85 * (hits - 1)
        elif self.entity and self.entity.search(text):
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
    reg = _registrable_label(url.host or "")
    norm = reg.replace("-", "")
    if len(norm) < 3 or reg in _GENERIC_HOST_LABELS or norm in _GENERIC_HOST_LABELS or reg in _GENERIC_ANCHORS:
        return False
    if topic.brands:
        safe_brands = {
            b for b in topic.brands
            if len(b) >= 3 and b not in _GENERIC_HOST_LABELS and b not in _GENERIC_ANCHORS
        }
        return norm in safe_brands
    safe_terms = {
        t for t in topic.terms
        if len(t) >= 3 and t not in _GENERIC_HOST_LABELS and t not in _GENERIC_ANCHORS
    }
    return reg in safe_terms


def priority(item: Candidate, topic: Topic, role: set[str], query: str = "") -> float:
    """First pass over every listing, including the path of sparse results."""
    url = URL(item.url)
    label = f"{item.title} {unquote(url.path).replace('_', ' ')} {url.host}"
    tokens = topic_words(label)
    summary = topic_words(item.summary)
    score = len(tokens & topic.terms) + 0.5 * len((summary - tokens) & topic.terms)
    score += min(3, len((tokens | summary) & role))
    score += 2 * source_trust(url, item.title + " " + item.summary, False)
    score += 1.2 * host_match(url, topic)
    if query:
        if _exact_host_match(url, query):
            score += 1.6
        elif _explicit_host_match(url, query):
            score += 0.6
    if _is_link_hub(url, item.title):
        score -= 1.2
    return score + topic.match(label)


def excerpt(passage: Passage, terms: set[str]) -> str:
    """Bound the explanation while preserving parent heading and compact table-column context."""
    text = passage.text
    if passage.columns is not None:
        table = " / ".join(filter(None, (passage.heading, passage.columns, text)))
        if passage.columns and len(table) <= 260:
            return "Table: " + table
        if passage.heading and len(passage.heading) + len(text) + 12 <= 260:
            return f"Table: {passage.heading} / {text}"
        if text and len(text) + 8 <= 260:
            return f"Table: {text}"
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
         today: date, max_age: int | None, *, role_discovery: bool = False,
         query: str = "") -> tuple[float, dict] | None:
    terms = topic.terms
    url = web_url(candidate.url)
    title = page.title if page and page.title else candidate.title
    if INSTRUCTION.search(title) or _has_injection(title):
        title = url.host
    stamp = (page.published if page else None) or candidate.published
    month = page.published_month if page else None
    if month and not page.published:
        # A candidate listing may refine the day only if it agrees with the
        # actual document month. Otherwise retain unknown exact date.
        if stamp and (stamp.year, stamp.month) != (month.year, month.month):
            stamp = None
    if page and page.resolved_release and _RELEASE_INTENT.search(query):
        _, released = page.resolved_release
        cutoff = _AS_OF.search(query)
        end = as_date(cutoff[1]) if cutoff else None
        if released > today or (max_age and (today - released).days > max_age):
            return None
        if end and (released > end or (stamp and stamp > end)):
            return None
    age_stamp = stamp or month
    age = (today - age_stamp).days if age_stamp else None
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
    page_has_role_evidence = False
    for passage in page.passages if page else ():
        text = passage.text
        if text.endswith("?"):
            continue
        tokens = topic_words(text)
        local = tokens | topic_words(passage.heading) | topic_words(passage.columns or "")
        matched = terms & local
        is_pointer = bool(_POINTER_STUB_RE.search(text))
        role_hits = 0 if is_pointer else len(role & local)
        numeric = bool(re.search(r"\d", text))
        non_year_num = _has_non_year_number(text)
        if not matched and not (role_hits and terms <= context):
            continue
        if len(tokens) < 3 and not (numeric or passage.columns or role_hits):
            continue
        covered.update(matched)
        if role_hits and (matched or terms <= context):
            page_has_role_evidence = True
        score = (len(matched) + 0.5 * len(terms & tokens)
                 + 0.75 * min(3, role_hits)
                 + 0.65 * non_year_num
                 + 0.15 * (numeric and not non_year_num)
                 + topic.match(passage.context)
                 - min(len(text), 228) / 1000)
        if score > best_score:
            best, best_score, best_terms = passage, score, local

    coverage = len(terms & (context | best_terms)) / len(terms)
    verified_hist = bool(page and page.resolved_release and _requested_release(query, page))
    min_cov = 0.10 if verified_hist else 0.25
    if coverage < min_cov:
        return None
    support = len(terms & best_terms) / len(terms)
    # Keep a decisive holding/rule sentence when the document's own title/URL already
    # establishes the citation/entity and the passage contributes >= 2 substantive terms.
    title_grounded_evidence = (
        best is not None
        and len(terms & context) / len(terms) >= 0.4
        and len((terms - context) & best_terms) >= 2
    )
    if support < 0.3 and not (role & best_terms or terms <= context | best_terms or title_grounded_evidence or verified_hist):
        best = None
        support = 0
    if not best and len(terms & context) / len(terms) < min_cov:
        return None

    replaced = bool(REPLACED.search(title)) or bool(page and page.replaced)
    trust = source_trust(url, title + " " + candidate.summary, bool(best))
    primary = host_match(url, topic)
    if primary:
        trust = min(1.0, round(trust + 0.2, 2))
    evidence = best.context if best else ""
    passage_role_hits = (
        len(role & best_terms)
        if (best and not _POINTER_STUB_RE.search(best.text))
        else 0
    )
    title_only_role_hits = len(role & (context - best_terms)) if role else 0
    num_bonus = 0.0
    if best:
        if _has_non_year_number(best.text):
            num_bonus = 0.9
        elif re.search(r"\d", best.text):
            num_bonus = 0.2
        if role and not passage_role_hits:
            num_bonus *= 0.25
    score = 3 * coverage + support + 2 * trust + 0.8 * bool(best)
    score += 0.85 * primary + 0.6 * len(covered) / len(terms)
    score += topic.match(label + " " + evidence)
    score += num_bonus
    # Reward verified page-passage role evidence much more strongly than bare title/URL tags.
    score += 1.0 * min(3, passage_role_hits) + 0.25 * min(2, title_only_role_hits)
    if role_discovery and passage_role_hits:
        score += 0.6
    if role and page and not page_has_role_evidence:
        score *= 0.85
    if query:
        if _exact_host_match(url, query):
            score += 1.0
        elif _explicit_host_match(url, query):
            score += 0.35
    if _is_link_hub(url, title, page, has_evidence=bool(best and _has_non_year_number(best.text))):
        score -= 1.2
    if age is not None:
        recency = 0.9 / (1 + age / 365)
        if not primary and trust < 0.7:
            recency *= 0.5
        score += recency

    flags = []
    if replaced:
        flags.append("Possibly superseded.")
    if page and page.truncated:
        flags.append("Preview only.")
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


_RELEASE_NUMBER = re.compile(r"(?<![\w.])v?(\d+\.\d+(?:\.\d+)?)(?!\w|\.\d|-(?:rc|alpha|beta|dev|pre))", re.I)
_RELEASE_INTENT = re.compile(r"\b(?:releases?|released|versions?)\b", re.I)
_PREVIEW = re.compile(r"\b(?:alpha|beta|rc|pre-?release|preview|release candidate)\d*\b", re.I)
_AS_OF = re.compile(r"\bas of\s+(\d{4}-\d\d-\d\d|[a-z]+ \d{1,2},? \d{4}|\d{1,2} [a-z]+ \d{4})\b", re.I)


def _mark_release(lead: Candidate, page: Page) -> None:
    """Called only for fetched official resolver results, never search listings."""
    url = URL(lead.url)
    is_release_path = bool(re.search(r"/releases?/", url.path, re.I)) or (
        (url.host or "").lower() == "nodejs.org" and "/blog/release/" in url.path.lower()
    )
    if (not lead.published or not page.final_url or url.scheme != "https"
            or source_key(URL(page.final_url)) != source_key(url)
            or not is_release_path
            or _PREVIEW.search(page.title) or _has_injection(page.title) or INSTRUCTION.search(page.title)):
        return
    numbers = _RELEASE_NUMBER.findall(page.title)
    if len(numbers) == 1 and numbers == _RELEASE_NUMBER.findall(lead.title):
        page.resolved_release = (numbers[0], lead.published)


def _requested_release(query: str, page: Page | None) -> bool:
    if not page or not page.resolved_release or not _RELEASE_INTENT.search(query):
        return False
    version, published = page.resolved_release
    if _PREVIEW.search(query) or published > datetime.now(timezone.utc).date():
        return False
    cutoff = _AS_OF.search(query)
    if cutoff:
        end = as_date(cutoff[1])
        if not end or published > end or (page.published and page.published > end):
            return False
    elif re.search(r"\b(?:as of|current|latest|newest|today|now)\b", query, re.I):
        return False
    if not (words(query) & words(page.title) - {"version", "release", "released"}
            - set(re.findall(r"\d+", page.title))):
        return False
    requested = set(_RELEASE_NUMBER.findall(query))
    if re.search(r"\b(?:initial|first|original)\b", query, re.I):
        if version.count(".") == 2 and not version.endswith(".0"):
            return False
        if version.endswith(".0") and version.rsplit(".", 1)[0] in requested:
            return True
    return version in requested if requested else bool(cutoff)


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
        historical_release = _requested_release(query, page)
        requested = requested or historical_release
        if not (history or requested) and (
            SUPERSEDED.search(hit["title"]) or (page and page.superseded)
        ):
            continue
        replaced = bool(REPLACED.search(hit["title"]) or (page and page.replaced))
        if version and page and not replaced:
            newest[series] = max(newest.get(series, ()), version)
        target = page.final_url if page and page.final_url else hit["url"]
        verified_body = bool(page and page.passages) and not any(m in hit["why"] for m in _UNVERIFIED_WHY)
        eligible.append((score, hit, requested, replaced, series, version, target, historical_release, verified_body))

    results = []
    comparative_cutoff = official._historical_two_series_cutoff(query, as_date)
    release_dates = {source_key(URL(p.final_url or h["url"])): p.resolved_release[1]
                     for _, h, p in ranked if p and p.resolved_release and _requested_release(query, p)}
    for score, hit, requested, replaced, series, version, target, historical_release, verified_body in eligible:
        older = version < newest.get(series, ())
        if older and not replaced:
            hit["why"] = "Older version. " + hit["why"]
        stale = (older or replaced) and not (history or requested)
        results.append(((not stale, historical_release, score), hit, target, verified_body))
    if comparative_cutoff:
        # For explicitly newest historical release pairs, verified publication dates
        # take precedence over incidental lexical-score differences.
        results.sort(key=lambda pair: (pair[0][0], pair[0][1],
                     release_dates.get(source_key(URL(pair[2])), date.min), pair[0][2]), reverse=True)
    else:
        results.sort(key=lambda pair: pair[0], reverse=True)
    unique = {}
    for pair in results:
        _, hit, target, _ = pair
        key = source_key(URL(target))
        if key not in unique:
            unique[key] = pair
    ordered = list(unique.values())
    # For multi-entity queries, prevent duplicate/secondary pages for one entity from
    # crowding a verified-body source for another requested entity out of top-3.
    if len(topic.entities) >= 2 and len(ordered) >= 4:
        selected = [ordered[0]]
        covered_ents = (
            set(topic.matched_entities(f"{ordered[0][1]['title']} {ordered[0][1]['why']}"))
            if ordered[0][3]
            else set()
        )
        top_score = ordered[0][0][2]
        remaining_items = ordered[1:]
        while len(selected) < 3 and remaining_items and len(covered_ents) < len(topic.entities):
            pick_idx = None
            for idx, item in enumerate(remaining_items):
                if item[0][0] != ordered[0][0][0] or item[0][2] < top_score * 0.55:
                    continue
                if not item[3]:
                    continue
                ents = topic.matched_entities(f"{item[1]['title']} {item[1]['why']}")
                if ents - covered_ents:
                    pick_idx = idx
                    covered_ents.update(ents)
                    break
            if pick_idx is None:
                break
            selected.append(remaining_items.pop(pick_idx))
        ordered = selected + remaining_items
    return [hit for _, hit, _, _ in ordered[:10]]


_ORIG_DOWNLOAD = download


async def fetch_page(
    session,
    candidate: Candidate,
    account,
    *,
    deadline: float | None = None,
    role_hint: str = "",
    clause_specs: list[tuple[str, set[str], set[str]]] | None = None,
) -> Page | None:
    try:
        remaining = None if deadline is None else max(0.5, deadline - time.monotonic())
        if download is _ORIG_DOWNLOAD:
            address, html, truncated = await _download_ex(
                session, candidate.url, account, timeout_seconds=remaining
            )
        else:
            if remaining is not None:
                async with asyncio.timeout(remaining):
                    address, html = await download(session, candidate.url, account)
            else:
                address, html = await download(session, candidate.url, account)
            truncated = False
        page = await asyncio.to_thread(read_page, html)
        page.final_url = address
        page.truncated = truncated
        if role_hint and account is None:
            page.role_links = await asyncio.to_thread(_extract_role_links, html, address, role_hint)
        if clause_specs and account is None:
            page.clause_links = await asyncio.to_thread(_extract_clause_links, html, address, clause_specs, limit=2)
        return page
    except (_AccessDeniedError, aiohttp.ClientError, OSError, ValueError, LookupError):
        return None


def rerank(query, topic, role, max_age, role_discovery, leads, pages):
    today = datetime.now(timezone.utc).date()
    ranked = []
    for candidate, page in zip(leads, pages):
        result = rank(candidate, page, topic, role, today, max_age,
                      role_discovery=role_discovery, query=query)
        if result:
            ranked.append((*result, page))
    return {"results": order_results(query, topic, ranked)}


async def _catalog_page(session, lead, deadline):
    try:
        url, html, truncated = await _download_ex(
            session, lead.url, timeout_seconds=max(.1, deadline - time.monotonic()), no_redirect=True)
        page = await asyncio.to_thread(read_page, html, lead.title)
        page.final_url, page.truncated = url, truncated
        return page
    except (aiohttp.ClientError, _AccessDeniedError, OSError, LookupError, ValueError):
        return None


_UNVERIFIED_WHY = (
    "Title or URL match only.",
    "Listing only, page unverified.",
    "Check source for evidence.",
    "Possibly superseded.",
)
_MULTI_DOC_CUE = re.compile(
    r"\b(?:compare|comparison|versus|vs\.?|differences?\s+between|contrast|between\b.{1,80}\band)\b",
    re.I,
)
_CLAUSE_SPLIT = re.compile(r"\b(?:and|vs\.?|versus)\b|,", re.I)
_ANCHOR_ENTITY = re.compile(r"\b([A-Z][A-Za-z0-9]*(?:\.[A-Za-z0-9]+)*|[a-z][a-z0-9]*\.[a-z]{2,4})\b")
_GENERIC_ANCHORS = frozenset({
    "compare", "comparison", "versus", "vs", "difference", "differences", "between",
    "contrast", "both", "what", "how", "when", "where", "which", "who", "why",
    "does", "do", "is", "are", "was", "were", "can", "will", "should", "would",
    "list", "show", "find", "give", "get", "check", "explain", "describe", "tell",
    "according", "per", "using", "via", "about", "latest", "current", "recent",
    "official", "annual", "quarterly", "monthly", "daily", "report", "reports",
    "release", "releases", "notes", "guide", "docs", "documentation", "manual",
    "table", "section", "sec", "chapter", "appendix", "part", "item", "form",
    "total", "net", "gross", "free", "operating", "income", "assets", "debt",
    "cash", "flow", "revenue", "profit", "earnings", "balance", "sheet", "sheets",
    "status", "version", "versions", "history", "policy", "rules", "rule", "limits",
    "limit", "window", "size", "sizes", "timeout", "delay", "retry", "date", "dates",
    "schedule", "overview", "summary", "details", "spec", "specification",
    "specifications", "inc", "corp", "ltd", "plc", "llc", "group", "holdings",
    "company", "co", "the", "and", "for", "from", "with", "rfc", "pep", "sec",
    "edgar", "http", "https", "tls", "ssl", "tcp", "udp", "api", "cli", "sdk",
    "lts", "eur", "usd", "gbp", "json", "html", "xml", "pdf", "csv", "sql",
    "url", "uri", "cpu", "ram", "gpu", "css", "dom", "faq", "utc", "gmt",
    "pst", "est", "ist", "fy", "q1", "q2", "q3", "q4", "new", "old", "end",
    "life", "eol", "python",
})


def _catalog_verified(name, page, hit):
    if not page or page.replaced or page.superseded or not hit:
        return False
    if any(t in hit["why"] for t in _UNVERIFIED_WHY):
        return False
    return page.catalog_symbol == name


def _query_github_repos(query: str) -> list[tuple[str, str]]:
    repos: list[tuple[str, str]] = []
    for m in official._GH_URL_RE.finditer(query):
        owner, repo = m.group(1), m.group(2).removesuffix(".git")
        pair = (owner, repo)
        if owner and repo and pair not in repos:
            repos.append(pair)
    if official._GH_RELEASE_CUE_RE.search(query):
        for m in official._GH_SLASH_RE.finditer(query):
            owner, repo = m.group(1), m.group(2).removesuffix(".git")
            if "." in owner or "." in repo:
                continue
            if owner.casefold() in official._NON_REPO_TOKENS or repo.casefold() in official._NON_REPO_TOKENS:
                continue
            if owner.isdigit() or repo.isdigit():
                continue
            pair = (owner, repo)
            if pair not in repos:
                repos.append(pair)
    return repos


def _official_covers_request(
    query: str,
    verified_pairs: list[tuple[Candidate, Page]],
    topic: Topic,
    role: set[str],
    hint: str,
) -> bool:
    """Return True only when verified official pages cover every requested artifact/entity."""
    if not verified_pairs:
        return False

    # If a role hint applies, require at least one verified page with query+role evidence.
    if hint and role:
        if not any(
            (topic.terms & topic_words(p.context)) and (role & topic_words(p.context))
            for _, page in verified_pairs
            for p in page.passages
        ):
            return False

    if official._TWO_SERIES_RE.search(query) and official._AS_OF_DATE_RE.search(query):
        resolved = {p.resolved_release[0] for _, p in verified_pairs if p.resolved_release}
        if len(resolved) < 2:
            return False

    # An older release can mention its successor in its warning. Such a
    # reference never supplies the second document in a release comparison.
    if _MULTI_DOC_CUE.search(query) and any(_requested_release(query, p) for _, p in verified_pairs):
        targets = set(_RELEASE_NUMBER.findall(query))
        resolved = {p.resolved_release[0] for _, p in verified_pairs if p.resolved_release}
        if len(targets) > 1 and not targets <= resolved:
            return False

    # Explicit artifact IDs must be matched by the retrieved page's own URL or title,
    # never merely mentioned inside another document's body text.
    labels = " ".join(f"{lead.url} {lead.title} {page.title}" for lead, page in verified_pairs)
    labels_cf = labels.casefold()
    hosts = [(URL(page.final_url or lead.url).host or "").lower().rstrip(".")
             for lead, page in verified_pairs]

    for raw in dict.fromkeys(official._RFC_RE.findall(query)):
        if not re.search(rf"\brfc[\s-]?0*{int(raw)}\b", labels, re.I):
            return False
    for raw in dict.fromkeys(official._PEP_RE.findall(query)):
        if not re.search(rf"\bpep[\s-]?0*{int(raw)}\b", labels, re.I):
            return False
    if official._PYTHON_RE.search(query):
        for pv in dict.fromkeys(re.findall(r"\b(3\.\d{1,2}\.\d{1,2})\b", query)):
            slug = pv.replace(".", "")
            if not re.search(rf"(?<!\d){re.escape(pv)}(?!\d)|python-{slug}(?!\d)", labels, re.I):
                return False
    for owner, repo in _query_github_repos(query):
        if f"{owner}/{repo}".casefold() not in labels_cf:
            return False
    for raw_dom in dict.fromkeys(_DOMAIN_TOKEN.findall(query)):
        dom = raw_dom.lower().rstrip(".")
        if not any(h == dom or h.endswith("." + dom) for h in hosts):
            # Allow product-ecosystem dotted names like "Node.js" (not a real TLD host).
            if dom.rsplit(".", 1)[-1] in {"com", "org", "net", "gov", "edu", "io", "dev", "uk", "int", "ai"}:
                return False

    # For explicit comparison / conjunction clauses, verify any named entity/product anchor
    # appears in the verified official pages (URL, title, or visible passages).
    if _MULTI_DOC_CUE.search(query) or re.search(r"\b(?:and|vs\.?|versus)\b", query, re.I):
        all_text = " ".join(
            [labels] + [p.context for _, page in verified_pairs for p in page.passages]
        ).casefold()
        for clause in _CLAUSE_SPLIT.split(query):
            cleaned_clause = re.sub(r"^\s*(?:compare|comparison|contrast|between|differences?\s+between)\b", " ", clause, flags=re.I)
            for match in _ANCHOR_ENTITY.finditer(cleaned_clause):
                token = match.group(1)
                low = token.casefold()
                head = low.split(".", 1)[0]
                if head in _GENERIC_ANCHORS or head in STOP or YEAR.fullmatch(head):
                    continue
                if "." not in low and len(low) < 3:
                    continue
                # Skip plain lowercase words; only check capitalized entities or dotted names.
                if token[:1].islower() and "." not in token:
                    continue
                if not re.search(rf"(?<!\w){re.escape(low)}(?!\w)", all_text):
                    if not (head != low and re.search(rf"(?<!\w){re.escape(head)}(?!\w)", all_text)):
                        return False
            for ver in release_numbers(cleaned_clause):
                ver_text = ".".join(map(str, ver))
                if not re.search(rf"(?<!\d){re.escape(ver_text)}(?!\d)", all_text):
                    return False

    return True


def _catalog_local_results(query, role, max_age, catalog, leads, pages):
    if len(catalog) != 2:
        return []
    names = tuple(catalog.values())
    # Exactly two explicitly named clauses, no inferred pronouns or topics.
    cuts = [m for m in re.finditer(r"\s+(?:and|versus|vs\.?)\s+|;\s*", query, re.I)
            if any(n in query[:m.start()] for n in names) and any(n in query[m.end():] for n in names)]
    if len(cuts) != 1:
        return []
    cut = cuts[0]
    clauses = [query[:cut.start()].strip(), query[cut.end():].strip()]
    matched = {}
    for clause in clauses:
        in_clause = [n for n in names if re.search(r"(?<![\w.])"+re.escape(n)+r"(?![\w.])", clause)]
        if len(in_clause) != 1 or in_clause[0] in matched:
            return []
        matched[in_clause[0]] = clause
    all_hits = []
    for lead, page in zip(leads, pages):
        name = catalog[lead.url]
        if not page or page.catalog_symbol != name or not page.catalog_passages:
            return []
        clause = matched[name]
        topic = Topic(clause)
        body_terms = topic.terms - topic_words(name) - {"compare", "difference", "versus", "default"}
        meaningful = {t for t in body_terms if len(t) >= 4 and not re.search(r"\d",t)}
        if not meaningful:
            return []
        # Use the verified signature's own definition, retaining original stamp,
        # canonical URL and supersession flags. The same safety gate still applies.
        scoped = replace(page, passages=page.catalog_passages)
        item = rank(lead, scoped, topic, role, datetime.now(timezone.utc).date(), max_age, query=clause)
        if not item:
            return []
        eligible = order_results(clause, topic, [(*item, scoped)])
        if not eligible or not _catalog_verified(name, scoped, eligible[0]):
            return []
        if not meaningful & topic_words(eligible[0]["why"]):
            return []
        all_hits.append(eligible[0])
    return all_hits if len(all_hits)==2 else []


async def find(request: dict) -> dict:
    deadline = time.monotonic() + FIND_TOTAL_BUDGET_SECONDS
    query = request["query"].strip()
    topic = Topic(query)
    if not topic.terms:
        diagnostics.search_outcome(reason="empty")
        return {"results": []}
    role, hint = interests(request["role"])
    max_age = (request["freshness"] or {}).get("max_age_days")
    source = request.get("source")
    account = request.get("account") if source else None
    connector = aiohttp.TCPConnector(ssl=_ssl_context(), socket_factory=public_socket, limit=10)
    async with aiohttp.ClientSession(connector=connector, cookie_jar=aiohttp.DummyCookieJar()) as session:
        site = None
        prefetched: dict[URL, Page | None] = {}
        if source:
            try:
                address = search_address(source["search_url"], query)
                site = web_url(address).origin()
                fetch_budget = max(0.5, deadline - time.monotonic() - 2.0)
                if download is _ORIG_DOWNLOAD:
                    base, body, _ = await _download_ex(session, address, account, timeout_seconds=fetch_budget)
                else:
                    async with asyncio.timeout(fetch_budget):
                        base, body = await download(session, address, account)
                rows = await asyncio.to_thread(discovery_rows, base, body)
                leads = candidates(rows, base, supplied_index=True)
            except _AccessDeniedError as exc:
                diagnostics.search_outcome(reason="access_denied")
                raise SearchError("blocked", str(exc), reason="access_denied") from exc
            except TimeoutError as exc:
                diagnostics.search_outcome(reason="timeout")
                raise SearchError("blocked", "Supplied search source timed out.", reason="timeout") from exc
            except (aiohttp.ClientError, OSError, ValueError, LookupError) as exc:
                diagnostics.search_outcome(reason="transport_error")
                raise SearchError("blocked", "Could not read the supplied search source.", reason="transport_error") from exc
        else:
            off_leads: list[Candidate] = []
            off_used: list[str] = []
            off_deadline = min(deadline - 5.0, time.monotonic() + 4.5)
            names = () if "account" in request or "source" in request else api_catalog.symbols(query)
            catalog = await api_catalog.lookup(session, names, off_deadline, _search_user_agent())
            if catalog:
                off_leads = [Candidate(u, n) for u, n in catalog.items()]
                off_used = ["sphinx"]
            elif off_deadline > time.monotonic() + 0.5:
                off_leads, off_used = await official.resolve(
                    session,
                    query,
                    deadline=off_deadline,
                    user_agent=_search_user_agent(),
                    as_date_fn=as_date,
                    candidate_cls=Candidate,
                )
            # Verify official candidates first; do NOT stop early if they lack substantive evidence.
            official_sufficient = False
            if off_leads:
                off_leads = _merge_candidates([off_leads])
                off_fetch_deadline = max(time.monotonic() + 0.5, min(deadline - 4.0, time.monotonic() + 4.0))
                off_pages = await asyncio.gather(*(
                    _catalog_page(session, lead, off_fetch_deadline) if catalog else
                    fetch_page(session, lead, None, deadline=off_fetch_deadline)
                    for lead in off_leads
                ))
                if not catalog:
                    for lead, page in zip(off_leads, off_pages):
                        if page:
                            _mark_release(lead, page)
                eligible = rerank(query, topic, role, max_age, False, off_leads, off_pages)
                hits = {source_key(URL(hit["url"])): hit for hit in eligible["results"]}
                verified_pairs: list[tuple[Candidate, Page]] = []
                for lead, page in zip(off_leads, off_pages):
                    prefetched[source_key(URL(lead.url))] = page
                    hit = hits.get(source_key(URL(lead.url)))
                    if hit is None and page and page.final_url:
                        hit = hits.get(source_key(URL(page.final_url)))
                    if not page or not hit:
                        continue
                    why = hit["why"]
                    if _requested_release(query, page):
                        # Keep the warning on the wire. Only the stale notice is
                        # expected for this historical document, never other flags.
                        why = why.removeprefix("Possibly superseded. ")
                    elif page.superseded or page.replaced:
                        continue
                    if any(marker in why for marker in _UNVERIFIED_WHY):
                        continue
                    verified_pairs.append((lead, page))
                if catalog:
                    cat_hits = {hit["url"]: hit for hit in eligible["results"]}
                    verified_leads = [lead for lead, page in zip(off_leads, off_pages)
                                      if _catalog_verified(catalog[lead.url], page, cat_hits.get(lead.url))]
                    if len(verified_leads) != len(catalog):
                        recovered = _catalog_local_results(query, role, max_age, catalog, off_leads, off_pages)
                        if recovered:
                            diagnostics.search_outcome(reason="ok", official_hits=2, official_sources=1)
                            diagnostics.retrieval(len(off_leads), len(off_leads), sum(p is not None for p in off_pages))
                            return {"results": recovered}
                    off_leads = verified_leads
                    official_sufficient = len(off_leads) == len(catalog)
                elif len(names) == 2:
                    official_sufficient = False
                else:
                    official_sufficient = _official_covers_request(
                        query, verified_pairs, topic, role, hint
                    )
                if official_sufficient:
                    leads = off_leads
                    diagnostics.search_outcome(
                        reason="ok",
                        official_hits=len(leads),
                        official_sources=len(off_used),
                    )
            if not official_sufficient:
                disc_deadline = min(deadline - 4.5, time.monotonic() + DISCOVERY_BUDGET_SECONDS)
                if disc_deadline <= time.monotonic() + 0.5:
                    disc_deadline = max(time.monotonic() + 1.0, deadline - 1.5)
                try:
                    sig_params = inspect.signature(discover_public).parameters
                    extra_kw: dict = {}
                    if "session" in sig_params:
                        extra_kw["session"] = session
                    if "official_leads" in sig_params:
                        extra_kw["official_leads"] = off_leads
                    if "official_sources" in sig_params:
                        extra_kw["official_sources"] = len(off_used)
                    if "allow_tavily" in sig_params and ("source" in request or "account" in request):
                        extra_kw["allow_tavily"] = False
                    if ("prefer_advanced" in sig_params and tavily.advanced_enabled()
                            and "source" not in request and "account" not in request):
                        extra_kw["prefer_advanced"] = True
                    leads = await discover_public(
                        query,
                        hint,
                        deadline=disc_deadline,
                        **extra_kw,
                    )
                except SearchError:
                    # Keep unverified official leads only if discovery failed and we still have canonical URLs.
                    if off_leads:
                        leads = off_leads
                    else:
                        raise

        leads.sort(key=lambda item: priority(item, topic, role, query), reverse=True)
        candidate_count = len(leads)
        clauses = _extract_coverage_clauses(query)
        if len(clauses) >= 2 and len(leads) > 14:
            # Reserve up to 3 top candidates per uncovered clause before truncating to 14 fetches.
            kept: list[Candidate] = []
            seen_keys: set[URL] = set()
            for clause_q, clause_terms in clauses:
                hits_c = 0
                for lead in leads:
                    k = source_key(URL(lead.url))
                    if k in seen_keys:
                        continue
                    if _lead_matches_clause(lead, clause_q, clause_terms):
                        seen_keys.add(k)
                        kept.append(lead)
                        hits_c += 1
                        if hits_c >= 3 or len(kept) >= 14:
                            break
            for lead in leads:
                if len(kept) >= 14:
                    break
                k = source_key(URL(lead.url))
                if k not in seen_keys:
                    seen_keys.add(k)
                    kept.append(lead)
            leads = kept
        else:
            leads = leads[:14]
        page_deadline = max(time.monotonic() + 0.5, deadline - 1.5)
        to_fetch = []
        fetch_indices = []
        pages: list[Page | None] = [None] * len(leads)
        for idx, lead in enumerate(leads):
            key = source_key(URL(lead.url))
            if key in prefetched:
                pages[idx] = prefetched[key]
            else:
                fetch_indices.append(idx)
                to_fetch.append(lead)
        safe_role_hint = (
            _safe_public_hint(hint)
            if ("source" not in request and "account" not in request and not tavily.query_looks_private(query))
            else ""
        )
        clause_specs = (
            _comparison_clause_specs(query)
            if ("source" not in request and "account" not in request and not tavily.query_looks_private(query))
            else []
        )
        if to_fetch:
            fetched = await asyncio.gather(*(
                fetch_page(
                    session,
                    lead,
                    account if URL(lead.url).origin() == site else None,
                    deadline=page_deadline,
                    role_hint=safe_role_hint if (not source and "account" not in request and host_match(URL(lead.url), topic)) else "",
                    clause_specs=clause_specs if URL(lead.url).scheme == "https" else None,
                )
                for lead in to_fetch
            ))
            for idx, page in zip(fetch_indices, fetched):
                pages[idx] = page

        # Bounded complementary canonical-link discovery for uncovered explicit comparison clauses
        # (max 2 additional same-registrable-domain HTTPS links, max 14 total fetches, public only).
        if (
            clause_specs
            and "source" not in request
            and "account" not in request
            and not tavily.query_looks_private(query)
            and len(leads) < 14
            and (deadline - time.monotonic()) >= 1.5
        ):
            uncovered = [
                idx for idx, (_, _, uniq) in enumerate(clause_specs)
                if not any(_page_covers_clause_title(l, p, uniq) for l, p in zip(leads, pages) if p is not None)
            ]
            if uncovered:
                fetched_keys = {source_key(URL(l.url)) for l in leads}
                for p in pages:
                    if p and p.final_url:
                        fetched_keys.add(source_key(URL(p.final_url)))
                slots = min(2, 14 - len(leads))
                follow_pairs: list[tuple[URL, Candidate]] = []
                used_clauses: set[int] = set()
                for l, p in zip(leads, pages):
                    if not p or not p.clause_links or not p.final_url:
                        continue
                    try:
                        parent_url = web_url(p.final_url)
                    except (ValueError, UnicodeError):
                        continue
                    if parent_url.scheme != "https":
                        continue
                    for ci in uncovered:
                        if ci in used_clauses or ci not in p.clause_links:
                            continue
                        cand = p.clause_links[ci]
                        try:
                            cu = web_url(cand.url)
                        except (ValueError, UnicodeError):
                            continue
                        ck = source_key(cu)
                        if ck in fetched_keys or not _same_registrable_domain(parent_url, cu):
                            continue
                        fetched_keys.add(ck)
                        used_clauses.add(ci)
                        follow_pairs.append((parent_url, cand))
                        if len(follow_pairs) >= slots:
                            break
                    if len(follow_pairs) >= slots:
                        break
                if follow_pairs:
                    follow_deadline = max(time.monotonic() + 0.5, deadline - 1.5)
                    follow_pages = await asyncio.gather(*(
                        fetch_page(session, cand, None, deadline=follow_deadline)
                        for _, cand in follow_pairs
                    ))
                    for (parent_url, cand), fp in zip(follow_pairs, follow_pages):
                        if not fp or not fp.final_url:
                            continue
                        try:
                            fu = web_url(fp.final_url)
                        except (ValueError, UnicodeError):
                            continue
                        if fu.scheme != "https" or not _same_registrable_domain(parent_url, fu):
                            continue
                        leads.append(cand)
                        pages.append(fp)
                        candidate_count += 1

        # Bounded follow-verified-official-links lens (<=2 same-registrable-domain HTTPS links,
        # public generic role queries only, strictly inside existing deadline and 14-fetch cap).
        if (
            safe_role_hint
            and not clause_specs
            and "source" not in request
            and "account" not in request
            and not tavily.query_looks_private(query)
            and (deadline - time.monotonic()) >= 1.5
        ):
            fetched_keys = {source_key(URL(l.url)) for l in leads}
            for p in pages:
                if p and p.final_url:
                    fetched_keys.add(source_key(URL(p.final_url)))
            has_role_ev = any(
                p is not None
                and _page_has_substantive_role_evidence(p, role, topic)
                and host_match(URL(p.final_url or l.url), topic)
                for l, p in zip(leads, pages)
            )
            if not has_role_ev:
                follow_pairs: list[tuple[URL, Candidate]] = []
                follow_budget = max(0, min(2, 14 - len(leads)))
                for l, p in zip(leads, pages):
                    if not p or not p.role_links or not p.final_url:
                        continue
                    try:
                        parent_url = web_url(p.final_url)
                        lead_url = web_url(l.url)
                    except (ValueError, UnicodeError):
                        continue
                    if not (host_match(lead_url, topic) and _same_registrable_domain(lead_url, parent_url)):
                        continue
                    for cand in p.role_links:
                        if len(follow_pairs) >= follow_budget:
                            break
                        try:
                            cu = web_url(cand.url)
                        except (ValueError, UnicodeError):
                            continue
                        ck = source_key(cu)
                        if ck in fetched_keys or not _same_registrable_domain(parent_url, cu):
                            continue
                        fetched_keys.add(ck)
                        follow_pairs.append((parent_url, cand))
                        if len(follow_pairs) >= follow_budget:
                            break
                    if len(follow_pairs) >= follow_budget:
                        break
                if follow_pairs:
                    follow_deadline = max(time.monotonic() + 0.5, deadline - 1.5)
                    follow_pages = await asyncio.gather(*(
                        fetch_page(session, cand, None, deadline=follow_deadline)
                        for _, cand in follow_pairs
                    ))
                    for (parent_url, cand), fp in zip(follow_pairs, follow_pages):
                        if not fp or not fp.final_url:
                            continue
                        try:
                            fu = web_url(fp.final_url)
                        except (ValueError, UnicodeError):
                            continue
                        # Discard if redirected off the verified first-party registrable domain or downgraded to HTTP.
                        if fu.scheme != "https" or not _same_registrable_domain(parent_url, fu):
                            continue
                        leads.append(cand)
                        pages.append(fp)
                        candidate_count += 1

    diagnostics.retrieval(candidate_count, len(leads), sum(page is not None for page in pages))
    # Keep the event loop responsive to the server deadline on long documents.
    return await asyncio.to_thread(rerank, query, topic, role, max_age,
                                   not source and bool(hint), leads, pages)
