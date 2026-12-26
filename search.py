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
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from functools import lru_cache
from itertools import zip_longest
from urllib.parse import quote, unquote, urljoin

import aiohttp
import diagnostics
import official
import tavily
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
        "User-Agent": _search_user_agent(),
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


def page_date(soup) -> date | None:
    for selector in ('meta[property="article:modified_time"]', '[itemprop="dateModified"]',
                     'meta[property="article:published_time"]', '[itemprop="datePublished"]',
                     'meta[name="date"]', 'meta[name="pubdate"]',
                     'meta[name="DC.date.issued"]', 'meta[name="dcterms.date"]'):
        tag = soup.select_one(selector)
        if tag:
            stamp = as_date(tag.get("content") or tag.get("datetime") or tag.get_text())
            if stamp:
                return stamp
    label = re.search(
        r"\b(?:last updated|updated|published|revised|last modified|released on|posted on)(?: on)?\s*:?\s*"
        r"(\d{4}-\d\d-\d\d|[A-Za-z]{3,9} \d{1,2},? \d{4}|\d{1,2} [A-Za-z]{3,9} \d{4})",
        soup.get_text(" ", strip=True)[:5000], re.I,
    )
    if label:
        stamp = as_date(label[1])
        if stamp:
            return stamp
    for selector in ("time[datetime]", "time"):
        for tag in soup.select(selector):
            if _looks_like_future_non_pub_date(tag):
                continue
            stamp = as_date(tag.get("content") or tag.get("datetime") or tag.get_text())
            if stamp:
                return stamp
    return None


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
        if overlap >= min(2, len(terms)):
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


def _is_weak_discovery(query: str, leads: list[Candidate]) -> bool:
    if len(leads) < 2:
        return True
    terms = topic_words(query)
    if not terms:
        return False
    best_overlap = max(
        (len(terms & topic_words(f"{c.title} {c.summary} {URL(c.url).host} {URL(c.url).path}")) for c in leads),
        default=0,
    )
    return best_overlap < min(2, len(terms))


MAX_FOLLOWUP_SEARCHES = 2
MAX_ASPECTS = 4

_DOC_ID_RE = re.compile(
    r"\b(?:rfc[\s-]?\d{3,5}|pep[\s-]?\d{1,4}|(?:form\s+)?(?:10-[kq](?:/a)?|8-k|20-f|40-f|def\s*14a|s-1)|"
    r"iso[\s-]?\d{3,6}|cve-\d{4}-\d{4,7}|fips[\s-]?\d{2,4}|nist\s+sp\s+\d+-\d+)\b",
    re.I,
)
_CLAUSE_SPLIT_RE = re.compile(
    r"\s*(?:;|\bversus\b|\bvs\.?\b|\bcompared\s+(?:to|with)\b|\bfollow(?:ed)?\s+by\b|\bthen\b|\bwhereas\b|\bwhile\b|,\s+and\s+|\band\b)\s*",
    re.I,
)
_GENERIC_ENTITY_HEADS = frozenset({
    "compare", "contrast", "what", "which", "when", "where", "who", "how", "why",
    "from", "per", "give", "list", "show", "find", "explain", "according", "does",
    "tell", "return", "both", "each", "between", "under", "using", "latest", "current",
    "first", "second", "third", "official", "section", "part", "chapter", "form",
    "table", "page", "report", "document", "total", "property", "status", "release",
    "releases", "version", "versions", "policy", "guide", "manual", "reference",
    "specification", "standard", "standards", "overview", "summary", "role",
    "rfc", "pep", "iso", "cve", "fips", "nist", "http", "https", "api", "sdk",
    "and", "the", "for", "with", "into", "over", "after", "before", "about",
})
_DERIVATIVE_PATH_RE = re.compile(
    r"/(?:blog|blogs|news|press|articles?|posts?|tutorials?|wiki|questions?|forum|"
    r"discuss|summary|summaries|cheat-?sheets?|explainers?|recap|roundup|explained)/",
    re.I,
)
_DERIVATIVE_TITLE_RE = re.compile(
    r"\b(?:summary|cheat\s*sheet|explained|tl;?dr|overview\s+of|beginners?\s+guide|"
    r"facts\s+and\s+case\s+summary|roundup|tutorial)\b",
    re.I,
)
_TERTIARY_HOSTS = frozenset({
    "stackoverflow.com", "stackexchange.com", "reddit.com", "quora.com",
    "medium.com", "dev.to", "geeksforgeeks.org", "w3schools.com",
    "wikipedia.org", "investopedia.com", "tutorialspoint.com",
})
_PRIMARY_PATH_RE = re.compile(
    r"/(?:rfc|standards?|specs?|specifications?|regulations?|research|edgar|archives|"
    r"supremecourt/text|statutes?|versions?|releases?|changelog|pep-\d+|manual|"
    r"reference|docs?|tr)/",
    re.I,
)


@dataclass
class Aspect:
    label: str
    query_text: str
    terms: set[str]
    doc_ids: set[str]
    kind: str  # "doc_id" | "entity" | "clause"


def _norm_doc_id(raw: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", raw.casefold())


def _extract_doc_ids(text: str) -> set[str]:
    return {_norm_doc_id(m) for m in _DOC_ID_RE.findall(text)}


def _extract_entities(query: str) -> list[str]:
    """Extract all distinct capitalized multi-word or distinctive entity phrases from query."""
    found: list[str] = []
    seen: set[str] = set()
    for match in re.finditer(r"\b[A-Z][\w-]*(?:\s+[A-Z][\w-]*)*", query):
        parts = [
            p for p in match.group(0).split()
            if p.casefold() not in STOP
            and not YEAR.fullmatch(p)
            and not VERSION.fullmatch(p)
        ]
        while parts and parts[0].casefold() in _GENERIC_ENTITY_HEADS:
            parts.pop(0)
        if not parts:
            continue
        phrase = " ".join(parts)
        norm = phrase.casefold()
        if len(norm) < 3 or norm in seen or _DOC_ID_RE.fullmatch(phrase):
            continue
        seen.add(norm)
        found.append(phrase)
    return found


def extract_aspects(query: str) -> list[Aspect]:
    """Extract explicit document identifiers, entities, and independent query clauses (max 4)."""
    aspects: list[Aspect] = []
    seen_terms: list[set[str]] = []

    def _add(label: str, query_text: str, terms: set[str], doc_ids: set[str], kind: str) -> None:
        if not terms and not doc_ids:
            return
        for prev in seen_terms:
            if prev == terms or (terms and len(terms - prev) == 0 and len(prev) <= len(terms) + 1):
                return
        seen_terms.append(set(terms))
        aspects.append(Aspect(label[:80], query_text[:120], terms, doc_ids, kind))

    # 1. Explicit document identifiers (RFC, PEP, SEC Form, ISO, CVE, FIPS, NIST SP).
    raw_doc_ids = _DOC_ID_RE.findall(query)
    if len(raw_doc_ids) >= 2:
        for raw_id in raw_doc_ids[:MAX_ASPECTS]:
            nid = _norm_doc_id(raw_id)
            _add(raw_id, raw_id, topic_words(raw_id), {nid}, "doc_id")
        if len(aspects) >= 2:
            return aspects[:MAX_ASPECTS]
        aspects.clear()
        seen_terms.clear()

    # 2. Explicit GitHub owner/repo pairs when multiple are named.
    gh_pairs = official._extract_github_repos(query, limit=2)
    if len(gh_pairs) >= 2:
        for owner, repo in gh_pairs:
            label = f"{owner}/{repo}"
            _add(label, f"{label} release", topic_words(label), set(), "entity")
        if len(aspects) >= 2:
            return aspects[:MAX_ASPECTS]

    # 3. Independent clauses (comparisons, multi-hop chains, paired questions).
    clauses = [c.strip(" ,;?.") for c in _CLAUSE_SPLIT_RE.split(query) if c.strip(" ,;?.")]
    if len(clauses) >= 2:
        clause_aspects: list[tuple[str, set[str], set[str]]] = []
        for cl in clauses:
            t = topic_words(cl) - _GENERIC_ENTITY_HEADS
            dids = _extract_doc_ids(cl)
            for owner, repo in official._extract_github_repos(cl, limit=2):
                dids.add(_norm_doc_id(f"{owner}/{repo}"))
            if len(t) >= 2 or dids:
                clause_aspects.append((cl, topic_words(cl), dids))
        if len(clause_aspects) >= 2:
            for cl, t, dids in clause_aspects[:MAX_ASPECTS]:
                _add(cl, cl, t, dids, "clause")
            if len(aspects) >= 2:
                return aspects[:MAX_ASPECTS]

    # 4. Multiple distinct capitalized entities (skip when a single RFC/PEP doc's section title capitalizes words).
    if len(raw_doc_ids) == 1 and re.match(r"^(?:rfc|pep|iso|cve|fips|nist)", raw_doc_ids[0], re.I):
        return []
    entities = _extract_entities(query)
    if len(entities) >= 2:
        ent_terms = set().union(*(topic_words(e) for e in entities))
        shared = [w for w in re.findall(r"[A-Za-z0-9-]+", query) if topic_words(w) and not (topic_words(w) <= ent_terms)]
        shared_tail = " ".join(shared[:3])
        for ent in entities[:MAX_ASPECTS]:
            qtext = f"{ent} {shared_tail}".strip() if shared_tail else ent
            _add(ent, qtext, topic_words(ent), set(), "entity")

    return aspects[:MAX_ASPECTS]


def _host_is_tertiary(host: str) -> bool:
    h = (host or "").lower().rstrip(".")
    return any(h == th or h.endswith("." + th) for th in _TERTIARY_HOSTS)


def _is_derivative_summary(url: URL, title: str, text: str = "") -> bool:
    if _host_is_tertiary(url.host or ""):
        return True
    if _DERIVATIVE_PATH_RE.search(url.path or ""):
        return True
    if _DERIVATIVE_TITLE_RE.search(title or ""):
        return True
    return False


def _is_primary_authority(url: URL, *, primary_host: bool, trust: float) -> bool:
    host = (url.host or "").lower().rstrip(".")
    if primary_host:
        return True
    if host.endswith((".gov", ".edu", ".gov.uk", ".ac.uk", ".int")):
        return True
    if host.startswith(("docs.", "developer.", "support.", "devguide.", "investor.", "ir.", "peps.", "specs.", "standards.")):
        return True
    if _PRIMARY_PATH_RE.search(url.path or "") and not _is_derivative_summary(url, ""):
        return True
    return trust >= 0.72 and not _is_derivative_summary(url, "")


_COVERAGE_STOP = frozenset({
    "latest", "current", "recent", "newest", "official", "recommended",
    "recommendation", "compare", "find", "identify", "give", "show", "what",
    "which", "schedule", "summary", "overview",
})


def _stem_token(tok: str) -> str:
    if len(tok) > 4 and tok.endswith("ies"):
        return tok[:-3] + "y"
    if len(tok) > 3 and tok.endswith("s") and not tok.endswith(("ss", "us", "is")):
        return tok[:-1]
    return tok


def _stem_set(terms: set[str]) -> set[str]:
    return {_stem_token(t) for t in terms}


def _candidate_covers_aspect(
    aspect: Aspect,
    candidate: Candidate,
    page: Page | None = None,
    evidence_text: str = "",
) -> bool:
    url = URL(candidate.url)
    title = page.title if page and page.title else candidate.title
    label = f"{title} {candidate.title} {unquote(url.path).replace('_', ' ').replace('-', ' ')} {url.host}"
    hay = f"{label} {evidence_text}" if page is not None else f"{label} {candidate.summary}"
    if aspect.doc_ids:
        hay_norm = _norm_doc_id(hay)
        return all(did in hay_norm for did in aspect.doc_ids)
    core_terms = {t for t in aspect.terms if t not in _COVERAGE_STOP} or aspect.terms
    stemmed_asp = _stem_set(core_terms)
    stemmed_hay = _stem_set(topic_words(hay))
    overlap = len(stemmed_asp & stemmed_hay)
    needed = 1 if len(stemmed_asp) <= 1 else max(2, (len(stemmed_asp) + 1) // 2)
    return overlap >= min(needed, len(stemmed_asp))


def _uncovered_aspects_for_leads(aspects: list[Aspect], leads: list[Candidate]) -> list[Aspect]:
    if not aspects:
        return []
    return [a for a in aspects if not any(_candidate_covers_aspect(a, c) for c in leads)]


def _aspect_coverage_indices(
    aspects: list[Aspect],
    candidate: Candidate,
    page: Page | None,
    evidence_text: str,
) -> set[int]:
    return {
        idx for idx, asp in enumerate(aspects)
        if _candidate_covers_aspect(asp, candidate, page=page, evidence_text=evidence_text)
    }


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
    aspects_total: int = 0,
    aspects_uncovered: int = 0,
    followups_used: int = 0,
    diversified: bool = False,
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
        aspects_total=aspects_total,
        aspects_uncovered=aspects_uncovered,
        followups_used=followups_used,
        diversified=diversified,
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


async def discover_public(
    query: str,
    hint: str,
    *,
    deadline: float | None = None,
    session: aiohttp.ClientSession | None = None,
    official_leads: list[Candidate] | None = None,
    official_sources: int = 0,
    aspects: list[Aspect] | None = None,
    uncovered_aspects: list[Aspect] | None = None,
) -> list[Candidate]:
    now = time.monotonic()
    disc_deadline = now + DISCOVERY_BUDGET_SECONDS if deadline is None else min(deadline, now + DISCOVERY_BUDGET_SECONDS)
    eff_aspects = aspects if aspects is not None else extract_aspects(query)
    weighted_pools: list[tuple[float, list[Candidate]]] = []
    if official_leads:
        weighted_pools.append((RRF_WEIGHTS["official"], list(official_leads)))

    report = _ProviderReport()
    errors: list[str] = []
    saw_empty = False
    fallback_used = False
    followups_used = 0
    tavily_attempted = 0
    tavily_credits = 0
    tavily_reason: str | None = None

    # 1. Optional Tavily primary discovery (explicit opt-in + API key + credit guard + public-only).
    tavily_leads: list[Candidate] = []
    if session is not None and tavily.is_enabled():
        tav_deadline = min(disc_deadline, time.monotonic() + 4.5)
        tavily_attempted += 1
        t_resp = await tavily.search(
            session,
            query,
            deadline=tav_deadline,
            user_agent=_search_user_agent(),
            as_date_fn=as_date,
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

        # Bounded follow-up searches (max 2 total) for uncovered aspects or weak initial discovery.
        cur_leads = rrf_fuse(weighted_pools) if weighted_pools else []
        pending_aspects = (
            list(uncovered_aspects)
            if uncovered_aspects is not None and not tavily_leads
            else _uncovered_aspects_for_leads(eff_aspects, cur_leads)
        )
        followup_queries: list[str] = []
        seen_norm = {" ".join(query.casefold().split())}
        for asp in pending_aspects:
            aq = asp.query_text.strip()
            norm_aq = " ".join(aq.casefold().split())
            if aq and norm_aq not in seen_norm:
                seen_norm.add(norm_aq)
                followup_queries.append(aq)
            if len(followup_queries) >= MAX_FOLLOWUP_SEARCHES:
                break
        if not followup_queries and _is_weak_discovery(query, tavily_leads):
            alt_q = relaxed_query(query, seen_norm)
            if not alt_q and hint and not words(hint) <= words(query):
                alt_q = f"{query} {hint}"
            if alt_q:
                followup_queries.append(alt_q)

        for fq in followup_queries:
            if followups_used >= MAX_FOLLOWUP_SEARCHES:
                break
            remaining_tav = disc_deadline - time.monotonic()
            if remaining_tav < MIN_FALLBACK_SECONDS or t_resp.reason not in {"ok", "empty"} or tavily.credits_remaining() < 1:
                break
            fallback_used = True
            followups_used += 1
            tavily_attempted += 1
            t_resp2 = await tavily.search(
                session,
                fq,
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

    # Return early if Tavily produced strong candidates covering all extracted aspects.
    fused_tav = rrf_fuse(weighted_pools) if len(weighted_pools) > 1 else tavily_leads
    uncovered_after_tav = _uncovered_aspects_for_leads(eff_aspects, fused_tav)
    if tavily_leads and not _is_weak_discovery(query, fused_tav) and not uncovered_after_tav:
        rrf_used = len(weighted_pools) > 1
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
            aspects_total=len(eff_aspects),
            aspects_uncovered=0,
            followups_used=followups_used,
        )
        return fused_tav

    # 2. Preserve DDGS fallback when Tavily is disabled, fails, returns weak results, or leaves aspects uncovered.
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

        # At most MAX_FOLLOWUP_SEARCHES total bounded follow-ups for uncovered aspects (or one relaxed retry).
        all_cooled_down = report.attempted == 0 and report.cooldown_skips > 0 and not ddgs_empty and not pools
        if (
            followups_used < MAX_FOLLOWUP_SEARCHES
            and not all_cooled_down
            and "overloaded" not in ddgs_errors
            and "rate_limited" not in ddgs_errors
        ):
            rem_budget = MAX_FOLLOWUP_SEARCHES - followups_used
            target_aspects = (
                list(uncovered_aspects)
                if uncovered_aspects is not None and not leads_so_far
                else _uncovered_aspects_for_leads(eff_aspects, leads_so_far)
            )
            fb_queries: list[str] = []
            for asp in target_aspects:
                aq = asp.query_text.strip()
                norm_aq = " ".join(aq.casefold().split())
                if aq and norm_aq not in seen_queries:
                    seen_queries.add(norm_aq)
                    fb_queries.append(aq)
                if len(fb_queries) >= rem_budget:
                    break
            if not fb_queries and not fallback_used and _is_weak_discovery(query, leads_so_far):
                alt = relaxed_query(query, seen_queries)
                if alt:
                    fb_queries.append(alt)

            remaining = disc_deadline - time.monotonic()
            if fb_queries and remaining >= MIN_FALLBACK_SECONDS:
                fallback_used = True
                followups_used += len(fb_queries)
                fb_pools, fb_errors, fb_empty = await _run_query_batch(fb_queries, disc_deadline, report)
                for p in fb_pools:
                    weighted_pools.append((RRF_WEIGHTS["decomposition"], p))
                errors.extend(fb_errors)
                saw_empty = saw_empty or fb_empty

    rrf_used = len(weighted_pools) > 1
    leads = rrf_fuse(weighted_pools) if rrf_used else _merge_candidates([p for _, p in weighted_pools])
    uncovered_final = _uncovered_aspects_for_leads(eff_aspects, leads)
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
            aspects_total=len(eff_aspects),
            aspects_uncovered=len(uncovered_final),
            followups_used=followups_used,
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
            aspects_total=len(eff_aspects),
            aspects_uncovered=len(uncovered_final),
            followups_used=followups_used,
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
        aspects_total=len(eff_aspects),
        aspects_uncovered=len(uncovered_final),
        followups_used=followups_used,
    )
    raise _error_for_reason(reason)


def source_trust(url: URL, text: str, verified: bool) -> float:
    trust = 0.43 if url.scheme == "https" else 0.32
    if url.host.endswith((".gov", ".edu", ".gov.uk", ".ac.uk", ".int")):
        trust += 0.22
    if url.host.startswith(("docs.", "developer.", "support.", "devguide.", "investor.", "ir.", "peps.", "specs.", "standards.")) or re.search(
        r"/(docs?|reference|manual|standards?|specs?|specifications?|regulations?|research|support|edgar|archives|rfc|versions?|releases?|changelog|tr|statutes?|supremecourt/text)/",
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


def priority(item: Candidate, topic: Topic, role: set[str], query: str = "") -> float:
    """First pass over every listing, including the path of sparse results."""
    url = URL(item.url)
    label = f"{item.title} {unquote(url.path).replace('_', ' ')} {url.host}"
    tokens = topic_words(label)
    summary = topic_words(item.summary)
    trust = source_trust(url, item.title + " " + item.summary, False)
    primary = host_match(url, topic)
    score = len(tokens & topic.terms) + 0.5 * len((summary - tokens) & topic.terms)
    score += min(3, len((tokens | summary) & role))
    score += 2 * trust
    score += 1.2 * primary
    if query:
        if _exact_host_match(url, query):
            score += 1.6
        elif _explicit_host_match(url, query):
            score += 0.6
        q_doc_ids = _extract_doc_ids(query)
        if q_doc_ids:
            label_norm = _norm_doc_id(label)
            score += 0.7 * sum(1 for did in q_doc_ids if did in label_norm)
    if _is_derivative_summary(url, item.title, item.summary) and not primary:
        score -= 0.9
    elif _is_primary_authority(url, primary_host=primary, trust=trust):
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
         query: str = "", is_official: bool = False,
         aspects: list[Aspect] | None = None) -> tuple[float, dict] | None:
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
    support = len(terms & best_terms) / len(terms)
    # On multi-aspect queries, evaluate coverage/support against the best-matching aspect too
    # so a primary source covering 100% of one required aspect is not dropped or stripped of `best`.
    eff_aspects = aspects if aspects is not None else (extract_aspects(query) if query else [])
    if len(eff_aspects) >= 2:
        cand_label_norm = _norm_doc_id(f"{label} {candidate.title}")
        best_terms_norm = _norm_doc_id(" ".join(best_terms))
        for asp in eff_aspects:
            asp_terms = {t for t in asp.terms if t not in _COVERAGE_STOP} or asp.terms
            if not asp_terms:
                continue
            if asp.doc_ids and not all(did in cand_label_norm or did in best_terms_norm for did in asp.doc_ids):
                continue
            s_asp = _stem_set(asp_terms)
            asp_cov = len(s_asp & _stem_set(context | best_terms)) / len(s_asp)
            asp_sup = len(s_asp & _stem_set(best_terms)) / len(s_asp)
            if asp_cov > coverage:
                coverage = asp_cov
            if asp_sup > support:
                support = asp_sup
    if coverage < 0.25:
        return None
    if support < 0.3 and not (role & best_terms or terms <= context | best_terms):
        best = None
        support = 0
    if not best and len(terms & context) / len(terms) < 0.25 and coverage < 0.5:
        return None

    replaced = bool(REPLACED.search(title)) or bool(page and page.replaced)
    trust = source_trust(url, title + " " + candidate.summary, bool(best))
    primary = host_match(url, topic)
    if primary:
        trust = min(1.0, round(trust + 0.2, 2))
    evidence = best.context if best else ""
    derivative = _is_derivative_summary(url, title, candidate.summary)
    authoritative = _is_primary_authority(url, primary_host=primary, trust=trust)
    score = 3 * coverage + support + 2 * trust + 0.8 * bool(best)
    score += 0.85 * primary + 0.6 * len(covered) / len(terms)
    score += topic.match(label + " " + evidence)
    score += 1.1 * bool(best and re.search(r"\d", best.text))
    body_role_hits = len(role & best_terms)
    title_role_hits = len(role & (context - best_terms))
    score += 0.8 * min(3, body_role_hits) + 0.3 * min(2, title_role_hits)
    if role_discovery and best and body_role_hits:
        score += 0.75
    if best and authoritative and not derivative:
        # Prefer primary documents over derivative summaries when evidence relevance is comparable.
        score += 0.95
    elif derivative and not primary:
        score -= 0.9
    if is_official and not derivative:
        score += 1.2
    if query:
        if _exact_host_match(url, query):
            score += 1.0
        elif _explicit_host_match(url, query):
            score += 0.35
        q_doc_ids = _extract_doc_ids(query)
        if q_doc_ids:
            hay_norm = _norm_doc_id(f"{label} {evidence}")
            hits_id = sum(1 for did in q_doc_ids if did in hay_norm)
            if hits_id:
                score += 0.8 * min(2, hits_id)
            elif best:
                score -= 0.4
    if _is_link_hub(url, title, page, has_evidence=bool(best and re.search(r"\d", best.text))):
        score -= 1.2
    if age is not None:
        recency = 0.9 / (1 + age / 365)
        if not primary and trust < 0.7:
            recency *= 0.5
        if derivative and not primary:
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


def order_results(
    query: str,
    topic: Topic,
    ranked: list[tuple[float, dict, Page | None]],
    *,
    aspects: list[Aspect] | None = None,
    hit_aspect_map: dict[URL, set[int]] | None = None,
) -> list[dict]:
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

    deduped: list[tuple[tuple[bool, float], dict, URL]] = []
    seen_keys: set[URL] = set()
    for key_score, hit, target in results:
        sk = source_key(URL(target))
        if sk in seen_keys:
            continue
        seen_keys.add(sk)
        deduped.append((key_score, hit, sk))

    if len(deduped) <= 1 or not aspects or len(aspects) < 2 or not hit_aspect_map:
        return [item[1] for item in deduped[:10]]

    # Diversify top 3 by marginal aspect/evidence coverage without demoting the #1 primary hit.
    chosen: list[tuple[tuple[bool, float], dict, URL]] = [deduped[0]]
    remaining = deduped[1:]
    covered: set[int] = set(hit_aspect_map.get(deduped[0][2], set()))
    used_hosts: set[str] = {(URL(deduped[0][1]["url"]).host or "").lower()}
    top_not_stale, top_score = deduped[0][0]

    while len(chosen) < 3 and remaining:
        best_idx = 0
        best_rank_key = None
        for idx, entry in enumerate(remaining):
            (not_stale, sc), hit, sk = entry
            asp_set = hit_aspect_map.get(sk, set())
            new_cov = len(asp_set - covered) if not_stale == top_not_stale else 0
            host = (URL(hit["url"]).host or "").lower()
            is_verified = not hit["why"].startswith(("Title or URL match only.", "Listing only, page unverified."))
            competitive = (
                sc >= top_score * 0.45
                or (new_cov > 0 and is_verified and sc >= top_score * 0.30)
            )
            promote = bool(new_cov > 0 and competitive)
            novel_host = int(host not in used_hosts)
            # Slot priority: (1) non-stale, (2) covers new aspect competitively, (3) score (+ mild host diversity tie-break).
            rank_key = (not_stale, promote, new_cov if promote else 0, round(sc + (0.25 if novel_host else 0.0), 4))
            if best_rank_key is None or rank_key > best_rank_key:
                best_rank_key = rank_key
                best_idx = idx
        picked = remaining.pop(best_idx)
        chosen.append(picked)
        covered.update(hit_aspect_map.get(picked[2], set()))
        used_hosts.add((URL(picked[1]["url"]).host or "").lower())

    ordered = chosen + remaining
    return [item[1] for item in ordered[:10]]


_ORIG_DOWNLOAD = download


async def fetch_page(session, candidate: Candidate, account, *, deadline: float | None = None) -> Page | None:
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
        return page
    except (_AccessDeniedError, aiohttp.ClientError, OSError, ValueError, LookupError):
        return None


def rerank(
    query,
    topic,
    role,
    max_age,
    role_discovery,
    leads,
    pages,
    *,
    aspects: list[Aspect] | None = None,
    official_keys: set[URL] | None = None,
):
    today = datetime.now(timezone.utc).date()
    eff_aspects = aspects if aspects is not None else extract_aspects(query)
    off_set = official_keys or set()
    ranked = []
    hit_aspect_map: dict[URL, set[int]] = {}
    for candidate, page in zip(leads, pages):
        ck = source_key(URL(candidate.url))
        result = rank(
            candidate, page, topic, role, today, max_age,
            role_discovery=role_discovery, query=query, is_official=(ck in off_set),
            aspects=eff_aspects,
        )
        if result:
            ranked.append((*result, page))
            if len(eff_aspects) >= 2:
                target = page.final_url if page and page.final_url else result[1]["url"]
                sk = source_key(URL(target))
                ev_text = result[1]["why"]
                if page is not None:
                    ev_text = ev_text + " " + " ".join(p.text[:160] for p in page.passages[:12])
                hit_aspect_map[sk] = _aspect_coverage_indices(eff_aspects, candidate, page, ev_text)
    return {"results": order_results(query, topic, ranked, aspects=eff_aspects, hit_aspect_map=hit_aspect_map)}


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
        prefetched: dict[URL, Page] = {}
        official_keys: set[URL] = set()
        off_leads: list[Candidate] = []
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
                leads = candidates(rows, base)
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
            aspects = extract_aspects(query)
            off_leads: list[Candidate] = []
            off_used: list[str] = []
            off_deadline = min(deadline - 5.0, time.monotonic() + 4.5)
            if off_deadline > time.monotonic() + 0.5:
                off_leads, off_used = await official.resolve(
                    session,
                    query,
                    deadline=off_deadline,
                    user_agent=_search_user_agent(),
                    as_date_fn=as_date,
                    candidate_cls=Candidate,
                )
            # Verify official candidates first; do NOT stop early if any requested aspect remains uncovered.
            official_sufficient = False
            uncovered_official: list[Aspect] = list(aspects)
            if off_leads:
                off_leads = _merge_candidates([off_leads])
                official_keys = {source_key(URL(c.url)) for c in off_leads}
                off_fetch_deadline = max(time.monotonic() + 0.5, min(deadline - 4.0, time.monotonic() + 5.5))
                off_pages = await asyncio.gather(*(
                    fetch_page(session, lead, None, deadline=off_fetch_deadline)
                    for lead in off_leads
                ))
                today = datetime.now(timezone.utc).date()
                covered_idx: set[int] = set()
                any_substantive = False
                for lead, page in zip(off_leads, off_pages):
                    # Never cache None from a shorter prefetch timeout so page_deadline can retry.
                    if page is not None:
                        prefetched[source_key(URL(lead.url))] = page
                    ranked_item = rank(
                        lead, page, topic, role, today, max_age,
                        role_discovery=False, query=query, is_official=True,
                        aspects=aspects,
                    )
                    if ranked_item and page is not None and not ranked_item[1]["why"].startswith(
                        ("Title or URL match only.", "Listing only, page unverified.")
                    ):
                        any_substantive = True
                        if aspects:
                            ev_text = ranked_item[1]["why"] + " " + " ".join(p.text[:160] for p in page.passages[:12])
                            covered_idx.update(_aspect_coverage_indices(aspects, lead, page, ev_text))
                if len(aspects) >= 2:
                    uncovered_official = [a for i, a in enumerate(aspects) if i not in covered_idx]
                    official_sufficient = any_substantive and not uncovered_official
                else:
                    official_sufficient = any_substantive
                    uncovered_official = [] if official_sufficient else list(aspects)
                if official_sufficient:
                    leads = off_leads
                    diagnostics.search_outcome(
                        reason="ok",
                        official_hits=len(leads),
                        official_sources=len(off_used),
                        aspects_total=len(aspects),
                        aspects_uncovered=0,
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
                    if "aspects" in sig_params:
                        extra_kw["aspects"] = aspects
                    if "uncovered_aspects" in sig_params:
                        extra_kw["uncovered_aspects"] = uncovered_official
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
        if official_keys:
            # Reserve slots for explicitly resolved official documents so noisy DDGS hits cannot evict them.
            pinned = [item for item in leads if source_key(URL(item.url)) in official_keys]
            others = [item for item in leads if source_key(URL(item.url)) not in official_keys]
            leads = (pinned + others)[:14]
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
        if to_fetch:
            fetched = await asyncio.gather(*(
                fetch_page(session, lead, account if URL(lead.url).origin() == site else None, deadline=page_deadline)
                for lead in to_fetch
            ))
            for idx, page in zip(fetch_indices, fetched):
                pages[idx] = page

    diagnostics.retrieval(candidate_count, len(leads), sum(page is not None for page in pages))
    # Keep the event loop responsive to the server deadline on long documents.
    return await asyncio.to_thread(
        rerank, query, topic, role, max_age, not source and bool(hint), leads, pages,
        official_keys=official_keys,
    )
