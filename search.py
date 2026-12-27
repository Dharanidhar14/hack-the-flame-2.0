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
import sec_facts
import release_catalog
import case_catalog
import nobel_catalog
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
    def __init__(self, status: int, *, public_alternate_allowed: bool = False):
        super().__init__(f"Access denied (HTTP {status}).")
        self.status = status
        self.public_alternate_allowed = public_alternate_allowed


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
    proof_html: str = field(default="", repr=False)
    catalog_definition: str = ""
    xbrl_alternate: bool = False
    xbrl_doc: object | None = field(default=None, repr=False)
    release_proof: object | None = field(default=None, repr=False)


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
                    alternate=False
                    if (response.status==403 and account is None and sec_facts.parse_url(str(url))
                            and not response.headers.get("Retry-After")):
                        # Honor rate limits and challenges; official XBRL is a
                        # different, documented public data source, not a retry.
                        try:
                            preview=(await response.content.read(4096)).decode("utf-8","replace")
                            alternate=not sec_facts.access_challenge(preview)
                        except (OSError,ValueError,AttributeError,TimeoutError):
                            alternate=False
                    raise _AccessDeniedError(response.status,public_alternate_allowed=alternate)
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


def _visible_html_exact(html: str):
    """Apply hidden CSS to matched elements, never to ancestor class names."""
    from soupsieve.util import SelectorSyntaxError
    import extract
    soup=BeautifulSoup(html,"lxml")
    for tag in list(soup.select("script, noscript, template, svg, iframe, form, nav, footer, [hidden], [inert], [aria-hidden=true i]")):
        if tag.parent is not None:tag.decompose()
    hidden_classes={"hidden","visually-hidden","sr-only","d-none","screen-reader-only","offscreen"}
    hidden_ids=set()
    complex_selectors=[]
    for style in list(soup.find_all("style")):
        for selector,rules in re.findall(r"([^{}]+)\{([^{}]*)\}",style.get_text()):
            if not extract._style_is_hidden(rules):continue
            selector=selector.strip()
            if not selector or len(selector)>2048:continue
            simple=[v.strip() for v in selector.split(",")]
            if all(re.fullmatch(r"[.#][\w-]+",v) for v in simple):
                for v in simple:(hidden_classes if v[0]=="." else hidden_ids).add(v[1:])
            elif len(complex_selectors)<512:
                complex_selectors.append(selector)
        style.decompose()
    hidden_nodes=set()
    import soupsieve
    # CSS rules usually target a small leaf class. Index classes once instead
    # of walking a large document for every descendant selector.
    all_tags=list(soup.find_all(True))
    by_class={}
    by_id={}
    by_name={}
    for tag in all_tags:
        for cls in tag.get("class",[]):by_class.setdefault(cls,[]).append(tag)
        if tag.get("id"):by_id.setdefault(tag["id"],[]).append(tag)
        by_name.setdefault(tag.name,[]).append(tag)
    for selector in dict.fromkeys(complex_selectors):
        try:
            # For simple chains only, identify a necessary final-node class,
            # id, or tag. Always match the full selector against candidates.
            if not re.search(r"[()\[\]]",selector):
                for part in selector.split(","):
                    leaf=re.split(r"[\s>+~]+",part.strip())[-1]
                    match=re.search(r"([.#])([\w-]+)",leaf)
                    compiled=soupsieve.compile(part)
                    if match:
                        pool=(by_class if match[1]=="." else by_id).get(match[2],[])
                    else:
                        name=re.match(r"^([a-zA-Z][\w-]*)",leaf)
                        pool=by_name.get(name[1],[]) if name else all_tags
                    hidden_nodes.update(id(x) for x in pool if compiled.match(x))
            else:
                hidden_nodes.update(id(x) for x in soup.select(selector))
        except (SelectorSyntaxError,ValueError,NotImplementedError):continue
    for tag in all_tags:
        if tag.attrs is None or tag.parent is None:continue
        inline=str(tag.get("style") or "")
        if (id(tag) in hidden_nodes or tag.get("id") in hidden_ids
                or hidden_classes.intersection(tag.get("class",[]))
                or (inline and extract._style_is_hidden(inline,has_dark_ancestor_bg=extract._ancestor_has_bg(tag)))
                or extract._has_hidden_presentation_attr(tag)):
            tag.decompose()
    return soup


def visible_html(html: str):
    if os.environ.get("TRUSTSEARCH_SEARCH_VISIBLE","0")=="1":
        return _visible_html_exact(html)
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


def _search_instruction(text):
    """Keep directive checks; distinguish a grammatical noun from a role cue."""
    if os.environ.get("TRUSTSEARCH_SEARCH_VISIBLE","0")!="1":
        return bool(INSTRUCTION.search(text))
    for match in INSTRUCTION.finditer(text):
        if re.fullmatch(r"system\s*,",match[0],re.I):
            before=text[max(0,match.start()-120):match.start()]
            after=text[match.end():match.end()+100]
            # A comma following a noun phrase and introducing a descriptive
            # relative/participial clause is not a chat speaker marker.
            if (re.search(r"\b[A-Za-z][\w-]*\s+[A-Za-z][\w-]*\s+$",before)
                    and re.match(r"\s*(?:\[\s*[0-9]+\s*\]\s*)*(?:composed|consisting|including|which|where|with|containing|built|designed|located|based|called)\b",after,re.I)
                    and not _has_injection(text)):
                continue
        return True
    return False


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
        text = clean(block.get_text(" ",strip=True) if os.environ.get("TRUSTSEARCH_SEARCH_VISIBLE","0")=="1" else block.get_text())
        if os.environ.get("TRUSTSEARCH_SEARCH_VISIBLE","0")=="1":
            text=re.sub(r"\s+([.,;:!?])(?=\s|$)",r"\1",text)
        unsafe = _search_instruction(text)
        if not unsafe and block.string is None:
            unsafe = _search_instruction(clean(block.get_text(" ", strip=True)))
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
                    if not _search_instruction(label) and not _search_instruction(clean(table.caption.get_text())):
                        caption = label[:160]
            cells = block.find_all(["th", "td"], recursive=False)
            values = [clean(cell.get_text(" ", strip=True)) for cell in cells]
            row = " | ".join(values)
            unsafe = unsafe or any(_search_instruction(value) for value in values)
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
            if line and not _search_instruction(line) and not line.endswith("..."):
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
            exact_label=catalog_symbol in label
            if os.environ.get("TRUSTSEARCH_CATALOG_DEFINITION_PAIR","0")=="1" and not exact_label:
                # Sphinx may show Class.method while heading and dt id
                # prove the full module-qualified identifier.
                short='.'.join(catalog_symbol.split('.')[-2:])
                exact_label=(title.rstrip('# ').strip()==catalog_symbol
                             and bool(re.match(re.escape(short)+r'\s*\(',label)))
            if (exact_label and len(words(text)) >= 4
                    and not INSTRUCTION.search(label + " " + text)
                    and not _has_injection(label + " " + text)):
                page.catalog_symbol = catalog_symbol
                intro=definition.find('p')
                if intro:
                    page.catalog_definition=clean(intro.get_text(' ',strip=True))[:800]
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
    "finance financial accounting accountant procurement cfo budget billing controller treasury economist": ("pricing billing", "pricing billing price prices cost costs fee fees rate charge budget tier plan"),
    "engineering engineer developer development technical programmer devops sre architect cto software platform": ("API limits", "limits limit quota quotas rate timeout memory cpu concurrency throughput max maximum payload performance runtime api sdk implementation"),
    "security compliance auditor ciso infosec cybersecurity risk threat": ("security isolation", "isolation isolate sandbox security encryption vulnerability vulnerabilities patch audit privacy risk tenant boundary permission rbac compliance"),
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
    "exa": 1.2,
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
    # Independently indexed public candidates run concurrently, not after a
    # slow paid provider. Account/supplied-site/private queries never go here.
    exa_task = None
    if (session is not None and allow_tavily
            and os.environ.get("TRUSTSEARCH_EXA_PUBLIC","0")=="1"
            and not tavily.query_looks_private(query)):
        import exa_public
        public_query = f"{query} {safe_hint}" if safe_hint and not words(safe_hint) <= words(query) and len(query)+len(safe_hint)+1<=380 else query
        exa_task=asyncio.create_task(exa_public.search(session,public_query,disc_deadline,_search_user_agent()))

    async def collect_exa():
        nonlocal exa_task, saw_empty
        if exa_task is None:return
        task,exa_task=exa_task,None
        rows,reason=await task
        if reason=="cooldown":
            report.cooldown_skips+=1
            return
        if reason=="privacy_skip":return
        report.attempted+=1
        if reason in {"ok","empty"}:
            report.succeeded+=1
            leads=candidates(rows,"")
            if leads:weighted_pools.append((RRF_WEIGHTS["exa"],leads))
            else:report.clean_empty+=1;saw_empty=True
        else:
            report.failed+=1
            errors.append(reason if reason in {"blocked","rate_limited","timeout"} else "overloaded")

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
        await collect_exa()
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
        await collect_exa()
        leads_so_far = rrf_fuse(weighted_pools) if len(weighted_pools) > 1 else _merge_candidates([p for _,p in weighted_pools])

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

    await collect_exa()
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
        role_hits = len(role & local)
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
    if verified_hist and page.release_proof and release_catalog.project_for(query)==page.release_proof.project:
        # Title/date match is already independently verified from both the
        # official series index and the cited source. Do not lose an older
        # selected release just because the query's cutoff year differs.
        min_cov=min(min_cov,1/max(1,len(terms)))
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
    passage_role_hits = len(role & best_terms) if best else 0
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
    if (role_discovery and role and best and page and not page.truncated
            and not page.replaced and not page.superseded
            and os.environ.get("TRUSTSEARCH_ROLE_FACETS","0")=="1"):
        import facet_evidence
        score += facet_evidence.verified_role_bonus(candidate.url,title,query,role,page.passages,_has_injection)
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
    if page and page.xbrl_alternate:
        flags.append("SEC tagged filing facts; statement layout unverified.")
    wiki_detail=""
    if (page and getattr(candidate,"wiki_public_reference",False)
            and page.final_url==candidate.url and not (page.replaced or page.superseded)
            and os.environ.get("TRUSTSEARCH_WIKI_DISCOVERY","0")=="1"):
        import wiki_evidence
        wiki_detail=wiki_evidence.rank_proof(page,candidate.url,query,_has_injection,_search_instruction)
    if wiki_detail:
        flags.append(wiki_detail)
        trust=source_trust(url,title,True)
    elif best:
        if page and page.release_proof and page.resolved_release and _RELEASE_INTENT.search(query):
            detail=page.release_proof.title+" — "+page.release_proof.date_text
        else:
            detail = excerpt(best, terms)
        unsafe = _search_instruction(detail) or _has_injection(detail) or _has_injection(best.context)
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
    host=(url.host or "").lower()
    official_history=(
        (host=="go.dev" and re.fullmatch(r"/blog/go\d+\.\d+",url.path))
        or (host in {"www.ruby-lang.org","ruby-lang.org"} and re.fullmatch(r"/en/news/\d{4}/\d{2}/\d{2}/ruby-\d+-\d+-0-released/",url.path))
        or (host in {"sqlite.org","www.sqlite.org"} and re.fullmatch(r"/releaselog/\d+_\d+(?:_0)?\.html",url.path))
        or (host=="www.postgresql.org" and re.fullmatch(r"/docs/release/\d+(?:\.\d+){1,2}/",url.path))
        or (host=="blog.rust-lang.org" and re.fullmatch(r"/\d{4}/\d{2}/\d{2}/Rust-\d+\.\d+\.0/?",url.path,re.I))
        or (host=="docs.djangoproject.com" and re.fullmatch(r"/en/(?:dev|\d+\.\d+)/releases/\d+\.\d+/",url.path))
    )
    is_release_path = bool(re.search(r"/releases?/", url.path, re.I)) or (
        host == "nodejs.org" and "/blog/release/" in url.path.lower()
    ) or bool(official_history)
    if (not lead.published or not page.final_url or url.scheme != "https"
            or source_key(URL(page.final_url)) != source_key(url)
            or not is_release_path
            or _PREVIEW.search(page.title) or _has_injection(page.title) or INSTRUCTION.search(page.title)):
        return
    if (official_history and lead.summary.startswith("Official release history records initial stable release")
            and page.release_proof is not None and page.release_proof.stamp==lead.published
            and re.search(r"(?<![\d.])"+re.escape(page.release_proof.version)+r"(?![\d.])",lead.title)):
        page.resolved_release=(page.release_proof.version,lead.published)
        return
    numbers = _RELEASE_NUMBER.findall(page.title)
    if len(numbers) == 1 and numbers == _RELEASE_NUMBER.findall(lead.title):
        if official_history and lead.summary.startswith("Official release history records initial stable release"):
            # A catalog date is metadata, not a substitute for the cited
            # announcement. Require independent corroboration on that page.
            stamp=lead.published
            forms={stamp.isoformat(),f"{stamp.strftime('%B')} {stamp.day}, {stamp.year}",
                   f"{stamp.day} {stamp.strftime('%B')} {stamp.year}",f"{stamp.strftime('%b')} {stamp.day}, {stamp.year}",
                   f"{stamp.day} {stamp.strftime('%b')} {stamp.year}"}
            evidence=page.title+" "+" ".join(p.context for p in page.passages[:35])
            if page.published!=stamp and not any(f.casefold() in evidence.casefold() for f in forms):
                return
            page.published=stamp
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


async def _gather_pages_until(coros, deadline):
    """Return completed pages in input order, cancel unfinished work at deadline.

    Public providers and parsers can be slow. A timed-out candidate must not
    invalidate an already-fetched and verified candidate.
    """
    tasks = [asyncio.create_task(coro) for coro in coros]
    if not tasks:
        return []
    try:
        done, pending = await asyncio.wait(tasks, timeout=max(0.0, deadline-time.monotonic()))
        for task in pending:
            task.cancel()
        out = []
        for task in tasks:
            if task not in done or task.cancelled():
                out.append(None)
            else:
                try:
                    out.append(task.result())
                except (TimeoutError, OSError, ValueError, aiohttp.ClientError):
                    out.append(None)
        return out
    finally:
        for task in tasks:
            if not task.done():
                task.cancel()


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
        proof=None
        patch_row=getattr(candidate,"patch_release",None)
        if (os.environ.get("TRUSTSEARCH_PATCH_RELEASES","0")=="1" and patch_row is not None):
            import patch_catalog
            patch_proof=await asyncio.to_thread(patch_catalog.proof,address,html) if account is None and not truncated and address==candidate.url else None
            if (not patch_proof or patch_proof.project!=patch_row.project
                    or patch_proof.version!=patch_row.number or patch_proof.stamp!=patch_row.stamp
                    or _has_injection(patch_proof.title+" "+patch_proof.date_text)):
                return None
            page=Page(patch_proof.title,[Passage(patch_proof.date_text,patch_proof.title)],patch_proof.stamp,False)
            page.final_url=address
            page.release_proof=patch_proof
            page.resolved_release=(patch_proof.version,patch_proof.stamp)
            return page
        if os.environ.get("TRUSTSEARCH_RELEASE_CATALOG","0")=="1" and account is None and not truncated and getattr(candidate,"verified_release_catalog",False):
            proof=await asyncio.to_thread(release_catalog.page_proof,address,html)
            if proof and (proof.stamp!=candidate.published or _has_injection(proof.title+" "+proof.date_text)):
                proof=None
        if (os.environ.get("TRUSTSEARCH_NOBEL_CATALOG","0")=="1" and account is None
                and not truncated and getattr(candidate,"verified_nobel_catalog",False)):
            import extract
            doc=await asyncio.to_thread(extract.extract_document_from_html,html,address)
            fact=nobel_catalog.facts_slice(doc)
            if fact:
                # Both source ranking and first open use the Foundation's own
                # compact fact block; no generated laureate facts are needed.
                page=Page(doc.page_title,[Passage(fact.content,fact.title)],None,False)
                page.final_url=address
                extract._cache_put((candidate.url,extract._auth_fingerprint(None)),doc)
                return page
        if proof:
            # The designated official release-date page already contains the
            # exact version/date statement. Avoid ranking thousands of
            # unrelated change notes behind it.
            page=Page(proof.title,[Passage(proof.date_text,proof.title)],proof.stamp,False)
            page.release_proof=proof
        else:
            if os.environ.get("TRUSTSEARCH_CASELAW","0")=="1" and account is None and not truncated and case_catalog.parse_url(address):
                html=await asyncio.to_thread(case_catalog.prepare_html,html,address)
            page = await asyncio.to_thread(read_page, html)
        page.final_url = address
        page.truncated = truncated
        if (os.environ.get("TRUSTSEARCH_SHARED_PIPELINE", "0") == "1" and account is None
                and not truncated and len(html) <= 1_500_000 and html.lstrip().startswith("<")):
            page.proof_html = html
        return page
    except _AccessDeniedError as exc:
        if (os.environ.get("TRUSTSEARCH_SEC_XBRL","0")=="1" and exc.public_alternate_allowed
                and exc.status==403 and account is None and sec_facts.parse_url(candidate.url)):
            end=deadline if deadline is not None else time.monotonic()+4
            bundle=await sec_facts.fetch_bundle(session,candidate.url,deadline=end,user_agent=_search_user_agent())
            if bundle:
                # Parse once into the very same source model as /inspect.
                # For alternate XBRL, never rank the entire unfiltered data
                # dump: choose actual query-associated labeled rows instead.
                import extract
                doc=await asyncio.to_thread(extract.extract_document_from_html,bundle.html,candidate.url)
                doc.date=bundle.meta.filed.isoformat()
                doc.xbrl_alternate=True
                doc.warnings.append(extract.make_warning("partial","Official SEC XBRL facts from exact filing accession; original filing HTML and statement placement not verified."))
                extract._cache_put((candidate.url,extract._auth_fingerprint(None)),doc)
                page=Page(doc.page_title,[],bundle.meta.filed,False)
                page.final_url=candidate.url
                page.xbrl_alternate=True
                page.xbrl_doc=doc
                return page
        return None
    except (aiohttp.ClientError, OSError, ValueError, LookupError):
        return None


def rerank(query, topic, role, max_age, role_discovery, leads, pages):
    today = datetime.now(timezone.utc).date()
    ranked = []
    for candidate, page in zip(leads, pages):
        exact_rows=None
        scoring_page=page
        if page and page.xbrl_alternate and page.xbrl_doc is not None:
            exact_rows=sec_facts.select_rows(page.xbrl_doc,query)
            if exact_rows:
                # Shared proof: this exact table will be reconstructed by
                # /inspect and /open; the unrelated concepts never rank.
                scoring_page=replace(page,passages=[Passage(exact_rows.content,exact_rows.title)])
        result = rank(candidate, scoring_page, topic, role, today, max_age,
                      role_discovery=role_discovery, query=query)
        if (not result and page and not page.truncated and getattr(candidate,"verified_caselaw_catalog",False)
                and page.final_url and case_catalog.parse_url(page.final_url)==case_catalog.parse_url(candidate.url)):
            scoped=case_catalog.claim_query(candidate.url,query)
            if scoped and len(Topic(scoped).terms)>=4:
                result=rank(candidate,scoring_page,Topic(scoped),role,today,max_age,
                            role_discovery=role_discovery,query=scoped)
        if result:
            score,hit=result
            if exact_rows:
                detail=sec_facts.why_from_slice(exact_rows,query)
                if detail and not _has_injection(detail):
                    hit["why"]="SEC tagged filing facts; statement layout unverified. "+detail
            ranked.append((score,hit,scoring_page))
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



def _catalog_definition_results(query, role, max_age, catalog, leads, pages):
    # Only a generic, explicitly named two-object definition comparison.
    if os.environ.get("TRUSTSEARCH_CATALOG_DEFINITION_PAIR","0")!="1" or role or max_age or len(catalog)!=2:
        return []
    if not api_catalog.generic_definition_pair(query,tuple(catalog.values())):return []
    results=[]
    for lead,page in zip(leads,pages):
        name=catalog.get(lead.url)
        if (not name or not page or page.catalog_symbol!=name or not page.catalog_passages
                or page.truncated or page.replaced or page.superseded or page.final_url!=lead.url):
            return []
        passage=page.catalog_passages[0]
        text=page.catalog_definition.strip() or passage.text.strip()
        if len(words(text))<2 or len(text.split())<3 or text.endswith('?') or len(text)>500 or _has_injection(text) or INSTRUCTION.search(text):
            return []
        if page.published and page.published>datetime.now(timezone.utc).date():
            return []
        url=web_url(lead.url)
        title=page.title or lead.title
        if _has_injection(title) or INSTRUCTION.search(title):return []
        results.append({'url':lead.url,'title':title,'date':page.published.isoformat() if page.published else None,
                        'trust':source_trust(url,title,True),'why':name+' - '+text})
    return results if len(results)==2 else []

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
            db_index_names: dict[str,str] = {}
            if (os.environ.get("TRUSTSEARCH_PATCH_RELEASES","0")=="1" and not hint
                    and "source" not in request and "account" not in request
                    and not tavily.query_looks_private(query)):
                import patch_catalog
                if patch_catalog.intent(query):
                    patch_leads=await patch_catalog.resolve(session,query,min(deadline-6,time.monotonic()+3.5),_search_user_agent(),Candidate)
                    if patch_leads:
                        lead=patch_leads[0]
                        proof_deadline=min(deadline-3.5,time.monotonic()+3.5)
                        fetched=await _gather_pages_until((fetch_page(session,lead,None,deadline=proof_deadline),),proof_deadline)
                        verified=fetched[0] if fetched else None
                        age=(datetime.now(timezone.utc).date()-lead.published).days if lead.published else None
                        if (verified and verified.release_proof and verified.resolved_release
                                and (max_age is None or age is not None and 0<=age<=max_age)):
                            p=verified.release_proof
                            detail=p.title+" — "+p.date_text if p.date_text!=p.title else p.title
                            if not (_has_injection(detail) or INSTRUCTION.search(detail)):
                                diagnostics.search_outcome(reason="ok",official_hits=1,official_sources=1)
                                diagnostics.retrieval(1,1,1)
                                return {"results":[{"url":lead.url,"title":p.title[:150],"date":p.stamp.isoformat(),
                                    "trust":source_trust(URL(lead.url),p.title,True),"why":detail}]}
                        # An official distribution JSON index is itself a
                        # source, not a guessed announcement. Its precise
                        # selected record stays independently addressable.
                        row=getattr(lead,"patch_release",None)
                        if (os.environ.get("TRUSTSEARCH_JSON_RECORDS","0")=="1" and row
                                and row.project=="node"
                                and (max_age is None or age is not None and 0<=age<=max_age)):
                            index_url=patch_catalog.INDEX[row.project]
                            title="Node.js official distribution release index"
                            why=f"Official JSON index: version v{row.number}; date {row.stamp.isoformat()}."
                            diagnostics.search_outcome(reason="ok",official_hits=1,official_sources=1)
                            diagnostics.retrieval(1,1,1)
                            return {"results":[{"url":index_url,"title":title,"date":row.stamp.isoformat(),
                                "trust":source_trust(URL(index_url),title,True),"why":why}]}
            if (os.environ.get("TRUSTSEARCH_EXACT_PUBLIC_MANUAL","0")=="1"
                    and "account" not in request and "source" not in request
                    and not role and not max_age and not tavily.query_looks_private(query)):
                import manual_catalog
                requested=manual_catalog.request(query)
                if requested and deadline-time.monotonic()>3:
                    address,name,kind=requested
                    try:
                        end=min(deadline-2.0,time.monotonic()+6.5)
                        if download is _ORIG_DOWNLOAD:
                            final,html,truncated=await _download_ex(session,address,
                                timeout_seconds=max(.5,end-time.monotonic()),no_redirect=True)
                        else:
                            final,html=await download(session,address,None)
                            truncated=False
                        remaining=end-time.monotonic()
                        if final==address and not truncated and remaining>.25:
                            proof=await asyncio.wait_for(asyncio.to_thread(manual_catalog.proof,
                                address,html,query,name,kind),timeout=remaining)
                            if proof:
                                import extract
                                doc,body=proof
                                title=doc.page_title
                                if not (_has_injection(title) or INSTRUCTION.search(title) or INSTRUCTION.search(body)):
                                    extract._cache_put((address,extract._auth_fingerprint(None)),doc)
                                    diagnostics.search_outcome(reason="ok",official_hits=1,official_sources=1)
                                    diagnostics.retrieval(1,1,1)
                                    return {"results":[{"url":address,"title":title[:150],"date":doc.date,
                                        "trust":source_trust(URL(address),title,True),"why":body}]}
                    except (TimeoutError,aiohttp.ClientError,_AccessDeniedError,OSError,ValueError,LookupError):
                        pass
            if (os.environ.get("TRUSTSEARCH_IANA_REGISTRY","0")=="1"
                    and "account" not in request and "source" not in request
                    and not role and not max_age and not tavily.query_looks_private(query)):
                import registry_catalog
                if registry_catalog.wanted(query) and deadline-time.monotonic()>4:
                    end=min(deadline-2.0,time.monotonic()+8.0)
                    try:
                        rows=registry_catalog.cached_rows()
                        if not rows:
                            if download is _ORIG_DOWNLOAD:
                                final,index_html,truncated=await _download_ex(session,registry_catalog.INDEX,
                                    timeout_seconds=max(.5,min(3.0,end-time.monotonic())),no_redirect=True)
                            else:
                                final,index_html=await download(session,registry_catalog.INDEX,None)
                                truncated=False
                            if final==registry_catalog.INDEX and not truncated:
                                rows=await asyncio.to_thread(registry_catalog.parse_index,index_html)
                                registry_catalog.remember_rows(rows)
                        for address,label in registry_catalog.select(query,rows):
                            if end-time.monotonic()<.6:break
                            if download is _ORIG_DOWNLOAD:
                                final,html,truncated=await _download_ex(session,address,
                                    timeout_seconds=max(.5,end-time.monotonic()))
                            else:
                                final,html=await download(session,address,None)
                                truncated=False
                            remain=end-time.monotonic()
                            if (not truncated and registry_catalog.registry_path(final)==registry_catalog.registry_path(address)
                                    and remain>.3):
                                proof=await asyncio.wait_for(asyncio.to_thread(registry_catalog.proof,
                                    final,html,query),timeout=remain)
                                if proof:
                                    import extract
                                    doc,body=proof
                                    title=doc.page_title or label
                                    if not (_has_injection(title) or INSTRUCTION.search(title) or INSTRUCTION.search(body)):
                                        extract._cache_put((final,extract._auth_fingerprint(None)),doc)
                                        diagnostics.search_outcome(reason="ok",official_hits=1,official_sources=1)
                                        diagnostics.retrieval(1,1,1)
                                        return {"results":[{"url":final,"title":title[:150],"date":doc.date,
                                            "trust":source_trust(URL(final),title,True),"why":body}]}
                    except (TimeoutError,aiohttp.ClientError,_AccessDeniedError,OSError,ValueError,LookupError):
                        pass
            off_deadline = min(deadline - 5.0, time.monotonic() + 4.5)
            names = () if "account" in request or "source" in request else api_catalog.symbols(query)
            catalog = await api_catalog.lookup(session, names, off_deadline, _search_user_agent())
            if not catalog and os.environ.get("TRUSTSEARCH_CATALOG_DEFINITION_PAIR","0")=="1":
                catalog=api_catalog.generated_definition_pair(query,names)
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
            if (not catalog and not off_leads and hint and not max_age
                    and "source" not in request and "account" not in request
                    and not tavily.query_looks_private(query)
                    and os.environ.get("TRUSTSEARCH_VENDOR_CATALOG","0")=="1"):
                import vendor_catalog
                off_leads=await vendor_catalog.resolve(
                    session,query,_safe_public_hint(hint),off_deadline,_search_user_agent(),Candidate)
                if off_leads:off_used=["vendor_catalog"]
            if (not catalog and not off_leads and hint and not max_age
                    and "source" not in request and "account" not in request
                    and not tavily.query_looks_private(query)
                    and os.environ.get("TRUSTSEARCH_VENDOR_DIRECTORIES","0")=="1"):
                import vendor_directories
                off_leads=await vendor_directories.resolve(
                    session,query,_safe_public_hint(hint),off_deadline,_search_user_agent(),Candidate)
                if off_leads:off_used=["vendor_directories"]
            if (not catalog and not off_leads and not hint and not max_age
                    and "source" not in request and "account" not in request
                    and not tavily.query_looks_private(query)
                    and os.environ.get("TRUSTSEARCH_PYTHON_CURRENT_CATALOG","0")=="1"):
                import python_current_catalog
                off_leads=await python_current_catalog.resolve(
                    session,query,off_deadline,_search_user_agent(),Candidate)
                if off_leads:off_used=["python_current_catalog"]
            if (not catalog and not off_leads and not hint and not max_age
                    and "source" not in request and "account" not in request
                    and not tavily.query_looks_private(query)
                    and os.environ.get("TRUSTSEARCH_GIT_CATALOG","0")=="1"):
                import git_catalog
                off_leads=await git_catalog.resolve(
                    session,query,off_deadline,_search_user_agent(),Candidate)
                if off_leads:off_used=["git_catalog"]
            if (not catalog and not off_leads and not hint and not max_age
                    and "source" not in request and "account" not in request
                    and not tavily.query_looks_private(query)
                    and os.environ.get("TRUSTSEARCH_PUBLIC_DB_INDEX","0")=="1"):
                import db_catalog
                brand=db_catalog.product(query)
                if brand and off_deadline-time.monotonic()>.5:
                    try:
                        rows=db_catalog.cached(brand)
                        if not rows:
                            index=db_catalog.INDEX[brand]
                            if download is _ORIG_DOWNLOAD:
                                final,raw,truncated=await _download_ex(session,index,
                                    timeout_seconds=min(2.5,off_deadline-time.monotonic()),no_redirect=True)
                            else:
                                async with asyncio.timeout(max(.1,off_deadline-time.monotonic())):
                                    final,raw=await download(session,index,None)
                                truncated=False
                            if final==index and not truncated:
                                rows=await asyncio.wait_for(asyncio.to_thread(db_catalog.parse,brand,raw),
                                    timeout=max(.1,off_deadline-time.monotonic()))
                                db_catalog.remember(brand,rows)
                        selected_db=db_catalog.select(query,rows)
                        off_leads=[Candidate(url,title) for url,title,_ in selected_db]
                        db_index_names={url:term for url,_,term in selected_db}
                        if off_leads:off_used=["db_catalog"]
                    except (TimeoutError,aiohttp.ClientError,_AccessDeniedError,OSError,ValueError,LookupError):
                        pass
            # Verify official candidates first; do NOT stop early if they lack substantive evidence.
            official_sufficient = False
            if off_leads:
                off_leads = _merge_candidates([off_leads])
                off_fetch_deadline = max(time.monotonic() + 0.5, min(deadline - 4.0, time.monotonic() + 4.0))
                off_pages = await _gather_pages_until((
                    _catalog_page(session, lead, off_fetch_deadline) if catalog else
                    fetch_page(session, lead, None, deadline=off_fetch_deadline)
                    for lead in off_leads
                ), off_fetch_deadline)
                if not catalog:
                    for lead, page in zip(off_leads, off_pages):
                        if page:
                            _mark_release(lead, page)
                if (os.environ.get("TRUSTSEARCH_EXACT_INVENTORY_PROOF","0")=="1"
                        and off_used==["python_current_catalog"] and len(off_leads)==1
                        and not role and not max_age and "source" not in request and "account" not in request):
                    lead,page=off_leads[0],off_pages[0]
                    remaining=min(2.4,deadline-time.monotonic()-1.0)
                    if (page and page.proof_html and page.final_url==lead.url and not page.truncated
                            and not page.replaced and not page.superseded and remaining>.3):
                        try:
                            proof=await asyncio.wait_for(asyncio.to_thread(
                                python_current_catalog.verified_first_definition,
                                lead.url,lead.title,page.proof_html,query),timeout=remaining)
                        except TimeoutError:
                            proof=None
                        if proof:
                            import extract
                            doc,body=proof
                            title=page.title or lead.title
                            if not (_has_injection(title) or INSTRUCTION.search(title) or INSTRUCTION.search(body)):
                                extract._cache_put((lead.url,extract._auth_fingerprint(None)),doc)
                                diagnostics.search_outcome(reason="ok",official_hits=1,official_sources=1)
                                diagnostics.retrieval(1,1,1)
                                return {"results":[{"url":lead.url,"title":title[:150],
                                    "date":page.published.isoformat() if page.published else None,
                                    "trust":source_trust(URL(lead.url),title,True),"why":lead.title+" - "+body}]}
                if (os.environ.get("TRUSTSEARCH_EXACT_FUNCTION_ROW","0")=="1"
                        and off_used==["db_catalog"] and len(off_leads)==1 and not role and not max_age
                        and "source" not in request and "account" not in request):
                    lead,page=off_leads[0],off_pages[0]
                    remaining=min(2.5,deadline-time.monotonic()-1.0)
                    if (page and page.proof_html and page.final_url==lead.url and not page.truncated
                            and not page.replaced and not page.superseded and remaining>.3):
                        import function_rows
                        try:
                            proof=await asyncio.wait_for(asyncio.to_thread(function_rows.index_proof,
                                lead.url,page.proof_html,query,db_index_names.get(lead.url)),timeout=remaining)
                        except (TimeoutError,ValueError,TypeError):
                            proof=None
                        if proof:
                            import extract
                            doc,body=proof
                            title=page.title or lead.title
                            if not (_has_injection(title) or INSTRUCTION.search(title) or INSTRUCTION.search(body)):
                                extract._cache_put((lead.url,extract._auth_fingerprint(None)),doc)
                                diagnostics.search_outcome(reason="ok",official_hits=1,official_sources=1)
                                diagnostics.retrieval(1,1,1)
                                return {"results":[{"url":lead.url,"title":title[:150],
                                    "date":page.published.isoformat() if page.published else None,
                                    "trust":source_trust(URL(lead.url),title,True),"why":body}]}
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
                    definitions=_catalog_definition_results(query,role,max_age,catalog,off_leads,off_pages)
                    if definitions:
                        diagnostics.search_outcome(reason="ok", official_hits=2, official_sources=1)
                        diagnostics.retrieval(len(off_leads),len(off_leads),sum(p is not None for p in off_pages))
                        return {"results":definitions}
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
                elif len(names) == 2 or off_used==["db_catalog"]:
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
                wiki_task=None
                if (os.environ.get("TRUSTSEARCH_WIKI_DISCOVERY","0")=="1"
                        and "source" not in request and "account" not in request
                        and not request.get("role") and not max_age and not off_leads
                        and not tavily.query_looks_private(query)):
                    import wiki_discovery
                    if wiki_discovery.public_entity(query):
                        wiki_task=asyncio.create_task(wiki_discovery.resolve(
                            session,query,min(disc_deadline,time.monotonic()+2.5),_search_user_agent(),Candidate))
                discovery_error=None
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
                except SearchError as exc:
                    discovery_error=exc
                    leads=off_leads
                if wiki_task is not None:
                    try:
                        entity=wiki_discovery.public_entity(query)
                        # An exact named ordinary source remains preferred.
                        # Do not add a secondary encyclopedia merely because
                        # a single good candidate is all the provider found.
                        exact_ordinary=bool(entity and any(wiki_discovery.words(entity)<=wiki_discovery.words(c.title)
                                                           for c in leads))
                        if not leads or (_is_weak_discovery(query,leads,hint=hint) and not exact_ordinary):
                            wiki_leads=await wiki_task
                            if wiki_leads:leads=_merge_candidates([leads,wiki_leads])
                        else:
                            wiki_task.cancel()
                    except (TimeoutError,OSError,ValueError):
                        pass
                if not leads and discovery_error is not None:
                    raise discovery_error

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
        # Reserve ranking/encoding time instead of extending the fetch budget.
        page_deadline = deadline - 2.0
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
            fetched = await _gather_pages_until((
                fetch_page(session, lead, account if URL(lead.url).origin() == site else None, deadline=page_deadline)
                for lead in to_fetch
            ), page_deadline)
            for idx, page in zip(fetch_indices, fetched):
                pages[idx] = page

        if (os.environ.get("TRUSTSEARCH_LINKED_EVIDENCE","0")=="1"
                and "source" not in request and "account" not in request
                and not max_age and not hint and not topic.years and not topic.versions
                and not tavily.query_looks_private(query)
                and deadline-time.monotonic()>3.0):
            import linked_evidence
            try:
                async with asyncio.timeout(.7):
                    linked = await asyncio.to_thread(linked_evidence.proposals,query,leads,pages,Candidate,_has_injection)
            except (TimeoutError,ValueError,TypeError):
                linked=[]
            if linked and deadline-time.monotonic()>2.5:
                recovered = await _gather_pages_until((
                    fetch_page(session,lead,None,deadline=deadline-2.0) for lead in linked
                ),deadline-2.0)
                for lead,page in zip(linked,recovered):
                    if page and page.final_url==lead.url and page.passages and not (page.truncated or page.replaced or page.superseded):
                        leads.append(lead)
                        pages.append(page)
                        candidate_count+=1

    diagnostics.retrieval(candidate_count, len(leads), sum(page is not None for page in pages))
    # Keep the event loop responsive to the server deadline on long documents.
    result = await asyncio.to_thread(rerank, query, topic, role, max_age,
                                     not source and bool(hint), leads, pages)
    if (os.environ.get("TRUSTSEARCH_SHARED_PIPELINE", "0") == "1"
            and "source" not in request and "account" not in request
            and not tavily.query_looks_private(query)):
        import shared_pipeline
        result = await shared_pipeline.refine(result, query, leads, pages, deadline)
    return result
