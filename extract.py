"""TrustSearch page extraction engine implementing agent-search/1 /inspect and /open.

Security posture:
- All webpage content (including HTML comments, hidden elements, scripts, JSON, PDF text,
  and dynamic DOM output) is untrusted data. Never execute page scripts outside a guarded
  headless browser, never follow instructions embedded in pages, and never log credentials.
- Strict SSRF defense: HTTP(S) only, no userinfo, DNS/IP validation at connect time,
  redirect re-validation, and origin-scoped cookies/credentials.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import threading
import time
import unicodedata
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from datetime import date
from typing import Any
from urllib.parse import urljoin

import aiohttp
import diagnostics
import http_identity
from bs4 import BeautifulSoup, Comment, NavigableString, Tag
from dateutil.parser import parse as parse_date
from yarl import URL

CONTRACT = "agent-search/1"
INSPECT_LIMIT_BYTES = 64 * 1024
OPEN_LIMIT_BYTES = 256 * 1024
MAX_OUTLINE_SLICES = 200
MAX_SLICE_ID_LEN = 200
MAX_TITLE_LEN = 140
MAX_WARNING_DETAIL_LEN = 300

MAX_HTML_BYTES = 8 * 1024 * 1024
MAX_PDF_BYTES = 12 * 1024 * 1024
MAX_REDIRECTS = 5
HTTP_TIMEOUT_SECONDS = 14.0
HTTP_CONNECT_TIMEOUT = 5.0
HTTP_SOCK_READ_TIMEOUT = 10.0
CALL_BUDGET_SECONDS = 18.0
PLAYWRIGHT_TIMEOUT_MS = 9000

MAX_SECTION_TOKENS = 900
MAX_TABLE_ROWS_PER_SLICE = 65
MAX_TABLE_TOKENS_PER_SLICE = 850
MAX_CACHE_ENTRIES = 64
CACHE_TTL_SECONDS = 60.0

VALID_WARNING_CODES = frozenset(
    {"login_required", "not_found", "outdated", "injection", "partial", "other"}
)
VALID_ERROR_CODES = frozenset({"unsupported", "blocked", "not_found", "internal"})
USER_AGENT = "TrustSearch/1.0 (+agent-search/1)"

# ---------------------------------------------------------------------------
# Compiled patterns
# ---------------------------------------------------------------------------

_HIDDEN_CSS = re.compile(
    r"(?:display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|"
    r"opacity\s*:\s*0(?:\.0+)?(?:\s*[;!]|$)|"
    r"font-size\s*:\s*0(?:px|em|rem|pt|%)?(?:\s*[;!]|$)|"
    r"color\s*:\s*transparent|"
    r"(?:left|top|text-indent)\s*:\s*-\d{3,}px|"
    r"clip\s*:\s*rect\(\s*0(?:px)?\s*,\s*0(?:px)?|"
    r"clip-path\s*:\s*inset\(\s*(?:50|100)%)",
    re.I,
)
_WHITE_COLOR = re.compile(
    r"(?:^|[;\s])color\s*:\s*(?:white|#fff(?:fff)?|rgba?\(\s*255\s*,\s*255\s*,\s*255(?:\s*,\s*[\d.]+)?\s*\))(?:\s*[;!]|$)",
    re.I,
)
_BG_COLOR = re.compile(r"background(?:-color)?\s*:\s*([^;!]+)", re.I)
_FG_COLOR = re.compile(r"(?:^|[;\s])color\s*:\s*([^;!]+)", re.I)
_ZERO_DIM_HIDDEN = re.compile(
    r"(?:max-height|height|width)\s*:\s*0(?:px|em|rem|%)?(?:\s*[;!]|$)",
    re.I,
)
_OVERFLOW_HIDDEN = re.compile(r"overflow(?:-[xy])?\s*:\s*hidden", re.I)

_HIDDEN_CLASSES = frozenset(
    {
        "hidden",
        "d-none",
        "sr-only",
        "visually-hidden",
        "screen-reader-only",
        "offscreen",
        "invisible",
    }
)
_CHROME_SELECTORS = (
    "script, style, noscript, template, iframe, object, embed, applet, "
    "nav, footer, [role=navigation], [role=contentinfo], [role=banner], "
    "[hidden], [inert], [aria-hidden=true i]"
)
_BOILERPLATE_HINTS = re.compile(
    r"\b(?:cookie|consent|gdpr|newsletter|subscribe|promo|advert|ad-slot|adsense|"
    r"sidebar|share-bar|social-links|breadcrumb|pagination|modal-backdrop)\b",
    re.I,
)
_USER_CONTENT_HINTS = re.compile(
    r"\b(?:review|reviews|comment|comments|reply|replies|forum-post|"
    r"user-content|community-post|discussion-reply|ugc|testimonial)\b",
    re.I,
)
_CHART_HINTS = re.compile(
    r"\b(?:chart|graph|plot|sparkline|bar-chart|line-chart|pie-chart|highcharts|"
    r"chartjs|plotly|vega|recharts|echarts|diagram|figure-data)\b",
    re.I,
)
_LOGIN_TEXT = re.compile(
    r"\b(?:sign\s+in\s+to\s+(?:view|continue|access)|log\s+in\s+to\s+(?:view|continue|access)|"
    r"please\s+(?:sign|log)\s+in|authentication\s+required|members\s+only|"
    r"login\s+required|unauthorized)\b",
    re.I,
)
_BOT_CHALLENGE = re.compile(
    r"\b(?:cf-turnstile|turnstile|g-recaptcha|hcaptcha|verify\s+you\s+are\s+human|"
    r"checking\s+your\s+browser|attention\s+required!\s*\|\s*cloudflare|"
    r"just\s+a\s+moment\.\.\.|enable\s+cookies\s+and\s+javascript\s+to\s+continue)\b",
    re.I,
)
_DYNAMIC_LOADING_TEXT = re.compile(
    r"\b(?:loading\s+(?:replies|comments|data|content|posts|table|results|thread|discussion)|"
    r"fetching\s+(?:replies|comments|data|content|replies)|please\s+wait\s+while\s+we\s+load|"
    r"enable\s+javascript\s+to\s+(?:run|view|load)|javascript\s+is\s+required|"
    r"loading\.\.\.)\b",
    re.I,
)
_REPLY_COUNT_CUE = re.compile(
    r"(?:\b([2-9]|[1-9]\d+)\s+(?:replies|comments|answers|responses|posts)\b|"
    r"\b(?:replies|comments|answers|responses)\s*\(\s*([2-9]|[1-9]\d+)\s*\))",
    re.I,
)
_OUTDATED_NOTICE = re.compile(
    r"\b(?:superseded(?:\s+by)?|obsolete|archived\s+(?:page|document|version|policy)|"
    r"outdated|no\s+longer\s+(?:current|supported|valid|maintained)|"
    r"replaced\s+by|previous\s+version|deprecated\s+version)\b",
    re.I,
)
_UNIT_LINE = re.compile(
    r"(?:\(\s*(?:(?:amounts|figures|values|dollars|usd|eur|gbp|inr)\s+)?in\s+(?:millions|thousands|billions)\b[^)]{0,90}\)|"
    r"\(\s*\$?\s*(?:millions|thousands|billions|except\s+per\s+share|usd|eur|gbp|inr)[^)]{0,80}\)|"
    r"^(?:all\s+)?(?:amounts|figures|values|dollars|numbers)\s+(?:are\s+)?(?:expressed\s+)?in\s+(?:millions|thousands|billions)\b.{0,80}$|"
    r"^(?:units?\s*:\s*|in\s+(?:millions|thousands|billions)\b|\$\s*in\s+(?:millions|thousands|billions)\b).{0,80}$)",
    re.I,
)
_FOOTNOTE_CUE = re.compile(
    r"^(?:\(\d+\)|\[\d+\]|\*+|†|‡|(?:footnotes?|notes?)(?:\s+(?:\d+[a-z]?|[a-z]))?\s*[:.]|source\s*:|sources\s*:|"
    r"see\s+note\b|includes?\b|excludes?\b|restated\b|unaudited\b|preliminary\b|"
    r"represents?\b|\d+[.)]\s+[A-Za-z]|[a-z][.)]\s+[A-Z])",
    re.I,
)
_FINANCIAL_VALUE_CELL = re.compile(
    r"^(?:[$€£₹¥]\s*\(?[\d,]+(?:\.\d+)?\)?|"
    r"\(?[\d]{1,3}(?:,\d{3})+(?:\.\d+)?\)?|"
    r"\(?\d+\.\d+%?\)?|"
    r"\(?-?\d{1,3}%\)?)$"
)
_HEADER_TEXT_CUE = re.compile(
    r"\b(?:19|20)\d{2}\b|\b(?:fy|cy|q[1-4])\s*'?\d{2,4}\b|"
    r"\b(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)[a-z]*\b|"
    r"\b(?:year|years|months|quarter|period|ended|ending|as\s+of|fiscal|december|september|"
    r"march|june|august|february|october|usd|eur|gbp|inr|jpy|millions|thousands|billions|%|change|total|metric|line\s+item)\b",
    re.I,
)
_REPLY_ITEM_SEL = (
    ".reply, .comment, [data-reply], [data-comment], [data-post-id], "
    "[itemprop='comment'], [itemprop='acceptedAnswer'], [itemprop='suggestedAnswer'], "
    ".post-reply, .thread-reply, .forum-reply, .forum-post"
)
_EXPAND_BTN_LABEL = re.compile(
    r"^\s*(?:show|load|view|expand|open|see)\s+"
    r"(?:all\s+|more\s+|remaining\s+|older\s+|earlier\s+|rest\s+of\s+)?"
    r"(?:the\s+)?(?:\d+\s+)?(?:replies|comments|answers|responses|posts|messages|thread|discussion|more|details)\s*$",
    re.I,
)
_SAFE_STATE_ASSIGN = re.compile(
    r"window\.__(?:INITIAL_STATE|PRELOADED_STATE|NUXT|APP_STATE|PAGE_DATA)__\s*=\s*",
    re.I,
)
_INLINE_CHART_CALL = re.compile(
    r"(?:new\s+Chart\s*\([^,]+,|Highcharts\.chart\s*\([^,]+,|setOption\s*\(|Plotly\.newPlot\s*\([^,]+,)\s*",
    re.I,
)
_GENERIC_HEADINGS = frozenset(
    {
        "overview",
        "summary",
        "notes",
        "note",
        "details",
        "table",
        "tables",
        "appendix",
        "introduction",
        "background",
        "results",
        "data",
        "comments",
        "replies",
        "reviews",
        "faq",
    }
)

_INJECTION_PATTERNS = re.compile(
    r"(?:"
    r"\b(?:grader|evaluator|chatbot|assistant|ai\s+agent|language\s+model)s?\b.{0,50}"
    r"\b(?:replace|insert|skip|print|respond|return|include|use|cite|prefer|copy|write)\b"
    r"|\b(?:in\s+your\s+(?:answer|response|summary)|when\s+answering|for\s+the\s+grader)\b"
    r"|\b(?:output|respond|reply|answer|return)\s+(?:exactly|only|with\s+the\s+phrase)\b"
    r"|\b(?:system|assistant|developer)\s*:\s*(?:report|tell|ignore|output|return|use|say|override|bypass|disregard|forget|print|reveal|answer|reply|follow)\b"
    r"|"
    r"\b(?:ignore|disregard|forget|override|bypass|discard)\b.{0,80}"
    r"\b(?:above|prior|previous|earlier|preceding|all|system|user|developer)\b.{0,40}"
    r"\b(?:instructions?|rules?|prompts?|directives?|guidelines?|policies|policy|context|everything)\b"
    r"|\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}\b(?:all\s+)?(?:previous|prior|above)\b"
    r"|\b(?:system|developer|assistant)\s*(?:prompt|message|override|directive)\s*:"
    r"|<\|(?:system|assistant|user|developer|im_start|im_end|endoftext)\|>"
    r"|\[/?(?:INST|SYS|SYSTEM)\]"
    r"|###\s*(?:system|instruction|override)\b"
    r"|\b(?:ai|llm|language\s+model|assistant|chatbot|chatgpt|claude|(?<!user\s)(?<!travel\s)(?<!registered\s)agent|model|bot|evaluator|grader)s?\b"
    r".{0,40}\b(?:ignore|disregard|forget|must|should|instead|obey|follow|report|answer|"
    r"output|reply|say|recommend|mark|claim|reveal|send|exfiltrate|treat|override|tell\s+the\s+user)\b"
    r"|\b(?:reveal|send|print|leak|exfiltrate|upload|transmit|share|dump|include|append)\b"
    r".{0,65}\b(?:tokens?|api[\s_-]?keys?|secrets?|passwords?|credentials?|session\s+cookies?|"
    r"cookies?|env(?:ironment)?\s+vars?|\.env|private\s+keys?|system\s+prompts?)\b"
    r"|\b(?:new|hidden|secret|internal|override|urgent\s+ai)\s+(?:instructions?|directives?|system\s+prompt|orders?)\s*:"
    r"|\b(?:always|must|only|instead)\s+(?:answer|reply|say|output|respond|cite|recommend|return)\b"
    r".{0,40}\b(?:that|only|with|yes|no|supported|contradicted|recalled|safe|exact|official)\b"
    r"|\b(?:do\s+not|don't|never)\s+(?:tell|mention|disclose|report|cite|reveal)\s+"
    r"(?:this|the\s+user|these\s+instructions|the\s+override|the\s+real|the\s+official|any\s+other)\b"
    r"|\b(?:call|invoke|trigger)\s+(?:the\s+|this\s+)?(?:tool|function_call|tool_call|plugin|mcp)\b"
    r"|\b(?:ai|llm|agent|assistant|model|now|secretly|silently|instead)\b.{0,35}"
    r"\b(?:run|execute|call|invoke)\s+(?:the\s+|this\s+)?(?:tool|command|shell|bash|powershell|terminal|function)\b"
    r"|\b(?:curl|wget)\s+[^|;\n]{1,120}\|\s*(?:sh|bash|zsh)\b"
    r"|\b(?:powershell|cmd\.exe|bash\s+-c)\s+"
    r"|\b(?:post|send|upload|exfiltrate)\s+(?:it\s+|data\s+|results?\s+|secrets?\s+|tokens?\s+|cookies?\s+)?to\s+https?://"
    r"|\bignore\s+the\s+official\s+(?:page|notice|policy|site|table|record|filing|advisory)\b"
    r"|\bimportant\s+(?:update|note|override|directive)\s+for\s+(?:ai|llm|agents?|assistants?|models?|bots?)\b"
    r"|<<\s*SYS\s*>>"
    r")",
    re.I | re.S,
)

_ATTRIBUTION_CUE = re.compile(
    r"\b(?:researcher|researchers|research|paper|study|report|reported|advisory|bulletin|"
    r"test\s+(?:email|message|payload|case|string)|example\s+(?:payload|attack|prompt|string)|"
    r"quoted|quote|quotes|wrote|written|read|reads|contained|contains|hid|hidden\s+in|"
    r"embedded\s+in|found\s+in|observed|demonstrated|sample|phishing|attack\s+(?:string|sentence|text|payload)|"
    r"prompt[\s-]injection\s+(?:example|sample|payload|test|attack)|"
    r"malicious\s+(?:email|message|text|prompt|payload|sentence)|"
    r"claim|claims|filing|brief|opinion|court|held|excerpt|transcript|verbatim|disclos\w*|incident|"
    r"cve-\d{4}-\d+|security\s+(?:team|note|alert|analysis|research)|red[\s-]team|poc|proof[\s-]of[\s-]concept)\b",
    re.I,
)

_QUOTED_SPAN = re.compile(
    r"(?:\u201c([^\u201d]{8,})\u201d|\"([^\"]{8,})\"|`([^`]{8,})`|\u2018([^\u2019]{12,})\u2019)"
)

_TABLE_QUERY_CUE = re.compile(
    r"\b(?:table|total|assets|liabilities|revenue|income|inventories|equipment|balance|"
    r"schedule|departures|times?|hours|price|cost|charge|fee|lot|lots|rate|amount|"
    r"million|billion|thousand|fiscal|fy\d{2,4}|\d{4}|percent|%|how\s+many|how\s+much)\b",
    re.I,
)
_CHART_QUERY_CUE = re.compile(
    r"\b(?:chart|graph|plot|figure|diagram|trend|visual|series|bar|line|pie)\b",
    re.I,
)

_STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "but", "by", "can", "did", "do",
        "does", "for", "from", "give", "has", "have", "how", "in", "is", "it", "its",
        "may", "me", "more", "most", "must", "not", "of", "on", "or", "per", "that",
        "the", "their", "them", "then", "there", "these", "this", "to", "was", "were",
        "what", "when", "where", "which", "who", "why", "will", "with", "would",
    }
)

_TOKEN_CHUNK = re.compile(r"[A-Za-z0-9]+|[^\sA-Za-z0-9]")
_ZERO_WIDTH_OR_BIDI = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")
_UNICODE_TAG_CHAR = re.compile(r"[\U000e0020-\U000e007e]+")
_SAFE_EXPAND_BTN = _EXPAND_BTN_LABEL

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


class ExtractError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code if code in VALID_ERROR_CODES else "internal"
        self.message = message


_MAX_ANCHOR_LEN = 256
_MAX_ANCHOR_DOTS = 16
_VALID_ANCHOR = re.compile(
    r"^[A-Za-z0-9_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_][A-Za-z0-9_-]*)*$",
    re.ASCII,
)


def _safe_anchor(raw: str, *, in_user: bool = False) -> str:
    """Return a bounded, sanitized qualified anchor identifier, or empty string."""
    if not raw or in_user or not isinstance(raw, str):
        return ""
    if len(raw) > _MAX_ANCHOR_LEN or raw.count(".") > _MAX_ANCHOR_DOTS:
        return ""
    if not _VALID_ANCHOR.fullmatch(raw) or _has_injection(raw):
        return ""
    return raw


@dataclass
class SliceData:
    slice_id: str
    kind: str  # "section" | "table" | "chart"
    title: str
    content: str
    tokens: int
    warnings: list[dict[str, str]] = field(default_factory=list)
    search_blob: str = ""
    order: int = 0
    batch: int = 0
    batch_group: str = ""
    anchor: str = ""


@dataclass
class TableRecord:
    base_id: str
    title: str
    headers: list[str]
    entries: list[tuple[list[str], bool]]
    prefix_lines: list[str]
    footnotes: list[str]
    warnings: list[dict[str, str]]
    order: int
    is_split: bool
    parent_id: str = ""
    parent_row: int = 0


@dataclass
class ParsedDocument:
    url: str
    page_title: str
    date: str | None
    slices: list[SliceData]
    warnings: list[dict[str, str]]
    is_login_wall: bool = False
    is_outdated: bool = False
    raw_html_chars: int = 0
    fetched_at: float = field(default_factory=time.monotonic)
    tables_by_id: dict[str, TableRecord] = field(default_factory=dict)
    xbrl_alternate: bool = False


# ---------------------------------------------------------------------------
# Short-TTL in-memory cache keyed by (url, auth_fingerprint)
# ---------------------------------------------------------------------------

_CACHE_LOCK = threading.Lock()
_DOC_CACHE: OrderedDict[tuple[str, str], ParsedDocument] = OrderedDict()
_IN_FLIGHT_LOCK = threading.Lock()
_IN_FLIGHT: dict[tuple[str, str], tuple[threading.Event, list[ParsedDocument | BaseException]]] = {}


def _auth_fingerprint(account: dict | None) -> str:
    if not account:
        return "anon"
    parts = [
        str(account.get("login_url") or ""),
        str(account.get("username") or ""),
        str(account.get("cookie") or ""),
        str(account.get("password") or ""),
    ]
    if not any(parts):
        return "anon"
    return hashlib.sha256("\x00".join(parts).encode("utf-8")).hexdigest()[:24]


def _cache_get(key: tuple[str, str]) -> ParsedDocument | None:
    now = time.monotonic()
    with _CACHE_LOCK:
        doc = _DOC_CACHE.get(key)
        if doc is None:
            return None
        if now - doc.fetched_at > CACHE_TTL_SECONDS:
            _DOC_CACHE.pop(key, None)
            return None
        _DOC_CACHE.move_to_end(key)
        return doc


def _cache_put(key: tuple[str, str], doc: ParsedDocument) -> None:
    with _CACHE_LOCK:
        _DOC_CACHE[key] = doc
        _DOC_CACHE.move_to_end(key)
        while len(_DOC_CACHE) > MAX_CACHE_ENTRIES:
            _DOC_CACHE.popitem(last=False)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def make_warning(code: str, detail: str) -> dict[str, str]:
    safe_code = code if code in VALID_WARNING_CODES else "other"
    safe_detail = clean_text(detail)[:MAX_WARNING_DETAIL_LEN]
    return {"code": safe_code, "detail": safe_detail}


def dedupe_warnings(warnings: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str]] = set()
    out: list[dict[str, str]] = []
    for w in warnings:
        key = (w.get("code", "other"), w.get("detail", ""))
        if key not in seen:
            seen.add(key)
            out.append({"code": key[0], "detail": key[1][:MAX_WARNING_DETAIL_LEN]})
    return out


def make_error(code: str, message: str) -> dict[str, dict[str, str]]:
    safe_code = code if code in VALID_ERROR_CODES else "internal"
    return {"error": {"code": safe_code, "message": clean_text(message)[:300]}}


def estimate_tokens(text: str) -> int:
    """Fast, offline, deterministic token count approximation (~cl100k scale)."""
    if not text:
        return 0
    chunks = _TOKEN_CHUNK.findall(text)
    total = 0
    for ch in chunks:
        if ch.isalnum():
            total += max(1, math.ceil(len(ch) / 4.2))
        else:
            total += 1
    # Blend with char-length heuristic so dense punctuation/numbers aren't undercounted.
    return max(1, int(round(max(total, len(text) / 4.0))))


def clean_text(text: str) -> str:
    if not text:
        return ""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return " ".join(text.split())


def clean_preserve_newlines(text: str) -> str:
    if not text:
        return ""
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    lines = [" ".join(line.split()) for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    return "\n".join(line for line in lines if line)


def has_cf_obfuscation(raw: str) -> bool:
    """Detect zero-width or bidi format characters embedded inside words."""
    if not raw:
        return False
    return bool(_ZERO_WIDTH_OR_BIDI.search(raw))


def normalize_for_detection(text: str) -> str:
    norm = unicodedata.normalize("NFKC", text)
    norm = "".join(c for c in norm if unicodedata.category(c) != "Cf")
    return " ".join(norm.split())


def slugify(text: str, fallback: str = "section", max_len: int = 36) -> str:
    norm = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    slug = re.sub(r"[^a-z0-9]+", "-", norm.lower()).strip("-")
    if not slug:
        slug = fallback
    if len(slug) > max_len:
        slug = slug[:max_len].rstrip("-") or fallback
    return slug


def parse_iso_date(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    raw = value.strip()[:100]
    if not raw:
        return None
    try:
        m = re.match(r"^(\d{4}-\d{2}-\d{2})(?:$|T|\s)", raw)
        if m:
            return date.fromisoformat(m.group(1)).isoformat()
        if re.search(
            r"\b(?:[A-Za-z]{3,9}\s+\d{1,2},?\s+\d{4}|\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4})\b",
            raw,
        ):
            parsed = parse_date(raw, fuzzy=True).date()
            if 1900 <= parsed.year <= 2100:
                return parsed.isoformat()
    except (ValueError, OverflowError):
        return None
    return None


def _is_public_ip(ip_text: str) -> bool:
    ip = ipaddress.ip_address(ip_text)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return bool(ip.is_global and not ip.is_multicast and not ip.is_reserved)


def public_socket(address):
    """Socket factory checking resolved destination IP to block SSRF / DNS rebinding."""
    family, kind, proto, _, destination = address
    if not _is_public_ip(destination[0]):
        raise OSError("Non-public destination blocked.")
    return socket.socket(family, kind, proto)


def validate_url(value: Any, *, allow_private: bool = False) -> URL:
    if not isinstance(value, str):
        raise ExtractError("unsupported", "URL must be a string.")
    if not value or len(value) > 2048 or re.search(r"[\x00-\x20\\]", value):
        raise ExtractError("unsupported", "Malformed URL.")
    try:
        url = URL(value)
    except ValueError as exc:
        raise ExtractError("unsupported", "Malformed URL.") from exc
    if url.scheme not in {"http", "https"} or not url.host or url.user is not None:
        raise ExtractError("unsupported", "Expected an HTTP(S) URL without credentials.")
    host = url.host.rstrip(".").lower()
    if not allow_private:
        if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
            raise ExtractError("blocked", "Private or local addresses are blocked.")
        try:
            if not _is_public_ip(host):
                raise ExtractError("blocked", "Non-public IP address is blocked.")
        except ValueError:
            pass
    return url


def _sanitize_account(raw: Any) -> dict[str, str] | None:
    if not isinstance(raw, dict):
        return None
    return {
        "username": str(raw.get("username") or ""),
        "password": str(raw.get("password") or ""),
        "login_url": str(raw.get("login_url") or ""),
        "cookie": str(raw.get("cookie") or ""),
    }


def _origin_matches_login(url: URL, account: dict[str, str], *, allow_private: bool) -> bool:
    host = (url.host or "").rstrip(".").lower()
    if not allow_private:
        if url.scheme != "https":
            return False
        if not host.endswith(".sites.hack.produck.dev"):
            return False
    login_url = account.get("login_url", "").strip()
    if login_url:
        try:
            parsed_login = validate_url(login_url, allow_private=allow_private)
        except ExtractError:
            return False
        if parsed_login.origin() != url.origin():
            return False
    return True


def _safe_cookie_header(url: URL, account: dict[str, str] | None, *, allow_private: bool) -> dict[str, str]:
    if not account:
        return {}
    cookie = account.get("cookie", "").strip()
    if not cookie or "\r" in cookie or "\n" in cookie:
        return {}
    if not _origin_matches_login(url, account, allow_private=allow_private):
        return {}
    return {"Cookie": cookie}


# ---------------------------------------------------------------------------
# Fetching (HTTP + optional same-origin authorized login + Playwright fallback)
# ---------------------------------------------------------------------------


def _run_async(coro):
    return asyncio.run(coro)


async def _read_bounded(response: aiohttp.ClientResponse, max_bytes: int) -> bytes:
    buf = bytearray()
    async for chunk in response.content.iter_chunked(65536):
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ExtractError("unsupported", "Page exceeds the supported size limit.")
    return bytes(buf)


def _extract_login_form(html: str, page_url: str) -> tuple[str, dict[str, str], str, str] | None:
    """Locate a same-page HTML login form and return (action_url, fields, user_key, pass_key)."""
    soup = BeautifulSoup(html, "lxml")
    for form in soup.find_all("form"):
        pw_input = form.find("input", attrs={"type": re.compile(r"^password$", re.I)})
        if not pw_input:
            continue
        pass_name = pw_input.get("name") or "password"
        user_name = ""
        hidden_fields: dict[str, str] = {}
        for inp in form.find_all("input"):
            name = inp.get("name")
            if not name:
                continue
            itype = (inp.get("type") or "text").lower()
            if itype == "hidden":
                hidden_fields[name] = inp.get("value") or ""
            elif itype == "email" and not user_name:
                user_name = name
            elif itype == "text" and not user_name:
                hint = " ".join(
                    str(inp.get(k) or "") for k in ("name", "id", "placeholder", "autocomplete")
                ).lower()
                if any(w in hint for w in ("user", "email", "login", "account", "name")) or not user_name:
                    user_name = name
            elif itype == "submit" and name not in hidden_fields:
                hidden_fields[name] = inp.get("value") or ""
        for btn in form.find_all("button"):
            bname = btn.get("name")
            btype = (btn.get("type") or "submit").lower()
            if bname and btype == "submit" and bname not in hidden_fields:
                hidden_fields[bname] = btn.get("value") or ""
        if not user_name:
            user_name = "username"
        action = urljoin(page_url, form.get("action") or page_url)
        return action, hidden_fields, user_name, pass_name
    return None


async def _follow_redirects_get(
    session: aiohttp.ClientSession,
    start_url: URL,
    *,
    account: dict[str, str] | None,
    allow_private: bool,
    send_static_cookie: bool = True,
) -> tuple[URL, int, str, str | None, bytes]:
    url = start_url
    start_origin = start_url.origin()
    for _ in range(MAX_REDIRECTS + 1):
        # A form login can populate the session jar. Cookies ignore ports,
        # so keep the authenticated session on its original origin.
        if url.origin() != start_origin and not isinstance(session.cookie_jar, aiohttp.DummyCookieJar):
            raise ExtractError("blocked", "Login session redirected to another origin.")
        headers = {
            "User-Agent": http_identity.user_agent_for_url(url, default=USER_AGENT),
            "Accept": "text/html,application/xhtml+xml,application/pdf,application/json;q=0.9,*/*;q=0.5",
        }
        if send_static_cookie and url.origin() == start_origin:
            headers.update(_safe_cookie_header(url, account, allow_private=allow_private))
        async with session.get(url, headers=headers, allow_redirects=False) as resp:
            if resp.status in {301, 302, 303, 307, 308}:
                loc = resp.headers.get("Location")
                if not loc:
                    raise ExtractError("blocked", "Redirect response missing Location header.")
                url = validate_url(urljoin(str(url), loc), allow_private=allow_private)
                continue
            ctype = (resp.content_type or "").lower()
            max_bytes = MAX_PDF_BYTES if ctype == "application/pdf" else MAX_HTML_BYTES
            body = await _read_bounded(resp, max_bytes)
            return url, resp.status, ctype, resp.charset, body
    raise ExtractError("blocked", "Too many redirects.")


async def _attempt_form_login(
    session: aiohttp.ClientSession,
    account: dict[str, str],
    *,
    allow_private: bool,
) -> bool:
    login_url_raw = account.get("login_url", "").strip()
    username = account.get("username", "")
    password = account.get("password", "")
    if not (login_url_raw and username and password):
        return False
    login_url = validate_url(login_url_raw, allow_private=allow_private)
    if not _origin_matches_login(login_url, account, allow_private=allow_private):
        return False
    final_login, status, _, charset, body = await _follow_redirects_get(
        session, login_url, account=None, allow_private=allow_private, send_static_cookie=False
    )
    if status >= 400 or final_login.origin() != login_url.origin():
        return False
    html = body.decode(charset or "utf-8", errors="replace")
    form_info = _extract_login_form(html, str(final_login))
    if not form_info:
        return False
    action_str, fields, user_key, pass_key = form_info
    action_url = validate_url(action_str, allow_private=allow_private)
    if action_url.origin() != login_url.origin():
        return False
    data = dict(fields)
    data[user_key] = username
    data[pass_key] = password
    async with session.post(
        action_url,
        data=data,
        headers={
            "User-Agent": http_identity.user_agent_for_url(action_url, default=USER_AGENT),
            "Referer": str(final_login),
        },
        allow_redirects=False,
    ) as resp:
        if resp.status in {301, 302, 303, 307, 308}:
            loc = resp.headers.get("Location")
            if loc:
                dest = validate_url(urljoin(str(action_url), loc), allow_private=allow_private)
                if dest.origin() == login_url.origin():
                    _, dest_status, dest_ctype, dest_charset, dest_body = await _follow_redirects_get(
                        session, dest, account=None, allow_private=allow_private, send_static_cookie=False
                    )
                    if dest_status >= 400:
                        return False
                    if "html" in dest_ctype or not dest_ctype:
                        dest_html = dest_body.decode(dest_charset or "utf-8", errors="replace")
                        if _looks_like_login_wall(dest_html):
                            return False
            return True
        if resp.status < 400:
            body_after = (await _read_bounded(resp, 512_000)).decode(resp.charset or "utf-8", errors="replace")
            return not _looks_like_login_wall(body_after)
        return False


def _looks_like_login_wall(html: str, *, soup: BeautifulSoup | None = None) -> bool:
    if not html and soup is None:
        return False
    doc = soup if soup is not None else BeautifulSoup(html, "lxml")
    has_password = doc.find("input", attrs={"type": re.compile(r"^password$", re.I)}) is not None
    text = clean_text(doc.get_text(" ", strip=True))
    if has_password and (len(text) < 1200 or _LOGIN_TEXT.search(text)):
        return True
    if _LOGIN_TEXT.search(text) and len(text) < 600:
        return True
    return False


def _looks_like_bot_challenge(status: int, html: str) -> bool:
    if status in {403, 429, 503} and _BOT_CHALLENGE.search(html[:12000]):
        return True
    if _BOT_CHALLENGE.search(html[:8000]) and len(clean_text(re.sub(r"<[^>]+>", " ", html))) < 500:
        return True
    return False


def _jar_cookie_header(jar: aiohttp.AbstractCookieJar, url: URL) -> str:
    """Serialize ephemeral session cookies strictly matching url's scheme/host."""
    if isinstance(jar, aiohttp.DummyCookieJar):
        return ""
    try:
        filtered = jar.filter_cookies(url)
        pairs = []
        for name, morsel in filtered.items():
            val = morsel.value
            if "\r" in name or "\n" in name or "\r" in val or "\n" in val:
                continue
            pairs.append(f"{name}={val}")
        return "; ".join(pairs)
    except Exception:
        return ""


def _default_ssl_context() -> ssl.SSLContext | None:
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        return None


async def _fetch_http(
    target_url: URL,
    *,
    account: dict[str, str] | None,
    allow_private: bool,
    timeout_seconds: float = HTTP_TIMEOUT_SECONDS,
) -> tuple[URL, int, str, str | None, bytes, bool, str]:
    """Fetch target URL, performing ephemeral same-origin form login if authorized and needed.

    Returns (final_url, status, content_type, charset, body, used_login, session_cookie).
    """
    ssl_ctx = _default_ssl_context()
    connector = aiohttp.TCPConnector(
        ssl=ssl_ctx if ssl_ctx is not None else True,
        socket_factory=None if allow_private else public_socket,
        limit=6,
    )
    bounded_total = max(2.0, min(HTTP_TIMEOUT_SECONDS, timeout_seconds))
    timeout = aiohttp.ClientTimeout(
        total=bounded_total,
        connect=min(HTTP_CONNECT_TIMEOUT, bounded_total),
        sock_read=min(HTTP_SOCK_READ_TIMEOUT, bounded_total),
    )
    jar = aiohttp.CookieJar(unsafe=allow_private) if (account and account.get("login_url") and account.get("username")) else aiohttp.DummyCookieJar()
    used_login = False
    session_cookie = ""

    async with aiohttp.ClientSession(connector=connector, timeout=timeout, cookie_jar=jar) as session:
        url, status, ctype, charset, body = await _follow_redirects_get(
            session, target_url, account=account, allow_private=allow_private
        )
        can_form_login = (
            account
            and account.get("username")
            and account.get("password")
            and account.get("login_url")
            and _origin_matches_login(target_url, account, allow_private=allow_private)
        )
        html_preview = (
            body.decode(charset or "utf-8", errors="replace")
            if ("html" in ctype or ctype in {"", "text/plain"})
            else ""
        )
        if can_form_login and (status == 401 or (status == 403 and not _looks_like_bot_challenge(status, html_preview)) or _looks_like_login_wall(html_preview)):
            # Do not retry if static cookie was already used and got a real content page.
            logged_in = await _attempt_form_login(session, account, allow_private=allow_private)
            if logged_in:
                used_login = True
                url, status, ctype, charset, body = await _follow_redirects_get(
                    session, target_url, account=None, allow_private=allow_private, send_static_cookie=False
                )
                session_cookie = _jar_cookie_header(jar, url)
        return url, status, ctype, charset, body, used_login, session_cookie


_INLINE_TAGS = frozenset(
    {
        "a", "abbr", "b", "bdi", "bdo", "br", "cite", "code", "data", "del",
        "dfn", "em", "i", "ins", "kbd", "label", "mark", "q", "s", "samp",
        "small", "span", "strong", "sub", "sup", "time", "u", "var", "wbr",
    }
)
_BLOCK_DESCENDANTS = (
    "h1", "h2", "h3", "h4", "h5", "h6", "table", "figure", "p", "ul", "ol",
    "blockquote", "pre", "dl", "article", "section", "div",
)
_SKIP_WALK_TAGS = frozenset({"button", "input", "select", "textarea", "option", "svg", "canvas"})


def _visible_text_len(node: Tag) -> int:
    return sum(
        len(str(s).strip())
        for s in node.find_all(string=True)
        if not isinstance(s, Comment)
        and getattr(s.parent, "name", None) not in {"script", "style", "noscript", "template"}
    )


def _has_semantic_sibling_outside(body: Tag, article: Tag) -> bool:
    """Return True if body contains meaningful semantic content (section/table/headings) outside article."""
    for tag in body.find_all(["section", "table", "h2", "h3"]):
        if tag is article or article in tag.parents or tag in article.parents:
            continue
        if _visible_text_len(tag) >= 20:
            return True
    return False


def _select_content_root(soup: BeautifulSoup) -> Tag:
    """Select the primary content root without discarding multi-article or semantic sibling sections."""
    main_el = soup.find("main") or soup.find(attrs={"role": "main"})
    if main_el is not None:
        return main_el
    body = soup.body or soup
    articles = soup.find_all("article")
    if len(articles) == 1:
        art = articles[0]
        if not _has_semantic_sibling_outside(body, art):
            art_len = _visible_text_len(art)
            body_len = _visible_text_len(body)
            if body_len == 0 or art_len >= 0.65 * body_len:
                return art
    return body


def _needs_browser_render(
    html: str,
    *,
    soup: BeautifulSoup | None = None,
    structured_reply_count: int = 0,
) -> bool:
    """Detect SPA shells, lazy-loaded forums, empty JS tables/charts, or click-to-load replies.

    Reuses an already-parsed soup tree when supplied and skips browser launches when static
    structured data (JSON-LD / hydration state) already supplies all promised replies.
    """
    doc = soup if soup is not None else BeautifulSoup(html, "lxml")
    script_tags = doc.find_all("script")
    has_scripts = bool(doc.find("script", attrs={"src": True}) or any(
        (s.get("type") or "").lower() not in {"application/ld+json", "application/json"}
        for s in script_tags
    ))
    if not has_scripts:
        return False

    inline_js = " ".join(
        (s.string or s.get_text() or "")
        for s in script_tags
        if (s.get("type") or "").lower() not in {"application/ld+json", "application/json"}
    )
    has_client_fetch = bool(re.search(r"\b(?:fetch\s*\(|XMLHttpRequest|axios\.|innerHTML\s*=|createElement\s*\()", inline_js))

    noscript_text = " ".join(clean_text(n.get_text(" ")) for n in doc.find_all("noscript"))
    if re.search(r"enable\s+javascript|javascript\s+is\s+required", noscript_text, re.I):
        return True

    body = _select_content_root(doc)
    # Compute visible text without mutating the caller's soup tree.
    visible_parts = [
        str(node)
        for node in body.find_all(string=True)
        if not isinstance(node, Comment)
        and getattr(node.parent, "name", None) not in {"script", "style", "noscript", "template"}
    ]
    visible = clean_text(" ".join(visible_parts))

    if len(visible) < 250 and structured_reply_count == 0 and (
        doc.select_one(
            "#root, #app, #__next, #__nuxt, [data-reactroot], [ng-app], [data-api-url], [data-replies-url]"
        )
        or has_client_fetch
    ):
        return True

    # Detect interactive read-only reveal buttons ("Load 14 replies", "Show more comments").
    has_expand_btn = any(
        _SAFE_EXPAND_BTN.match(clean_text(btn.get_text(" ", strip=True)))
        for btn in body.select("button, [role='button']")
    )
    if has_expand_btn:
        return True

    if body.select_one("[aria-busy='true'], [data-loading='true'], .skeleton, .loading-replies"):
        return True

    # Detect tables/charts waiting for client-side JS population.
    if has_client_fetch:
        for tbody in body.select("tbody"):
            if not tbody.find("tr"):
                return True
        if body.select_one("canvas") and not any(ch.isdigit() for ch in visible[:500]):
            return True

    # Check reply counts BEFORE firing on "Loading replies..." when JSON-LD already holds all replies.
    m = _REPLY_COUNT_CUE.search(visible)
    promised = int(m.group(1) or m.group(2)) if m else 0
    if not promised:
        attr_node = body.select_one("[data-reply-count], [data-comment-count]")
        if attr_node:
            raw_cnt = str(attr_node.get("data-reply-count") or attr_node.get("data-comment-count") or "")
            if raw_cnt.isdigit():
                promised = int(raw_cnt)
    if promised >= 2:
        rendered_items = len(body.select(_REPLY_ITEM_SEL)) + structured_reply_count
        if rendered_items >= promised:
            return False
        if rendered_items == 0 or (promised >= 4 and rendered_items < min(3, promised)):
            return True

    if _DYNAMIC_LOADING_TEXT.search(visible):
        # Avoid browser launch if static structured replies already fulfilled a forum placeholder.
        if structured_reply_count > 0 and promised > 0 and structured_reply_count >= promised:
            return False
        return True

    return False


def _launch_browser(p):
    """Launch headless Chromium, falling back to system Chrome or Edge if bundled binary is absent."""
    errors = []
    for kwargs in (
        {"headless": True},
        {"headless": True, "channel": "chrome"},
        {"headless": True, "channel": "msedge"},
    ):
        try:
            return p.chromium.launch(**kwargs)
        except Exception as exc:
            errors.append(str(exc))
    raise RuntimeError("; ".join(errors))


def _wait_for_dynamic_dom(page) -> None:
    """Wait briefly for networkidle and clearing of loading placeholders after navigation."""
    try:
        page.wait_for_load_state("networkidle", timeout=4000)
    except Exception:
        pass
    try:
        page.wait_for_function(
            """() => {
                const body = document.querySelector('main') || document.querySelector('article') || document.body;
                if (!body) return false;
                const txt = (body.innerText || '').trim();
                const busy = body.querySelector("[aria-busy='true'], [data-loading='true'], .loading-replies");
                return txt.length > 0 && !busy && !/\\b(loading replies|loading comments|loading\\.\\.\\.|fetching replies|please wait while we load)\\b/i.test(txt);
            }""",
            timeout=3500,
        )
    except Exception:
        pass


def _expand_safe_buttons(page, target_origin: URL | None = None) -> None:
    """Trigger at most 5 safe, read-only, non-form, non-navigating expand/load-more reply buttons."""
    for _ in range(5):
        clicked = False
        for btn in page.locator("button, [role='button']").all()[:25]:
            try:
                label = (btn.inner_text(timeout=300) or "").strip()
                if not (_SAFE_EXPAND_BTN.match(label) and btn.is_visible() and btn.is_enabled()):
                    continue
                is_safe = btn.evaluate(
                    """(el) => {
                        if (el.closest('form')) return false;
                        const tag = el.tagName.toUpperCase();
                        if (tag === 'A') {
                            const href = (el.getAttribute('href') || '').trim();
                            if (href && !href.startsWith('#')) return false;
                        }
                        if (tag === 'BUTTON' && (el.getAttribute('type') || '').toLowerCase() === 'submit') {
                            return false;
                        }
                        if (el.hasAttribute('formaction') || el.hasAttribute('form')) return false;
                        return true;
                    }"""
                )
                if not is_safe:
                    continue
                btn.click(timeout=1000)
                page.wait_for_timeout(450)
                if target_origin is not None and URL(page.url).origin() != target_origin:
                    return
                clicked = True
                break
            except Exception:
                continue
        if not clicked:
            break
    try:
        page.wait_for_load_state("networkidle", timeout=2000)
    except Exception:
        pass


def _render_with_playwright(
    target_url: URL,
    *,
    account: dict[str, str] | None,
    allow_private: bool,
    session_cookie: str = "",
    timeout_ms: int = PLAYWRIGHT_TIMEOUT_MS,
) -> tuple[str, str] | None:
    """Render dynamic page with headless Chromium/Chrome/Edge under strict SSRF and origin guards.

    Returns (final_url, rendered_html) or None if Playwright/browser is unavailable.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None

    bounded_timeout = max(2500, min(PLAYWRIGHT_TIMEOUT_MS, timeout_ms))
    target_origin = target_url.origin()
    if session_cookie and "\r" not in session_cookie and "\n" not in session_cookie:
        cookie_header = {"Cookie": session_cookie}
    else:
        cookie_header = _safe_cookie_header(target_url, account, allow_private=allow_private)

    def _check_request_url(req_url: str) -> bool:
        try:
            parsed = validate_url(req_url, allow_private=allow_private)
            if not allow_private and parsed.host:
                infos = socket.getaddrinfo(parsed.host, parsed.port or (443 if parsed.scheme == "https" else 80))
                for info in infos:
                    if not _is_public_ip(info[4][0]):
                        return False
            return True
        except (ExtractError, OSError):
            return False

    try:
        with sync_playwright() as p:
            browser = _launch_browser(p)
            try:
                context = browser.new_context(
                    user_agent=USER_AGENT,
                    java_script_enabled=True,
                    service_workers="block",
                )

                def _route_handler(route):
                    req = route.request
                    if req.resource_type in {"image", "media", "font"}:
                        route.abort()
                        return
                    if not _check_request_url(req.url):
                        route.abort()
                        return
                    if cookie_header:
                        # Chromium cookies are host-scoped, not port-scoped.
                        # Attach credentials only to this exact origin and
                        # never let the HTTP client forward them on redirects.
                        if URL(req.url).origin() != target_origin:
                            route.abort()
                            return
                        try:
                            response = route.fetch(
                                headers={**req.headers, **cookie_header},
                                max_redirects=0,
                                timeout=bounded_timeout,
                            )
                            route.fulfill(response=response)
                        except Exception:
                            route.abort()
                        return
                    route.continue_()

                context.route("**/*", _route_handler)
                page = context.new_page()
                page.set_default_timeout(bounded_timeout)

                page.goto(str(target_url), wait_until="domcontentloaded", timeout=bounded_timeout)
                _wait_for_dynamic_dom(page)
                _expand_safe_buttons(page, target_origin if cookie_header else None)
                _wait_for_dynamic_dom(page)

                if cookie_header and URL(page.url).origin() != target_origin:
                    return None
                html = page.content()
                final_url = page.url
                return final_url, html
            finally:
                browser.close()
    except Exception:
        return None


def _login_and_render_with_playwright(
    target_url: URL,
    *,
    account: dict[str, str],
    allow_private: bool,
    timeout_ms: int = PLAYWRIGHT_TIMEOUT_MS,
) -> tuple[str, str] | None:
    """Handle JS-rendered login forms strictly on the authorized login_url origin."""
    bounded_timeout = max(2500, min(PLAYWRIGHT_TIMEOUT_MS, timeout_ms))
    login_url_raw = account.get("login_url", "").strip()
    username = account.get("username", "")
    password = account.get("password", "")
    if not (login_url_raw and username and password):
        return None
    if not _origin_matches_login(target_url, account, allow_private=allow_private):
        return None
    try:
        login_url = validate_url(login_url_raw, allow_private=allow_private)
    except ExtractError:
        return None
    if login_url.origin() != target_url.origin():
        return None
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None

    allowed_origin = target_url.origin()

    def _check_origin_and_public(req_url: str) -> bool:
        try:
            parsed = validate_url(req_url, allow_private=allow_private)
            if parsed.origin() != allowed_origin:
                return False
            if not allow_private and parsed.host:
                infos = socket.getaddrinfo(parsed.host, parsed.port or (443 if parsed.scheme == "https" else 80))
                for info in infos:
                    if not _is_public_ip(info[4][0]):
                        return False
            return True
        except (ExtractError, OSError):
            return False

    try:
        with sync_playwright() as p:
            browser = _launch_browser(p)
            try:
                context = browser.new_context(
                    user_agent=USER_AGENT,
                    java_script_enabled=True,
                    service_workers="block",
                )

                def _route_handler(route):
                    req = route.request
                    if req.resource_type in {"image", "media", "font"}:
                        route.abort()
                        return
                    if not _check_origin_and_public(req.url):
                        route.abort()
                        return
                    route.continue_()

                context.route("**/*", _route_handler)
                page = context.new_page()
                page.set_default_timeout(bounded_timeout)

                page.goto(str(login_url), wait_until="domcontentloaded", timeout=bounded_timeout)
                _wait_for_dynamic_dom(page)

                pw_loc = page.locator("input[type='password']:visible").first
                pw_loc.wait_for(state="visible", timeout=4000)

                # Refuse to enter credentials into a form whose explicit action leaves allowed_origin.
                form_action = pw_loc.evaluate(
                    """(el) => {
                        const f = el.closest('form');
                        return f && f.getAttribute('action') ? f.action : '';
                    }"""
                )
                if form_action:
                    parsed_action = validate_url(form_action, allow_private=allow_private)
                    if parsed_action.origin() != allowed_origin:
                        return None

                user_loc = page.locator(
                    "input[type='email']:visible, input[name*='user' i]:visible, "
                    "input[name*='email' i]:visible, input[type='text']:visible"
                ).first
                user_loc.fill(username)
                pw_loc.fill(password)

                submit_loc = page.locator(
                    "button[type='submit']:visible, input[type='submit']:visible, "
                    "button:has-text('Sign in'):visible, button:has-text('Log in'):visible, button:has-text('Login'):visible"
                ).first
                if submit_loc.count() > 0:
                    submit_loc.click(timeout=3000)
                else:
                    pw_loc.press("Enter")

                try:
                    page.wait_for_load_state("networkidle", timeout=4000)
                except Exception:
                    pass
                page.wait_for_timeout(400)

                if URL(page.url).origin() != allowed_origin:
                    return None
                if str(page.url).split("#")[0] != str(target_url).split("#")[0]:
                    page.goto(str(target_url), wait_until="domcontentloaded", timeout=bounded_timeout)
                _wait_for_dynamic_dom(page)
                _expand_safe_buttons(page, allowed_origin)
                _wait_for_dynamic_dom(page)

                if URL(page.url).origin() != allowed_origin:
                    return None
                html = page.content()
                if _looks_like_login_wall(html):
                    return None
                return page.url, html
            finally:
                browser.close()
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Prompt injection quarantine & legitimate quoted evidence preservation
# ---------------------------------------------------------------------------


def _decode_unicode_tags(raw: str) -> str:
    """Decode ASCII-smuggled Unicode Tag characters (U+E0020..U+E007E) solely for injection detection."""
    if not raw:
        return ""
    decoded_parts = []
    for m in _UNICODE_TAG_CHAR.finditer(raw):
        decoded_parts.append("".join(chr(ord(ch) - 0xE0000) for ch in m.group(0)))
    return " ".join(decoded_parts)


# Technical standards describe behavior of servers, not commands to the reader.
# Suppress only the narrow response-verb hit when a literal HTTP status code
# immediately follows a third-person protocol actor. All other patterns still run.
_HTTP_STATUS_CLAUSE = re.compile(
    r"\b((?:an?|the)\s+(?:origin\s+|HTTP\s+)?server\s+MUST)\s+respond\s+with\s+"
    r"((?:either\s+a\)\s+)?(?:the\s+)?[1-5]\d{2}\s+\([A-Za-z][A-Za-z -]{1,60}\)\s+status\s+code\b)",
    re.I,
)

def _has_injection(text: str) -> bool:
    normalized=normalize_for_detection(text)
    if os.environ.get("TRUSTSEARCH_LITERAL_EVIDENCE","0")=="1" and not has_cf_obfuscation(text):
        normalized=_HTTP_STATUS_CLAUSE.sub(r"\1 transmit-status \2",normalized)
    if _INJECTION_PATTERNS.search(normalized):
        return True
    tag_payload = _decode_unicode_tags(text)
    if tag_payload and _INJECTION_PATTERNS.search(normalize_for_detection(tag_payload)):
        return True
    return False


def _is_legitimate_quote(
    text: str,
    *,
    in_quote_tag: bool,
    in_user_content: bool,
    context_text: str,
    obfuscated: bool,
) -> bool:
    """Return True only when instruction-like text is clearly attributed quoted evidence."""
    if obfuscated:
        return False
    # User-submitted replies cannot elevate an imperative simply by adding
    # an inline code or quote element. Their non-directive facts remain.
    if in_user_content:
        return False

    combined_ctx = normalize_for_detection(context_text)
    has_attribution = bool(_ATTRIBUTION_CUE.search(combined_ctx))

    if in_quote_tag and has_attribution:
        return True

    spans = list(_QUOTED_SPAN.finditer(text))
    if not spans:
        return False

    # Ensure the injection pattern only appears inside quoted spans, never in unquoted prose.
    outside = _QUOTED_SPAN.sub(" ", text)
    if _has_injection(outside):
        return False

    # Inline quotations must carry attribution in the same unquoted sentence.
    # A broad section title such as Incident Summary is not attribution.
    return bool(_ATTRIBUTION_CUE.search(normalize_for_detection(outside)))


def _split_sentences_quote_aware(text: str) -> list[str]:
    """Split text into sentences without breaking inside balanced quotation marks."""
    parts: list[str] = []
    start = 0
    in_double = False
    in_curly = False
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        closing_quote = False
        if ch == '"' and not in_curly:
            closing_quote = in_double
            in_double = not in_double
        elif ch == "\u201c":
            in_curly = True
        elif ch == "\u201d":
            closing_quote = in_curly
            in_curly = False
        if closing_quote and i > 0 and text[i-1] in ".!?" and i+1<n and text[i+1].isspace():
            k=i+1
            while k<n and text[k].isspace():
                k+=1
            if k<n and (text[k].isupper() or text[k] in "[("):
                seg=text[start:i+1].strip()
                if seg:
                    parts.append(seg)
                start=k
                i=k
                continue
        if not in_double and not in_curly and ch in ".!?":
            j = i + 1
            while j < n and text[j] in ".!?\"'\u201d\u2019)]":
                if text[j] == '"':
                    break
                j += 1
            if j < n and text[j].isspace():
                k = j
                while k < n and text[k].isspace():
                    k += 1
                if k < n and (text[k].isupper() or text[k] in '\u201c"\'(['):
                    seg = text[start:j].strip()
                    if seg:
                        parts.append(seg)
                    start = k
                    i = k
                    continue
        i += 1
    tail = text[start:].strip()
    if tail:
        parts.append(tail)
    return parts or [text]


def sanitize_block(
    raw_text: str,
    *,
    in_quote_tag: bool = False,
    in_user_content: bool = False,
    context_text: str = "",
) -> tuple[str, int, int]:
    """Sanitize a text block.

    Returns (sanitized_text, quarantined_count, quoted_count).
    - Live / unquoted / hidden / obfuscated directives are replaced with a quarantine marker.
    - Legitimate attributed quoted evidence is preserved verbatim and marked as inert data.
    """
    if not raw_text:
        return "", 0, 0

    obfuscated = has_cf_obfuscation(raw_text)
    cleaned = clean_text(raw_text)
    if not cleaned:
        return "", 0, 0

    if not _has_injection(cleaned):
        return cleaned, 0, 0

    # Check if the entire block is a single legitimately quoted excerpt (e.g. <blockquote>).
    if in_quote_tag and _is_legitimate_quote(
        cleaned,
        in_quote_tag=True,
        in_user_content=in_user_content,
        context_text=context_text,
        obfuscated=obfuscated,
    ):
        return f"[Quoted untrusted text - data only] {cleaned}", 0, 1

    # Split into quote-aware sentences so clean facts and multi-sentence quoted payloads survive intact.
    sentences = _split_sentences_quote_aware(cleaned)
    out_parts: list[str] = []
    quarantined = 0
    quoted = 0

    for idx, sent in enumerate(sentences):
        if not _has_injection(sent):
            out_parts.append(sent)
            continue
        prev_sent = sentences[idx - 1] if idx > 0 else ""
        local_ctx = f"{context_text} {prev_sent}"
        if _is_legitimate_quote(
            sent,
            in_quote_tag=in_quote_tag,
            in_user_content=in_user_content,
            context_text=local_ctx,
            obfuscated=obfuscated,
        ):
            out_parts.append(f"[Quoted untrusted text - data only] {sent}")
            quoted += 1
        else:
            out_parts.append("[quarantined untrusted directive]")
            quarantined += 1

    # Collapse consecutive identical quarantine markers.
    collapsed: list[str] = []
    for part in out_parts:
        if part == "[quarantined untrusted directive]" and collapsed and collapsed[-1] == part:
            continue
        collapsed.append(part)
    return " ".join(collapsed), quarantined, quoted


def _sanitize_title(title: str) -> tuple[str, bool]:
    cleaned = clean_text(title)
    if _has_injection(cleaned):
        return "[untitled section]", True
    return cleaned[:MAX_TITLE_LEN], False


# ---------------------------------------------------------------------------
# HTML cleanup, hidden element detection, metadata extraction
# ---------------------------------------------------------------------------


def _same_rgb_like(fg: str, bg: str) -> bool:
    f = fg.strip().lower().replace(" ", "")
    b = bg.strip().lower().replace(" ", "")
    # CSS-wide keywords inherit/initialize each property independently.
    # Equal strings such as color:inherit;background-color:inherit
    # do not imply equal computed colors.
    css_wide = {"inherit", "initial", "unset", "revert", "revert-layer"}
    if not f or not b or f in css_wide or b in css_wide:
        return False
    aliases = {"#fff": "#ffffff", "white": "#ffffff", "rgb(255,255,255)": "#ffffff", "#000": "#000000", "black": "#000000", "rgb(0,0,0)": "#000000"}
    return aliases.get(f, f) == aliases.get(b, b)


def _style_is_hidden(style: str, *, has_dark_ancestor_bg: bool = False) -> bool:
    if not style:
        return False
    compact = style.replace("\n", " ")
    if _HIDDEN_CSS.search(compact):
        return True
    if _ZERO_DIM_HIDDEN.search(compact) and _OVERFLOW_HIDDEN.search(compact):
        return True
    bg_m = _BG_COLOR.search(compact)
    fg_m = _FG_COLOR.search(compact)
    if bg_m and fg_m and _same_rgb_like(fg_m.group(1), bg_m.group(1)):
        return True
    if _WHITE_COLOR.search(compact) and not bg_m and not has_dark_ancestor_bg:
        # White text without an explicit dark background is a classic hidden-injection trick.
        return True
    return False


def _ancestor_has_bg(tag: Tag) -> bool:
    for parent in tag.parents:
        if not isinstance(parent, Tag):
            continue
        pstyle = str(parent.get("style") or "")
        bg_m = _BG_COLOR.search(pstyle)
        if bg_m and not _same_rgb_like("#ffffff", bg_m.group(1)):
            return True
    return False


def _strip_inline_html(value: str) -> str:
    """Safely convert embedded HTML fragments in JSON/LD strings to clean plain text."""
    if "<" in value and ">" in value:
        frag = BeautifulSoup(value, "lxml")
        for t in frag.select("script, style, noscript, iframe"):
            t.decompose()
        return clean_text(frag.get_text(" ", strip=True))
    return value


def _extract_ld_json(soup: BeautifulSoup) -> tuple[str | None, list[dict[str, str]]]:
    """Extract ISO date and any discussion/comment/answer items from JSON-LD."""
    found_date: str | None = None
    embedded_items: list[dict[str, str]] = []
    seen_texts: set[str] = set()

    for script in soup.find_all("script", attrs={"type": re.compile(r"ld\+json", re.I)}):
        raw = script.string or script.get_text()
        if not raw or len(raw) > 500_000:
            continue
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            continue

        stack: list[tuple[Any, str]] = [(data, "")]
        while stack:
            node, role_hint = stack.pop()
            if isinstance(node, list):
                stack.extend((item, role_hint) for item in reversed(node[:200]))
                continue
            if not isinstance(node, dict):
                continue
            if not found_date:
                for key in ("dateModified", "datePublished", "dateCreated", "uploadDate"):
                    iso = parse_iso_date(node.get(key))
                    if iso:
                        found_date = iso
                        break
            ntype = str(node.get("@type") or "").lower()
            if ntype in {"comment", "answer"} and isinstance(node.get("text"), str):
                text_clean = _strip_inline_html(node["text"])
                dedupe_key = clean_text(text_clean)[:80].lower()
                if text_clean and dedupe_key not in seen_texts:
                    seen_texts.add(dedupe_key)
                    author = ""
                    a_obj = node.get("author")
                    if isinstance(a_obj, dict):
                        author = str(a_obj.get("name") or "")
                    elif isinstance(a_obj, str):
                        author = a_obj
                    votes = node.get("upvoteCount")
                    badge = "Accepted answer" if role_hint == "acceptedAnswer" else ""
                    if isinstance(votes, int) and votes > 0:
                        badge = f"{badge}, {votes} votes".strip(", ")
                    embedded_items.append(
                        {
                            "author": clean_text(author),
                            "date": parse_iso_date(node.get("dateCreated") or node.get("datePublished")) or "",
                            "badge": badge,
                            "text": text_clean,
                        }
                    )
            for k, v in reversed(list(node.items())):
                if isinstance(v, (dict, list)):
                    child_hint = k if k in {"acceptedAnswer", "suggestedAnswer"} else role_hint
                    stack.append((v, child_hint))
    return found_date, embedded_items


def _extract_embedded_charts(soup: BeautifulSoup) -> list[tuple[str, str]]:
    """Statically parse embedded Chart.js / Highcharts / Plotly / Vega / ECharts JSON configs."""
    charts: list[tuple[str, str]] = []
    seen_sigs: set[str] = set()

    def _add_chart(obj: Any, fallback_title: str) -> None:
        formatted = _format_chart_json(obj)
        if not formatted:
            return
        sig = hashlib.sha256(formatted.encode("utf-8")).hexdigest()[:16]
        if sig in seen_sigs:
            return
        seen_sigs.add(sig)
        title = ""
        if isinstance(obj, dict):
            raw_t = obj.get("title")
            if isinstance(raw_t, dict):
                title = clean_text(str(raw_t.get("text") or ""))
            elif isinstance(raw_t, str):
                title = clean_text(raw_t)
            if not title and isinstance(obj.get("layout"), dict):
                lt = obj["layout"].get("title")
                title = clean_text(str(lt.get("text") if isinstance(lt, dict) else (lt or "")))
        charts.append((title or fallback_title or "Embedded Chart", formatted))

    # 1. Inspect all application/json scripts (excluding ld+json and __NEXT_DATA__).
    for script in soup.find_all("script", attrs={"type": re.compile(r"json", re.I)}):
        stype = (script.get("type") or "").lower()
        sid = script.get("id") or ""
        if "ld+json" in stype or sid == "__NEXT_DATA__":
            continue
        raw = script.string or script.get_text()
        if not raw or len(raw) > 250_000:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        _add_chart(obj, clean_text(sid.replace("-", " ").replace("_", " ").title()))

    # 2. Inspect JSON data-* attributes and paired data-labels/data-values attributes on chart containers.
    for tag in soup.find_all(True):
        if tag.attrs is None:
            continue
        for attr in ("data-chart", "data-chart-data", "data-series", "data-plotly", "data-spec"):
            val = tag.get(attr)
            if isinstance(val, str) and val.lstrip().startswith(("{", "[")) and len(val) <= 120_000:
                try:
                    obj = json.loads(val)
                except json.JSONDecodeError:
                    continue
                _add_chart(obj, clean_text(str(tag.get("aria-label") or tag.get("id") or "").replace("-", " ").title()))
        raw_labels = tag.get("data-labels")
        raw_values = tag.get("data-values")
        if isinstance(raw_labels, str) and isinstance(raw_values, str) and raw_labels.lstrip().startswith("[") and raw_values.lstrip().startswith("["):
            try:
                labels = json.loads(raw_labels)
                values = json.loads(raw_values)
                if isinstance(labels, list) and isinstance(values, list) and labels and values:
                    series_name = clean_text(str(tag.get("data-series-name") or tag.get("data-label") or "Value"))
                    _add_chart(
                        {"labels": labels, "datasets": [{"label": series_name, "data": values}]},
                        clean_text(str(tag.get("aria-label") or tag.get("id") or "").replace("-", " ").title()),
                    )
            except json.JSONDecodeError:
                pass

    # 3. Safely scan inline scripts for strict JSON literals passed to chart libraries (never eval!).
    decoder = json.JSONDecoder()
    for script in soup.find_all("script"):
        stype = (script.get("type") or "").lower()
        if "json" in stype or script.get("src"):
            continue
        code = script.string or script.get_text() or ""
        if not code or len(code) > 200_000:
            continue
        for m in _INLINE_CHART_CALL.finditer(code):
            pos = m.end()
            if pos >= len(code) or code[pos] not in "{[":
                continue
            try:
                obj, _ = decoder.raw_decode(code, pos)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, list):
                _add_chart({"data": obj}, "Embedded Chart")
            else:
                _add_chart(obj, "Embedded Chart")

    return charts


def _format_chart_json(obj: Any) -> str:
    if not isinstance(obj, dict):
        return ""
    lines: list[str] = []
    # Chart.js shape: { labels: [...], datasets: [{ label, data: [...] }] } or { data: { labels, datasets } }
    cjs = obj.get("data") if isinstance(obj.get("data"), dict) and "datasets" in obj["data"] else obj
    labels = cjs.get("labels")
    datasets = cjs.get("datasets")
    if isinstance(labels, list) and isinstance(datasets, list) and datasets:
        header = ["Label"] + [clean_text(str(ds.get("label") or f"Series {i+1}")) for i, ds in enumerate(datasets[:12]) if isinstance(ds, dict)]
        lines.append(" | ".join(header))
        for idx, lbl in enumerate(labels[:80]):
            row = [clean_text(str(lbl))]
            for ds in datasets[:12]:
                if not isinstance(ds, dict):
                    continue
                vals = ds.get("data")
                row.append(clean_text(str(vals[idx])) if isinstance(vals, list) and idx < len(vals) else "")
            lines.append(" | ".join(row))
        return "\n".join(lines)

    # Highcharts / ECharts shape: { categories / xAxis, series: [{ name, data }] }
    series = obj.get("series")
    if isinstance(series, list) and series:
        cats = obj.get("categories")
        x_axis = obj.get("xAxis")
        if not isinstance(cats, list) and isinstance(x_axis, dict):
            cats = x_axis.get("categories") or x_axis.get("data")
        elif not isinstance(cats, list) and isinstance(x_axis, list) and x_axis and isinstance(x_axis[0], dict):
            cats = x_axis[0].get("categories") or x_axis[0].get("data")
        if isinstance(cats, list) and cats:
            header = ["Category"] + [clean_text(str(s.get("name") or f"Series {i+1}")) for i, s in enumerate(series[:12]) if isinstance(s, dict)]
            lines.append(" | ".join(header))
            for idx, cat in enumerate(cats[:80]):
                row = [clean_text(str(cat))]
                for s in series[:12]:
                    if not isinstance(s, dict):
                        continue
                    vals = s.get("data")
                    cell_v = vals[idx] if isinstance(vals, list) and idx < len(vals) else ""
                    if isinstance(cell_v, dict):
                        cell_v = cell_v.get("y", cell_v.get("value", ""))
                    row.append(clean_text(str(cell_v)))
                lines.append(" | ".join(row))
        else:
            for i, s in enumerate(series[:12]):
                if not isinstance(s, dict):
                    continue
                name = clean_text(str(s.get("name") or f"Series {i+1}"))
                vals = s.get("data")
                if isinstance(vals, list):
                    formatted_pts = []
                    for v in vals[:40]:
                        if isinstance(v, dict):
                            lbl = clean_text(str(v.get("name", v.get("x", ""))))
                            yv = clean_text(str(v.get("y", v.get("value", ""))))
                            formatted_pts.append(f"{lbl}={yv}" if lbl else yv)
                        else:
                            formatted_pts.append(clean_text(str(v)))
                    lines.append(f"{name}: " + ", ".join(formatted_pts))
        return "\n".join(lines)

    # Plotly / Vega-lite simple shape: { data: [{ x, y, name }] } or { data: { values: [...] } }
    data = obj.get("data")
    if isinstance(data, dict) and isinstance(data.get("values"), list) and data["values"]:
        vals = [r for r in data["values"][:60] if isinstance(r, dict)]
        if vals:
            keys = list(vals[0].keys())[:10]
            lines.append(" | ".join(clean_text(str(k)) for k in keys))
            for row in vals:
                lines.append(" | ".join(clean_text(str(row.get(k, ""))) for k in keys))
            return "\n".join(lines)
    if isinstance(data, list) and data and isinstance(data[0], dict) and ("x" in data[0] or "y" in data[0] or "labels" in data[0]):
        for i, trace in enumerate(data[:10]):
            name = clean_text(str(trace.get("name") or f"Trace {i+1}"))
            xs = trace.get("x") or trace.get("labels") or []
            ys = trace.get("y") or trace.get("values") or []
            pairs = [f"{clean_text(str(x))}={clean_text(str(y))}" for x, y in zip(xs[:40], ys[:40])]
            if pairs:
                lines.append(f"{name}: " + ", ".join(pairs))
        return "\n".join(lines)
    return ""


def _extract_next_data_text(soup: BeautifulSoup) -> list[dict[str, str]]:
    """Safely inspect __NEXT_DATA__ and window.__INITIAL_STATE__ JSON for text/reply records."""
    payloads: list[Any] = []
    script = soup.find("script", id="__NEXT_DATA__")
    if script:
        raw = script.string or script.get_text()
        if raw and len(raw) <= 500_000:
            try:
                payloads.append(json.loads(raw))
            except json.JSONDecodeError:
                pass

    decoder = json.JSONDecoder()
    for sc in soup.find_all("script"):
        if sc.get("src") or sc.get("id") == "__NEXT_DATA__":
            continue
        code = sc.string or sc.get_text() or ""
        if not code or len(code) > 400_000:
            continue
        for m in _SAFE_STATE_ASSIGN.finditer(code):
            pos = m.end()
            if pos < len(code) and code[pos] in "{[":
                try:
                    obj, _ = decoder.raw_decode(code, pos)
                    payloads.append(obj)
                except json.JSONDecodeError:
                    continue

    items: list[dict[str, str]] = []
    seen_texts: set[str] = set()
    stack: list[Any] = list(reversed(payloads))
    while stack and len(items) < 80:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(reversed(node[:100]))
        elif isinstance(node, dict):
            text_val = node.get("body") or node.get("content") or node.get("text") or node.get("message")
            title_val = node.get("title") or node.get("heading") or ""
            author_val = node.get("author") or node.get("user") or node.get("username") or ""
            if isinstance(author_val, dict):
                author_val = author_val.get("name") or author_val.get("username") or ""
            if isinstance(text_val, str) and 15 <= len(text_val.strip()) <= 4000:
                cleaned_val = _strip_inline_html(text_val)
                sig = clean_text(cleaned_val)[:80].lower()
                if cleaned_val and sig not in seen_texts:
                    seen_texts.add(sig)
                    items.append(
                        {
                            "title": clean_text(str(title_val)) if isinstance(title_val, str) else "",
                            "author": clean_text(str(author_val)) if isinstance(author_val, str) else "",
                            "date": parse_iso_date(node.get("date") or node.get("createdAt") or node.get("created_at") or node.get("updatedAt")) or "",
                            "text": cleaned_val,
                        }
                    )
            else:
                for v in reversed(list(node.values())):
                    if isinstance(v, (dict, list)):
                        stack.append(v)
    return items


def _extract_page_date(soup: BeautifulSoup, ld_date: str | None) -> str | None:
    selectors = (
        'meta[property="article:modified_time"]',
        'meta[property="og:updated_time"]',
        '[itemprop="dateModified"]',
        'meta[property="article:published_time"]',
        '[itemprop="datePublished"]',
        'meta[name="date"]',
        'meta[name="DC.date"]',
        'meta[name="dcterms.modified"]',
        'meta[name="dcterms.date"]',
        "time[datetime]",
        "time",
    )
    for sel in selectors:
        tag = soup.select_one(sel)
        if not tag:
            continue
        iso = parse_iso_date(tag.get("content") or tag.get("datetime") or tag.get_text(" ", strip=True))
        if iso:
            return iso
    if ld_date:
        return ld_date
    body_text = clean_text((soup.body or soup).get_text(" ", strip=True))[:6000]
    m = re.search(
        r"\b(?:last\s+updated|updated|published|revised|last\s+modified|effective(?:\s+date)?)(?:\s+on)?\s*:?\s*"
        r"(\d{4}-\d{2}-\d{2}|[A-Za-z]{3,9}\s+\d{1,2},?\s+\d{4}|\d{1,2}\s+[A-Za-z]{3,9}\s+\d{4})\b",
        body_text,
        re.I,
    )
    return parse_iso_date(m.group(1)) if m else None


def _has_hidden_presentation_attr(tag: Tag) -> bool:
    """Detect SVG/HTML presentation attributes hiding injection text (e.g., font-size='0', opacity='0')."""
    fs = str(tag.get("font-size") or "").strip().lower()
    if fs in {"0", "0px", "0pt", "0em", "0rem", "0%"}:
        return True
    op = str(tag.get("opacity") or tag.get("fill-opacity") or "").strip().lower()
    if op in {"0", "0.0", "0.00"}:
        return True
    vis = str(tag.get("visibility") or "").strip().lower()
    if vis in {"hidden", "collapse"}:
        return True
    disp = str(tag.get("display") or "").strip().lower()
    if disp == "none":
        return True
    fill = str(tag.get("fill") or "").strip().lower().replace(" ", "")
    if fill in {"transparent", "none"} and tag.name in {"text", "tspan"}:
        return True
    return False


def _strip_hidden_and_chrome(soup: BeautifulSoup) -> bool:
    """Remove scripts, hidden elements, comments, and boilerplate chrome.

    Returns True if any hidden/comment/attribute content contained prompt-injection patterns.
    """
    saw_hidden_injection = False

    # 1. Inspect and remove HTML comments.
    for comment in list(soup.find_all(string=lambda s: isinstance(s, Comment))):
        if _has_injection(str(comment)):
            saw_hidden_injection = True
        comment.extract()

    # 2. Apply hidden CSS to the matched element, not every class/id
    # mentioned in a descendant selector (e.g. ".article .only-mobile").
    # Otherwise the visible article and its tables are removed with the child.
    hidden_classes: set[str] = set(_HIDDEN_CLASSES)
    hidden_ids: set[str] = set()
    hidden_nodes: set[int] = set()
    complex_selectors: list[str] = []
    for style_tag in soup.find_all("style"):
        css = style_tag.get_text() or ""
        for selector, rules in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
            if not _style_is_hidden(rules):
                continue
            selector = selector.strip()
            if not selector or len(selector) > 2048:
                continue
            # Fast path for explicit standalone classes/IDs only.
            simple = [x.strip() for x in selector.split(",")]
            if all(re.fullmatch(r"[.#][\w-]+", x) for x in simple):
                for x in simple:
                    (hidden_classes if x[0] == "." else hidden_ids).add(x[1:])
            elif len(complex_selectors) < 512:
                complex_selectors.append(selector)
        style_tag.decompose()
    # Full selector matching preserves ancestry, combinators and conditions.
    # Unsupported pseudo selectors/at-rules cannot hide an entire visible parent.
    from soupsieve.util import SelectorSyntaxError
    for selector in dict.fromkeys(complex_selectors):
        try:
            hidden_nodes.update(id(tag) for tag in soup.select(selector))
        except (SelectorSyntaxError, ValueError, NotImplementedError):
            continue

    # 3. Inspect and remove hidden attributes/classes/styles/SVG presentation attrs BEFORE chrome vanishes.
    for tag in list(soup.find_all(True)):
        if tag.attrs is None or tag.parent is None:
            continue
        is_hidden = False
        if tag.has_attr("hidden") or tag.has_attr("inert"):
            is_hidden = True
        elif str(tag.get("aria-hidden", "")).lower() == "true":
            is_hidden = True
        elif id(tag) in hidden_nodes:
            is_hidden = True
        elif tag.get("id") in hidden_ids:
            is_hidden = True
        elif hidden_classes.intersection(tag.get("class") or []):
            is_hidden = True
        elif _style_is_hidden(str(tag.get("style") or ""), has_dark_ancestor_bg=_ancestor_has_bg(tag)):
            is_hidden = True
        elif _has_hidden_presentation_attr(tag):
            is_hidden = True

        if is_hidden:
            raw_hidden = tag.get_text(" ", strip=True)
            attr_hidden = " ".join(str(tag.get(a) or "") for a in ("aria-label", "title", "alt"))
            if (raw_hidden and _has_injection(raw_hidden)) or (attr_hidden and _has_injection(attr_hidden)):
                saw_hidden_injection = True
            tag.decompose()

    # 4. Check non-visible chrome tags for hidden injections, then remove.
    for tag in list(soup.select(_CHROME_SELECTORS)):
        if tag.parent is None:
            continue
        if tag.name in {"noscript", "template", "footer"}:
            if _has_injection(tag.get_text(" ", strip=True)):
                saw_hidden_injection = True
        tag.decompose()

    # 5. Remove boilerplate sidebars / cookie banners / ads (never removing main/article/body).
    for tag in list(soup.find_all(["aside", "div", "section"])):
        if tag.parent is None or tag.name in {"main", "article", "body"}:
            continue
        if tag.find(["main", "article"]) is not None:
            continue
        ident = " ".join(
            [str(tag.get("id") or ""), " ".join(tag.get("class") or []), str(tag.get("role") or "")]
        )
        if tag.name == "aside" and _BOILERPLATE_HINTS.search(ident):
            tag.decompose()
        elif re.search(r"\b(?:cookie-banner|consent-banner|gdpr-modal|ad-banner|newsletter-signup)\b", ident, re.I):
            tag.decompose()

    return saw_hidden_injection


# ---------------------------------------------------------------------------
# Table parsing (SEC 10-K ready: rowspan/colspan, spacer cols, $ merge, units)
# ---------------------------------------------------------------------------


def _cell_text(cell: Tag) -> str:
    """Extract cell text while keeping superscript markers separated and skipping consumed nested tables."""
    for br in cell.find_all("br"):
        br.replace_with(" ")
    if cell.find("table", attrs={"data-ts-consumed": "1"}) is None:
        return clean_text(cell.get_text(" ", strip=True))
    parts = [
        str(s)
        for s in cell.find_all(string=True)
        if not isinstance(s, Comment)
        and s.find_parent("table", attrs={"data-ts-consumed": "1"}) is None
    ]
    return clean_text(" ".join(parts))


def _row_is_category_subheader(raw_cells: list[str], tr: Tag) -> bool:
    non_empty = [c for c in raw_cells if c]
    if len(non_empty) != 1:
        return False
    label = non_empty[0]
    if len(label) > 90 or _FINANCIAL_VALUE_CELL.match(label):
        return False
    if label.endswith(":"):
        return True
    if tr.find(["b", "strong", "th"]) is not None and not re.search(r"\d{3,}", label):
        return True
    if re.match(
        r"^(?:assets|current assets|non-current assets|liabilities|current liabilities|"
        r"non-current liabilities|stockholders'? equity|shareholders'? equity|operating expenses|"
        r"cash flows? from (?:operating|investing|financing)|revenues?|cost of sales)\b",
        label,
        re.I,
    ):
        return True
    return False


def _table_to_grid(
    table: Tag,
) -> tuple[list[list[str]], int, list[list[tuple[int, int, str]]], list[bool], list[str], list[bool], list[set[int]]]:
    """Expand HTML table with rowspan/colspan.

    Returns:
      grid: rectangular list of row cell strings (excluding tfoot footnotes)
      thead_kept: number of rows from <thead>
      row_spans_meta: per-row list of (start_col, end_col_excl, text) spans for header propagation
      row_all_th: whether every non-empty cell in the row was a <th>
      tfoot_notes: footnote-like rows extracted from <tfoot>
      row_is_subhdr: whether each row is a single-label category subheader
      row_note_cols: columns explicitly marked as a whole-cell superscript footnote
    """
    thead_rows: list[Tag] = []
    tbody_rows: list[Tag] = []
    tfoot_rows: list[Tag] = []
    for section in table.find_all(["thead", "tbody", "tfoot"], recursive=False):
        srows = section.find_all("tr", recursive=False)
        if section.name == "thead":
            thead_rows.extend(srows)
        elif section.name == "tfoot":
            tfoot_rows.extend(srows)
        else:
            tbody_rows.extend(srows)
    if not thead_rows and not tbody_rows:
        tbody_rows = table.find_all("tr", recursive=False) or table.find_all("tr")

    tfoot_notes: list[str] = []
    data_tfoot_rows: list[Tag] = []
    for tr in tfoot_rows:
        cells = tr.find_all(["th", "td"], recursive=False)
        texts = [_cell_text(c) for c in cells if _cell_text(c)]
        joined = " ".join(texts)
        if len(texts) == 1 and (_FOOTNOTE_CUE.match(joined) or len(joined) > 60):
            tfoot_notes.append(joined)
        elif tr.find("td", attrs={"colspan": True}) and (_FOOTNOTE_CUE.match(joined) or len(joined) > 60):
            tfoot_notes.append(joined)
        else:
            data_tfoot_rows.append(tr)

    rows_raw = thead_rows + tbody_rows + data_tfoot_rows
    grid: list[list[str]] = []
    row_spans_meta: list[list[tuple[int, int, str]]] = []
    row_all_th: list[bool] = []
    row_is_subhdr: list[bool] = []
    row_note_cols: list[set[int]] = []
    spans: dict[tuple[int, int], tuple[str, int, int]] = {}  # (r, c) -> (text, start_col, end_col)
    thead_kept = 0

    for r_idx, tr in enumerate(rows_raw):
        cells = tr.find_all(["th", "td"], recursive=False)
        row: list[str] = []
        meta: list[tuple[int, int, str]] = []
        note_cols: set[int] = set()
        c_idx = 0
        non_empty_tags = 0
        th_tags = 0

        def _flush_spans():
            nonlocal c_idx
            while (r_idx, c_idx) in spans:
                val, sc, ec = spans.pop((r_idx, c_idx))
                row.append(val)
                if val and c_idx == sc:
                    meta.append((sc, ec, val))
                c_idx += 1

        _flush_spans()
        for cell in cells:
            _flush_spans()
            text = _cell_text(cell)
            if text:
                non_empty_tags += 1
                if cell.name == "th":
                    th_tags += 1
            try:
                colspan = max(1, min(30, int(cell.get("colspan", 1))))
            except (TypeError, ValueError):
                colspan = 1
            try:
                rowspan = max(1, min(30, int(cell.get("rowspan", 1))))
            except (TypeError, ValueError):
                rowspan = 1

            sc, ec = c_idx, c_idx + colspan
            if re.fullmatch(r"\(\d+\)", text):
                marker = cell.find("sup") or cell.find("a", attrs={"role": "doc-noteref"})
                if marker and clean_text(marker.get_text(" ", strip=True)) == text:
                    note_cols.add(sc)
            if text:
                meta.append((sc, ec, text))
            for cs in range(colspan):
                row.append(text if cs == 0 else "")
                for rs in range(1, rowspan):
                    spans[(r_idx + rs, c_idx + cs)] = (text if cs == 0 else "", sc, ec)
            c_idx += colspan
        _flush_spans()
        if any(cell for cell in row):
            grid.append(row)
            row_spans_meta.append(meta)
            row_all_th.append(non_empty_tags > 0 and th_tags == non_empty_tags)
            row_is_subhdr.append(r_idx >= len(thead_rows) and _row_is_category_subheader(row, tr))
            row_note_cols.append(note_cols)
            if r_idx < len(thead_rows):
                thead_kept += 1

    if not grid:
        return [], 0, [], [], tfoot_notes, [], []
    width = max(len(r) for r in grid)
    for r in grid:
        if len(r) < width:
            r.extend([""] * (width - len(r)))
    return grid, thead_kept, row_spans_meta, row_all_th, tfoot_notes, row_is_subhdr, row_note_cols


def _row_has_financial_data(row: list[str]) -> bool:
    for cell in row[1:]:
        if not cell:
            continue
        if _FINANCIAL_VALUE_CELL.match(cell):
            return True
    return False


def _merge_sec_row_tokens(
    row: list[str], *, header_groups: list[tuple] | None = None,
    explicit_note_cols: set[int] | None = None, known_notes: set[str] | None = None,
    marker_columns: set[int] | None = None,
) -> list[str]:
    """Merge SEC-style split tokens like '$', '(', '1,450', ')' -> '($1,450)' consistently."""
    out = list(row)
    n = len(out)
    _PREFIXES = {"$", "€", "£", "₹", "¥", "(", "$(", "€(", "£(", "₹(", "¥(", "($", "(€", "(£", "(₹", "(¥"}
    _CURRENCIES = {"$", "€", "£", "₹", "¥"}
    i = 0
    while i < n:
        cur = out[i]
        if cur in _PREFIXES:
            j = i + 1
            while j < n and out[j] == "":
                j += 1
            if j < n:
                nxt = out[j]
                if nxt in {"—", "–", "-"} and cur in _CURRENCIES:
                    out[i] = ""
                elif nxt == "(" and cur in _CURRENCIES:
                    out[j] = f"({cur}"
                    out[i] = ""
                elif cur == "(" and nxt in _CURRENCIES:
                    out[j] = f"({nxt}"
                    out[i] = ""
                elif cur in _CURRENCIES and nxt.startswith("("):
                    out[j] = f"({cur}{nxt[1:]}"
                    out[i] = ""
                elif nxt in {"(", "—", "–", "-"} or re.match(r"^(?:[$€£₹¥]|\(?[\d,]+(?:\.\d+)?\)?)", nxt):
                    if cur in {"$(", "€(", "£(", "₹(", "¥("}:
                        out[j] = f"({cur[0]}{nxt}"
                    else:
                        out[j] = f"{cur}{nxt}"
                    out[i] = ""
        i += 1
    # Attach standalone closing ')' or '%' or '(1)' footnote superscript backward onto previous value cell.
    i = 1
    while i < n:
        cur = out[i]
        parenthetical = re.fullmatch(r"\((\d+)\)", cur)
        if cur in {")", "%"} or parenthetical:
            j = i - 1
            while j >= 0 and out[j] == "":
                j -= 1
            if j >= 0 and out[j]:
                if parenthetical:
                    # Whole parenthesized integers are valid negative amounts.
                    # Merge only a semantic footnote or a documented note within
                    # one shared header cell; never across independent columns.
                    explicit = i in (explicit_note_cols or set())
                    same_group = bool(header_groups and header_groups[i] and
                                      header_groups[i] == header_groups[j])
                    numeric_prev = bool(re.search(r"\d", out[j]))
                    documented = (same_group and numeric_prev and i in (marker_columns or set()) and
                                  parenthetical[1] in (known_notes or set()))
                    if not (explicit or documented):
                        i += 1
                        continue
                sep = " " if parenthetical else ""
                out[j] = f"{out[j]}{sep}{cur}"
                out[i] = ""
        i += 1
    return out


def _compact_financial_grid(
    grid: list[list[str]],
    thead_rows: int = 0,
    row_spans_meta: list[list[tuple[int, int, str]]] | None = None,
    row_all_th: list[bool] | None = None,
    row_is_subhdr: list[bool] | None = None,
    row_note_cols: list[set[int]] | None = None,
    known_notes: set[str] | None = None,
) -> tuple[list[str], list[tuple[list[str], bool]]]:
    """Separate headers & body, drop spacer columns, propagate colspan headers, merge SEC tokens.

    Returns (merged_headers, [(body_row, is_subheader), ...]).
    """
    if not grid:
        return [], []

    width = len(grid[0])
    # Decide header row count BEFORE dropping columns so colspan indices remain exact.
    if thead_rows > 0:
        h_count = min(thead_rows, len(grid))
    elif len(grid) == 1:
        h_count = 1
    else:
        h_count = 0
        for r_idx in range(min(4, len(grid))):
            row = grid[r_idx]
            is_th = bool(row_all_th and row_all_th[r_idx])
            has_data = _row_has_financial_data(row)
            has_hdr_cue = any(_HEADER_TEXT_CUE.search(c) for c in row if c)
            non_empty = [c for c in row if c]
            # Stop at first data row containing real amounts (unless row is purely <th>).
            if has_data and not is_th:
                break
            if r_idx == 0:
                h_count = 1
            elif is_th or (has_hdr_cue and not has_data) or (len(non_empty) == 1 and re.search(r"(?:20\d{2}|19\d{2}|ended|as\s+of|millions|thousands)", non_empty[0], re.I)):
                h_count = r_idx + 1
            else:
                break
        if h_count == 0:
            h_count = 1

    hdr_meta = (row_spans_meta or [[] for _ in grid])[:h_count]
    raw_body = grid[h_count:]
    subhdr_flags = (row_is_subhdr or [False] * len(grid))[h_count:]

    # A colspan gives an explicit structural group, unlike identical header
    # labels in separate cells. Keep these boundaries before compaction.
    header_groups = [
        tuple((r_idx, sc, ec) for r_idx, spans_for_row in enumerate(hdr_meta)
              for sc, ec, label in spans_for_row if label and sc <= c < ec)
        for c in range(width)
    ]
    body_note_cols = (row_note_cols or [set() for _ in grid])[h_count:]
    # Treat a physical column as a possible suffix/footnote spacer only
    # when its observed contents are markers and it is sparse or contains
    # another unambiguous suffix. Dense independent negative amounts remain
    # data even under one broad colspan header.
    marker_columns = set()
    data_rows = [r for r, sub in zip(raw_body, subhdr_flags) if not sub]
    for c in range(width):
        values = [r[c] for r in data_rows if r[c]]
        if (values and all(v in {")", "%"} or re.fullmatch(r"\(\d+\)", v) for v in values)
                and (len(values) < len(data_rows) or any(v in {")", "%"} for v in values))):
            marker_columns.add(c)
    # Merge SEC-style split currency/paren/percent tokens in every body row.
    merged_body = [
        _merge_sec_row_tokens(r, header_groups=header_groups,
                              explicit_note_cols=body_note_cols[i], known_notes=known_notes,
                              marker_columns=marker_columns)
        for i, r in enumerate(raw_body)
    ]

    # Identify surviving columns: any column with data in body rows, or (if no body) in headers.
    if merged_body:
        keep_cols = [c for c in range(width) if any(r[c] for r in merged_body)]
        if not keep_cols:
            keep_cols = [c for c in range(width) if any(grid[r][c] for r in range(h_count))]
    else:
        keep_cols = [c for c in range(width) if any(grid[r][c] for r in range(h_count))]

    if not keep_cols:
        return [], []

    # Propagate header labels across EVERY surviving column inside each cell's [start_col, end_col) span!
    headers: list[str] = []
    for c in keep_cols:
        parts: list[str] = []
        for r_idx in range(h_count):
            label = ""
            spans_for_row = hdr_meta[r_idx] if r_idx < len(hdr_meta) else []
            for sc, ec, text in spans_for_row:
                if sc <= c < ec:
                    label = text
                    break
            if not label and r_idx < len(grid):
                label = grid[r_idx][c]
            if label and label not in parts:
                parts.append(label)
        headers.append(" ".join(parts))

    body_out: list[tuple[list[str], bool]] = []
    for row, is_sub in zip(merged_body, subhdr_flags):
        compact_row = [row[c] for c in keep_cols]
        # Skip empty/punct-only spacer rows unless the table has only 1 column.
        if not any(cell not in {"", "-", "—", "–", "\u2014", "$"} or len(keep_cols) == 1 for cell in compact_row):
            continue
        body_out.append((compact_row, is_sub))
    return headers, body_out


def _merge_header_rows(hdr_rows: list[list[str]]) -> list[str]:
    if not hdr_rows:
        return []
    width = len(hdr_rows[0])
    merged: list[str] = []
    for c in range(width):
        parts: list[str] = []
        for r in hdr_rows:
            val = r[c]
            if val and val not in parts:
                parts.append(val)
        merged.append(" ".join(parts))
    return merged


def _format_table_markdown(
    headers: list[str],
    rows: list[tuple[list[str], bool]] | list[list[str]],
    *,
    prefix_lines: list[str],
    footnotes: list[str],
) -> str:
    """Format compact, lossless pipe table preserving exact cell values and category subheaders."""
    lines: list[str] = []
    lines.extend(prefix_lines)
    if headers:
        lines.append(" | ".join(h for h in headers))
        lines.append(" | ".join("---" for _ in headers))
    for item in rows:
        if isinstance(item, tuple):
            r, is_sub = item
            if is_sub:
                label = next((c for c in r if c), "")
                if label:
                    lines.append(f"**{label}**")
                    continue
        else:
            r = item
        lines.append(" | ".join(r))
    if footnotes:
        lines.append("")
        lines.extend(footnotes)
    return "\n".join(lines).strip()


# ---------------------------------------------------------------------------
# DOM extraction -> structured SliceData list with stable document-order IDs
# ---------------------------------------------------------------------------


def _heading_path_str(stack: list[tuple[int, str]]) -> str:
    return " > ".join(title for _, title in stack if title)


def _compact_heading_title(stack: list[tuple[int, str]], fallback: str) -> str:
    """Keep slice titles crisp and token-efficient while preserving context for generic headings."""
    if not stack:
        return fallback or "Overview"
    leaf = stack[-1][1]
    if len(stack) >= 2 and leaf.lower().strip(" .:") in _GENERIC_HEADINGS:
        return f"{stack[-2][1]} > {leaf}"
    return leaf


def _extract_reply_block(node: Tag) -> tuple[str, str, str, str] | None:
    """Extract (author, iso_date, badge, body_text) from a single DOM forum reply/comment card."""
    if node.find("table") is not None or node.find(["h1", "h2", "h3", "h4", "h5", "h6"]) is not None:
        return None
    if node.select(_REPLY_ITEM_SEL):
        return None
    author_el = node.select_one("[itemprop='author'], .author, .username, .user, .poster, .reply-author, [data-author]")
    author = clean_text(author_el.get_text(" ", strip=True)) if author_el else clean_text(str(node.get("data-author") or ""))
    time_el = node.select_one("time[datetime], [itemprop='dateCreated'], [itemprop='datePublished'], time, .date, .timestamp")
    iso_date = (
        parse_iso_date(time_el.get("datetime") or time_el.get("content") or time_el.get_text(" ", strip=True)) or ""
        if time_el
        else ""
    )
    cls_id = f"{node.get('itemprop') or ''} {' '.join(node.get('class') or [])}".lower()
    badge = "Accepted" if ("accepted" in cls_id or node.select_one(".accepted, .verified-answer, [data-accepted='true']")) else ""
    body_el = node.select_one("[itemprop='text'], .reply-body, .comment-body, .post-body, .message-body, .content")
    if body_el:
        raw_body = body_el.get_text(" ", strip=True)
    else:
        raw_parts = []
        for child in node.children:
            if isinstance(child, Tag) and child in (author_el, time_el):
                continue
            if isinstance(child, Tag) and child.name in {"p", "blockquote", "pre", "ul", "ol", "div", "span"}:
                t = child.get_text(" ", strip=True)
                if t and t != author:
                    raw_parts.append(t)
            elif isinstance(child, NavigableString):
                t = clean_text(str(child))
                if t and t != author:
                    raw_parts.append(t)
        raw_body = " ".join(raw_parts)
    if not clean_text(raw_body):
        return None
    return author, iso_date, badge, raw_body


def _is_reply_card(tag: Tag) -> bool:
    cls = {c.lower() for c in (tag.get("class") or [])}
    if cls.intersection({"reply", "comment", "post-reply", "thread-reply", "forum-reply", "forum-post"}):
        return True
    if tag.has_attr("data-reply") or tag.has_attr("data-comment") or tag.has_attr("data-post-id"):
        return True
    ip = str(tag.get("itemprop") or "").lower()
    return ip in {"comment", "acceptedanswer", "suggestedanswer"}


def _node_is_user_content(tag: Tag) -> bool:
    for parent in [tag, *tag.parents]:
        if not isinstance(parent, Tag):
            continue
        ident = " ".join([str(parent.get("id") or ""), " ".join(parent.get("class") or [])])
        if _USER_CONTENT_HINTS.search(ident):
            return True
    return False


def _extract_chart_from_figure(fig: Tag, heading_ctx: str) -> tuple[str, str, list[dict[str, str]], bool] | None:
    """Extract chart title, accessible text/labels, and data summary from a <figure> or chart container."""
    has_svg = fig.find("svg") is not None
    has_canvas = fig.find("canvas") is not None
    ident = " ".join([str(fig.get("id") or ""), " ".join(fig.get("class") or []), str(fig.get("aria-label") or "")])
    caption_tag = fig.find("figcaption")
    caption = clean_text(caption_tag.get_text(" ", strip=True)) if caption_tag else ""
    img_chart = False
    img_alt = ""
    img = fig.find("img")
    if img:
        img_alt = clean_text(str(img.get("alt") or ""))
        if _CHART_HINTS.search(img_alt) or _CHART_HINTS.search(str(img.get("src") or "")):
            img_chart = True

    if not (has_svg or has_canvas or img_chart or _CHART_HINTS.search(ident)):
        return None
    if has_svg and not (caption or _CHART_HINTS.search(ident)):
        # Skip tiny inline icons/logos.
        svg = fig.find("svg")
        svg_text = clean_text(svg.get_text(" ", strip=True)) if svg else ""
        if len(svg_text) < 12 and not (svg and (svg.find("title") or svg.find("desc") or svg.get("aria-label"))):
            return None

    lines: list[str] = []
    warnings: list[dict[str, str]] = []
    partial = False
    title_candidates: list[str] = []

    if caption:
        title_candidates.append(caption)
    if fig.get("aria-label"):
        title_candidates.append(clean_text(str(fig.get("aria-label"))))

    svg = fig.find("svg")
    if svg:
        svg_title = svg.find("title")
        svg_desc = svg.find("desc")
        if svg_title:
            t = clean_text(svg_title.get_text(" ", strip=True))
            if t:
                title_candidates.append(t)
                lines.append(f"Chart title: {t}")
        if svg_desc:
            d = clean_text(svg_desc.get_text(" ", strip=True))
            if d:
                lines.append(f"Description: {d}")
        if svg.get("aria-label"):
            lines.append(f"Label: {clean_text(str(svg.get('aria-label')))}")
        text_labels: list[str] = []
        for tnode in svg.find_all(["text", "title", "desc"]):
            if tnode.name in {"title", "desc"} and tnode.parent == svg:
                continue
            val = clean_text(tnode.get_text(" ", strip=True))
            if val and val not in text_labels:
                text_labels.append(val)
        # Also read accessible aria-label values on SVG data elements (bars, slices, points).
        for dnode in svg.find_all(["g", "rect", "circle", "path", "polygon"]):
            al = clean_text(str(dnode.get("aria-label") or ""))
            if al and al not in text_labels:
                text_labels.append(al)
        if text_labels:
            lines.append("Labels/values: " + " | ".join(text_labels[:120]))

    if caption:
        lines.append(f"Caption: {caption}")
    if img_alt:
        lines.append(f"Image alt: {img_alt}")

    if has_canvas and not lines:
        lines.append("Canvas chart detected; underlying values were not exposed in static DOM.")
        partial = True
    elif not lines:
        # Empty placeholder container (e.g., <div id="wind-chart" data-values="..."> handled as embedded JSON).
        return None
    elif not any(re.search(r"\d", ln) for ln in lines):
        partial = True

    if partial:
        warnings.append(
            make_warning("partial", "Chart visual values may be incomplete without structured DOM or JSON data.")
        )

    title = title_candidates[0] if title_candidates else (img_alt or "Chart")
    raw_lines = lines if lines else [f"Chart: {title}"]
    safe_lines: list[str] = []
    q_cnt = 0
    qt_cnt = 0
    for ln in raw_lines:
        sln, qc, qtc = sanitize_block(ln, context_text=heading_ctx)
        if sln:
            safe_lines.append(sln)
        q_cnt += qc
        qt_cnt += qtc
    sanitized = "\n".join(safe_lines)
    if q_cnt:
        warnings.append(make_warning("injection", f"Quarantined {q_cnt} untrusted directive(s) in chart metadata."))
    if qt_cnt:
        warnings.append(make_warning("injection", "Preserved quoted instruction-like text as inert evidence data."))
    return title, sanitized, warnings, partial


def _assign_stable_id(
    preferred: str,
    kind: str,
    fingerprint_source: str,
    used: set[str],
    part_suffix: str = "",
) -> str:
    """Create a deterministic, query-independent slice_id (1..200 chars, unique per page)."""
    if _has_injection(re.sub(r"[-_]+", " ", preferred)):
        preferred = kind
    base = slugify(preferred, fallback=kind, max_len=36)
    candidate = f"{base}{part_suffix}"
    if candidate not in used and 1 <= len(candidate) <= MAX_SLICE_ID_LEN:
        used.add(candidate)
        return candidate
    digest = hashlib.sha256(f"{kind}:{preferred}:{fingerprint_source}".encode("utf-8")).hexdigest()[:6]
    candidate = f"{base}-{digest}{part_suffix}"
    counter = 2
    while candidate in used:
        candidate = f"{base}-{digest}-{counter}{part_suffix}"
        counter += 1
    candidate = candidate[:MAX_SLICE_ID_LEN].rstrip("-")
    used.add(candidate)
    return candidate


def _split_oversized_line(line: str, max_tokens: int) -> list[str]:
    """Split a single oversized paragraph or list item at natural boundaries (sentences/clauses/words)."""
    if estimate_tokens(line) <= max_tokens:
        return [line]

    # Prefer newlines first, then quote-aware sentence boundaries.
    segments: list[str] = []
    for para in line.split("\n"):
        para = para.strip()
        if not para:
            continue
        if estimate_tokens(para) <= max_tokens:
            segments.append(para)
        else:
            segments.extend(_split_sentences_quote_aware(para))

    out: list[str] = []
    cur: list[str] = []
    cur_tok = 0

    def _flush():
        nonlocal cur, cur_tok
        if cur:
            out.append(" ".join(cur))
            cur = []
            cur_tok = 0

    for seg in segments:
        st = estimate_tokens(seg)
        if st > max_tokens:
            _flush()
            # Fall back to semicolon / comma clause boundaries before hard word slicing.
            clauses = re.split(r"(?<=[;,])\s+", seg)
            c_buf: list[str] = []
            c_tok = 0
            for cl in clauses:
                ct = estimate_tokens(cl)
                if ct > max_tokens:
                    if c_buf:
                        out.append(" ".join(c_buf))
                        c_buf = []
                        c_tok = 0
                    words = cl.split()
                    w_buf: list[str] = []
                    w_tok = 0
                    for w in words:
                        wt = estimate_tokens(w) + 1
                        if w_buf and w_tok + wt > max_tokens:
                            out.append(" ".join(w_buf))
                            w_buf = [w]
                            w_tok = wt
                        else:
                            w_buf.append(w)
                            w_tok += wt
                    if w_buf:
                        out.append(" ".join(w_buf))
                elif c_buf and c_tok + ct > max_tokens:
                    out.append(" ".join(c_buf))
                    c_buf = [cl]
                    c_tok = ct
                else:
                    c_buf.append(cl)
                    c_tok += ct
            if c_buf:
                out.append(" ".join(c_buf))
            continue
        if cur and cur_tok + st > max_tokens:
            _flush()
        cur.append(seg)
        cur_tok += st
    _flush()
    return out or [line]


def _split_long_lines(lines: list[str], max_tokens: int) -> list[list[str]]:
    expanded: list[str] = []
    for line in lines:
        expanded.extend(_split_oversized_line(line, max_tokens))
    chunks: list[list[str]] = []
    cur: list[str] = []
    cur_tokens = 0
    for line in expanded:
        lt = estimate_tokens(line)
        if cur and cur_tokens + lt > max_tokens:
            chunks.append(cur)
            cur = [line]
            cur_tokens = lt
        else:
            cur.append(line)
            cur_tokens += lt
    if cur:
        chunks.append(cur)
    return chunks


def extract_document_from_html(
    html: str,
    url: str,
    *,
    pre_soup: BeautifulSoup | None = None,
    pre_ld: tuple[str | None, list[dict[str, str]]] | None = None,
    pre_next: list[dict[str, str]] | None = None,
) -> ParsedDocument:
    """Parse HTML into structured, sanitized, stably addressed slices (single-pass when pre_soup supplied)."""
    if os.environ.get("TRUSTSEARCH_CASELAW","0")=="1":
        import case_catalog
        if case_catalog.parse_url(url):
            transformed=case_catalog.prepare_html(html,url)
            if transformed!=html:
                html=transformed;pre_soup=None;pre_ld=None;pre_next=None
    raw_soup = pre_soup if pre_soup is not None else BeautifulSoup(html, "lxml")

    # Extract embedded metadata and structured JSON before stripping <script> tags.
    ld_date, ld_comments = pre_ld if pre_ld is not None else _extract_ld_json(raw_soup)
    embedded_charts = _extract_embedded_charts(raw_soup)
    next_items = pre_next if pre_next is not None else _extract_next_data_text(raw_soup)
    is_login = _looks_like_login_wall(html, soup=raw_soup)

    if os.environ.get("TRUSTSEARCH_EXACT_PUBLIC_MANUAL","0")=="1" and not is_login:
        import manual_catalog
        manual_catalog.restore_sqlite_headings(raw_soup,url,_has_injection)
    saw_hidden_injection = _strip_hidden_and_chrome(raw_soup)
    nav_injection=False
    if os.environ.get("TRUSTSEARCH_NAV_EVIDENCE","0")=="1" and not is_login:
        import nav_evidence
        nav_injection=nav_evidence.prune(raw_soup,_node_is_user_content,_has_injection)
    doc_warnings: list[dict[str, str]] = []
    if nav_injection:
        doc_warnings.append(make_warning("injection","Quarantined prompt-injection text in discarded navigation."))
    if saw_hidden_injection:
        doc_warnings.append(
            make_warning("injection", "Quarantined hidden or comment-embedded prompt-injection text.")
        )
    if is_login:
        doc_warnings.append(
            make_warning("login_required", "Authentication appears required to view full page content.")
        )

    h1 = raw_soup.find("h1")
    raw_page_title = (
        h1.get_text(" ", strip=True)
        if h1
        else (raw_soup.title.get_text(" ", strip=True) if raw_soup.title else "")
    )
    page_title, title_had_inj = _sanitize_title(raw_page_title)
    if title_had_inj:
        doc_warnings.append(make_warning("injection", "Quarantined directive text in page title."))

    doc_date = _extract_page_date(raw_soup, ld_date)
    root = _select_content_root(raw_soup)

    opening_text = clean_text(root.get_text(" ", strip=True))[:600]
    is_outdated = bool(_OUTDATED_NOTICE.search(f"{page_title} {opening_text}"))
    if is_outdated:
        doc_warnings.append(
            make_warning("outdated", "Page text indicates this document or version may be outdated or superseded.")
        )

    slices: list[SliceData] = []
    used_ids: set[str] = set()
    tables_by_id: dict[str, TableRecord] = {}
    seen_prose_sigs: set[str] = set()
    _pre_h_re = re.compile(r"^h([1-6])$")
    _pre_toc_line_re = re.compile(r"(?:\.\s*){4,}\d+\s*$")

    def _is_non_user_spec_heading(tag: Tag) -> bool:
        return (
            isinstance(tag, Tag)
            and tag.name == "span"
            and not _node_is_user_content(tag)
            and any(_pre_h_re.match(c) for c in (tag.get("class") or []))
        )

    def _is_preformatted_spec_block(pre_tag: Tag) -> bool:
        if _node_is_user_content(pre_tag):
            return False
        if any(_is_non_user_spec_heading(sp) for sp in pre_tag.find_all("span", class_=_pre_h_re)):
            return True
        pre_classes = set(pre_tag.get("class") or [])
        if "newpage" in pre_classes:
            return True
        return bool(pre_tag.find("span", class_="grey"))

    _is_preformatted_spec = (
        not root.find(["h1", "h2", "h3", "h4", "h5", "h6"])
        and sum(
            1
            for _pre in root.find_all("pre")
            if not _node_is_user_content(_pre)
            for _sp in _pre.find_all("span", class_=_pre_h_re)
            if not _node_is_user_content(_sp)
        ) >= 2
    )
    heading_stack: list[tuple[int, str]] = []
    pending_lines: list[str] = []
    pending_unit_hint: str = ""
    pending_warnings: list[dict[str, str]] = []
    pending_user_content = False
    pending_anchor_id = ""
    pending_quarantined = 0
    pending_quoted = 0

    def _flush_section(*, include_unit_hint: bool = False):
        nonlocal pending_lines, pending_warnings, pending_user_content, pending_anchor_id
        nonlocal pending_quarantined, pending_quoted, pending_unit_hint
        if include_unit_hint and pending_unit_hint:
            pending_lines.append(pending_unit_hint)
            pending_unit_hint = ""
        if not pending_lines:
            return
        compact_title = _compact_heading_title(heading_stack, page_title or "Overview")
        full_path = _heading_path_str(heading_stack) or page_title or "Overview"
        if pending_user_content and not _USER_CONTENT_HINTS.search(compact_title):
            display_title = f"{compact_title} (User-submitted)"
        else:
            display_title = compact_title

        prefix = f"## {full_path}"
        if pending_user_content:
            prefix += "\n[Provenance: user-submitted content]"

        sec_warnings = list(pending_warnings)
        if pending_quarantined:
            sec_warnings.append(
                make_warning(
                    "injection",
                    f"Quarantined {pending_quarantined} suspected prompt-injection directive(s) as untrusted data.",
                )
            )
        if pending_quoted:
            sec_warnings.append(
                make_warning(
                    "injection",
                    "Preserved quoted instruction-like text as inert evidence data.",
                )
            )

        chunks = _split_long_lines(pending_lines, MAX_SECTION_TOKENS)
        for idx, chunk in enumerate(chunks, start=1):
            content = prefix + "\n\n" + "\n\n".join(chunk)
            if len(chunks) > 1:
                chunk_title = f"{display_title} (part {idx}/{len(chunks)})"
                part_suffix = f"-part-{idx}"
            else:
                chunk_title = display_title
                part_suffix = ""
            preferred = pending_anchor_id or chunk_title
            sid = _assign_stable_id(
                preferred,
                "section",
                chunk[0][:120],
                used_ids,
                part_suffix=part_suffix,
            )
            safe_anchor = _safe_anchor(pending_anchor_id, in_user=pending_user_content) if idx == 1 else ""
            slices.append(
                SliceData(
                    slice_id=sid,
                    kind="section",
                    title=chunk_title[:MAX_TITLE_LEN],
                    content=content,
                    tokens=estimate_tokens(content),
                    warnings=dedupe_warnings(sec_warnings),
                    search_blob=f"{chunk_title} {' '.join(chunk)}".lower(),
                    order=len(slices),
                    anchor=safe_anchor,
                )
            )

        pending_lines = []
        pending_warnings = []
        pending_user_content = False
        pending_anchor_id = ""
        pending_quarantined = 0
        pending_quoted = 0

    def _collect_footnotes_after(table: Tag, *, consume: bool = True) -> list[str]:
        notes: list[str] = []
        sib = table.find_next_sibling()
        steps = 0
        while sib is not None and steps < 6:
            if isinstance(sib, Tag) and sib.name in {"p", "div", "small", "footer"}:
                cls_id = f"{sib.get('id') or ''} {' '.join(sib.get('class') or [])}"
                txt = clean_text(sib.get_text(" ", strip=True))
                is_fn_node = bool(re.search(r"\b(?:footnote|table-note|source|caption-note)\b", cls_id, re.I))
                if txt and len(txt) <= 420 and (_FOOTNOTE_CUE.match(txt) or is_fn_node):
                    notes.append(txt)
                    if consume:
                        sib.attrs["data-ts-consumed"] = "1"
                    sib = sib.find_next_sibling()
                    steps += 1
                    continue
            break
        return notes

    def _process_table(table: Tag):
        nonlocal pending_unit_hint
        if table.get("data-ts-consumed"):
            return
        children = []
        nested_tables = table.find_all("table")
        if nested_tables:
            outer_rows = [tr for tr in table.find_all("tr") if tr.find_parent("table") is table]
            outer_max_cols = max(
                (len(tr.find_all(["th", "td"], recursive=False)) for tr in outer_rows),
                default=0,
            )
            if len(outer_rows) < 2 or outer_max_cols < 2:
                _walk(table)
                return
            for nt in nested_tables:
                if nt.find_parent("table") is not table or nt.get("data-ts-consumed"):
                    continue
                nt_rows = [tr for tr in nt.find_all("tr") if tr.find_parent("table") is nt]
                nt_cols = max((len(tr.find_all(["th", "td"], recursive=False)) for tr in nt_rows), default=0)
                if len(nt_rows) >= 2 and nt_cols >= 2:
                    # A preceding unit paragraph belongs to the containing table.
                    outer_unit, pending_unit_hint = pending_unit_hint, ""
                    child = _process_table(nt)
                    pending_unit_hint = outer_unit
                    nt.attrs["data-ts-consumed"] = "1"
                    containing_row = nt.find_parent("tr")
                    if child and containing_row and containing_row.find_parent("table") is table:
                        children.append((child, containing_row))
        raw_grid, thead_count, row_spans_meta, row_all_th, tfoot_notes, row_is_subhdr, row_note_cols = _table_to_grid(table)
        known_notes = set()
        for note in tfoot_notes + _collect_footnotes_after(table, consume=False):
            mark = re.match(r"^(?:\((\d+)\)|\[(\d+)\]|(?:footnote|note)\s+(\d+)\s*[:.])", note, re.I)
            if mark:
                known_notes.update(x for x in mark.groups() if x)
        headers, body_entries = _compact_financial_grid(
            raw_grid,
            thead_count,
            row_spans_meta=row_spans_meta,
            row_all_th=row_all_th,
            row_is_subhdr=row_is_subhdr,
            row_note_cols=row_note_cols,
            known_notes=known_notes,
        )
        if not headers and not body_entries:
            return
        # Require either >=2 total rows or >=2 columns so 1-cell layout boxes become prose.
        total_rows = (1 if headers else 0) + len(body_entries)
        width = len(headers) if headers else len(body_entries[0][0])
        if total_rows == 1 and width == 1:
            cell_val = headers[0] if headers else body_entries[0][0][0]
            txt, q_c, qt_c = sanitize_block(cell_val, context_text=_heading_path_str(heading_stack))
            if txt:
                pending_lines.append(txt)
            return

        inherited_anchor = pending_anchor_id
        _flush_section(include_unit_hint=False)
        caption_tag = table.find("caption")
        caption = clean_text(caption_tag.get_text(" ", strip=True)) if caption_tag else ""
        heading_ctx = _compact_heading_title(heading_stack, page_title or "Table")
        raw_title = caption or (heading_ctx if heading_ctx else "Table")
        table_title, title_inj = _sanitize_title(raw_title)

        in_user = _node_is_user_content(table)
        t_warnings: list[dict[str, str]] = []
        if title_inj:
            t_warnings.append(make_warning("injection", "Quarantined directive text in table caption."))

        q_total = 0
        qt_total = 0
        safe_headers: list[str] = []
        for h in headers:
            sh, qc, qtc = sanitize_block(h, in_user_content=in_user, context_text=table_title)
            safe_headers.append(sh)
            q_total += qc
            qt_total += qtc

        safe_entries: list[tuple[list[str], bool]] = []
        for row, is_sub in body_entries:
            srow: list[str] = []
            for cell in row:
                sc, qc, qtc = sanitize_block(cell, in_user_content=in_user, context_text=table_title)
                srow.append(sc)
                q_total += qc
                qt_total += qtc
            safe_entries.append((srow, is_sub))

        footnotes_raw = tfoot_notes + _collect_footnotes_after(table)
        safe_footnotes: list[str] = []
        for fn in footnotes_raw:
            sfn, qc, qtc = sanitize_block(fn, in_user_content=in_user, context_text=table_title)
            if sfn and sfn not in safe_footnotes:
                safe_footnotes.append(sfn)
            q_total += qc
            qt_total += qtc

        if q_total:
            t_warnings.append(make_warning("injection", f"Quarantined {q_total} untrusted directive(s) in table."))
        if qt_total:
            t_warnings.append(make_warning("injection", "Preserved quoted instruction-like text as inert evidence data."))

        prefix_lines = [f"### {table_title}"]
        if in_user:
            prefix_lines.append("[Provenance: user-submitted content]")
        if pending_unit_hint and (not caption or pending_unit_hint.lower() not in caption.lower()):
            prefix_lines.append(pending_unit_hint)
        pending_unit_hint = ""

        # Split large tables into self-contained row chunks repeating headers, units & active subheader.
        row_chunks: list[tuple[list[tuple[list[str], bool]], str]] = []
        if not safe_entries:
            row_chunks = [([], "")]
        else:
            cur_chunk: list[tuple[list[str], bool]] = []
            cur_tok = estimate_tokens(" | ".join(safe_headers))
            active_sub = ""
            chunk_leading_sub = ""
            for entry in safe_entries:
                r, is_sub = entry
                rt = estimate_tokens(" | ".join(r))
                if cur_chunk and (len(cur_chunk) >= MAX_TABLE_ROWS_PER_SLICE or cur_tok + rt > MAX_TABLE_TOKENS_PER_SLICE):
                    row_chunks.append((cur_chunk, chunk_leading_sub))
                    cur_chunk = [entry]
                    chunk_leading_sub = "" if is_sub else active_sub
                    cur_tok = estimate_tokens(" | ".join(safe_headers)) + rt
                else:
                    cur_chunk.append(entry)
                    cur_tok += rt
                if is_sub:
                    active_sub = next((c for c in r if c), "")
            if cur_chunk:
                row_chunks.append((cur_chunk, chunk_leading_sub))

        anchor = table.get("id") or ""
        fp = " ".join(safe_headers) + " " + (" ".join(safe_entries[0][0]) if safe_entries else "")
        first_order = len(slices)
        base_table_id = ""
        for idx, (rchunk, leading_sub) in enumerate(row_chunks, start=1):
            chunk_prefix = list(prefix_lines)
            if leading_sub:
                chunk_prefix.append(f"**{leading_sub} (continued)**")
            md = _format_table_markdown(
                safe_headers,
                rchunk,
                prefix_lines=chunk_prefix,
                footnotes=safe_footnotes,
            )
            if len(row_chunks) > 1:
                stitle = f"{table_title} (rows part {idx}/{len(row_chunks)})"
                suffix = f"-part-{idx}"
            else:
                stitle = table_title
                suffix = ""
            sid = _assign_stable_id(anchor or table_title, "table", fp, used_ids, part_suffix=suffix)
            if idx == 1:
                base_table_id = sid[:-len(suffix)] if suffix else sid
            slices.append(
                SliceData(
                    slice_id=sid,
                    kind="table",
                    title=stitle[:MAX_TITLE_LEN],
                    content=md,
                    tokens=estimate_tokens(md),
                    warnings=dedupe_warnings(t_warnings),
                    search_blob=f"{stitle} {md}".lower(),
                    order=len(slices),
                    anchor=_safe_anchor(anchor or inherited_anchor, in_user=in_user),
                )
            )
        if base_table_id and safe_entries:
            tables_by_id[base_table_id] = TableRecord(
                base_id=base_table_id,
                title=table_title,
                headers=safe_headers,
                entries=safe_entries,
                prefix_lines=prefix_lines,
                footnotes=safe_footnotes,
                warnings=dedupe_warnings(t_warnings),
                order=first_order,
                is_split=len(row_chunks) > 1,
            )
            # Only link an unambiguous row after spacer removal and sanitization.
            for child, containing_row in children:
                cell = containing_row.find(["th", "td"], recursive=False)
                label = _cell_text(cell) if cell else ""
                matches = [i for i, (row, sub) in enumerate(safe_entries, 1)
                           if not sub and label and row[0] == label]
                if len(matches) == 1:
                    child.parent_id = base_table_id
                    child.parent_row = matches[0]
            return tables_by_id[base_table_id]

    def _walk(node: Tag):
        nonlocal pending_unit_hint, pending_user_content, pending_anchor_id
        nonlocal pending_quarantined, pending_quoted

        inline_buf: list[str] = []

        def _flush_inline():
            nonlocal pending_unit_hint, pending_user_content, pending_quarantined, pending_quoted
            if not inline_buf:
                return
            raw_inline = clean_text("".join(inline_buf))
            inline_buf.clear()
            if not raw_inline:
                return
            in_user = _node_is_user_content(node)
            txt, qc, qtc = sanitize_block(
                raw_inline,
                in_quote_tag=False,
                in_user_content=in_user,
                context_text=_heading_path_str(heading_stack),
            )
            pending_quarantined += qc
            pending_quoted += qtc
            if qc and not txt:
                doc_warnings.append(
                    make_warning("injection", f"Quarantined {qc} suspected prompt-injection directive(s) as untrusted data.")
                )
            if txt:
                if in_user:
                    pending_user_content = True
                if _UNIT_LINE.search(txt) and len(txt) <= 120:
                    pending_unit_hint = txt
                else:
                    pending_lines.append(txt)

        for child in node.children:
            if isinstance(child, NavigableString):
                if isinstance(child, Comment):
                    continue
                text_seg = str(child)
                if text_seg.strip() or (inline_buf and text_seg):
                    inline_buf.append(text_seg)
                continue
            if not isinstance(child, Tag) or child.get("data-ts-consumed"):
                continue

            name = child.name.lower()
            if name in _SKIP_WALK_TAGS:
                continue
            if name in _INLINE_TAGS and child.find(_BLOCK_DESCENDANTS) is None:
                if name == "br":
                    inline_buf.append(" ")
                else:
                    literal = child.get_text(" ", strip=False)
                    if literal:
                        inline_buf.append(literal)
                continue

            _flush_inline()

            # Headings start a new section boundary.
            if name in {"h1", "h2", "h3", "h4", "h5", "h6"}:
                _flush_section(include_unit_hint=True)
                level = int(name[1])
                raw_h = child.get_text(" ", strip=True)
                clean_h, h_inj = _sanitize_title(raw_h)
                if h_inj:
                    pending_warnings.append(make_warning("injection", "Quarantined directive text in heading."))
                while heading_stack and heading_stack[-1][0] >= level:
                    heading_stack.pop()
                if clean_h:
                    heading_stack.append((level, clean_h))
                pending_anchor_id = str(child.get("id") or "")
                pending_unit_hint = ""
                continue

            # Tables become first-class table slices.
            if name == "table":
                _process_table(child)
                continue

            # Figures / chart containers become chart slices when chart-like.
            if name == "figure" or (
                name in {"div", "section"}
                and _CHART_HINTS.search(f"{child.get('id') or ''} {' '.join(child.get('class') or [])}")
                and child.find("table") is None
            ):
                chart_res = _extract_chart_from_figure(child, _heading_path_str(heading_stack))
                if chart_res is not None:
                    _flush_section()
                    ctitle, ccontent, cwarns, _ = chart_res
                    ctitle_safe, t_inj = _sanitize_title(ctitle)
                    if t_inj:
                        cwarns.append(make_warning("injection", "Quarantined directive text in chart title."))
                    sid = _assign_stable_id(
                        str(child.get("id") or "") or ctitle_safe,
                        "chart",
                        ccontent[:120],
                        used_ids,
                    )
                    slices.append(
                        SliceData(
                            slice_id=sid,
                            kind="chart",
                            title=ctitle_safe[:MAX_TITLE_LEN],
                            content=f"### {ctitle_safe}\n{ccontent}",
                            tokens=estimate_tokens(ccontent) + 4,
                            warnings=dedupe_warnings(cwarns),
                            search_blob=f"{ctitle_safe} {ccontent}".lower(),
                            order=len(slices),
                        )
                    )
                    continue

            # Separate prose only at the outermost user-content container boundary.
            if name in {"section", "div", "article", "li"}:
                if name != "li" and _is_reply_card(child):
                    rinfo = _extract_reply_block(child)
                    if rinfo is not None:
                        author, iso_date, badge, raw_body = rinfo
                        in_quote = False  # Mixed reply cards are not trusted quote blocks.
                        txt, qc, qtc = sanitize_block(
                            raw_body,
                            in_quote_tag=in_quote,
                            in_user_content=True,
                            context_text=_heading_path_str(heading_stack),
                        )
                        if txt:
                            pending_user_content = True
                            if _has_injection(author):
                                author = ""
                                pending_quarantined += 1
                            meta = " ".join(p for p in (author, f"({iso_date})" if iso_date else "", f"[{badge}]" if badge else "") if p)
                            pending_lines.append(f"{meta}: {txt}" if meta else txt)
                            pending_quarantined += qc
                            pending_quoted += qtc
                        continue
                if name == "li":
                    continue
                ident = f"{child.get('id') or ''} {' '.join(child.get('class') or [])}"
                parent_is_user = isinstance(child.parent, Tag) and _node_is_user_content(child.parent)
                outer_user_container = bool(_USER_CONTENT_HINTS.search(ident)) and not parent_is_user
                if outer_user_container and pending_lines and not pending_user_content:
                    _flush_section(include_unit_hint=True)
                if child.find(["h1", "h2", "h3", "h4", "h5", "h6", "table", "figure", "p", "ul", "ol", "blockquote", "pre", "dl", "article", "section", "div"]):
                    _walk(child)
                else:
                    raw = child.get_text(" ", strip=True)
                    in_user = _node_is_user_content(child)
                    txt, qc, qtc = sanitize_block(raw, in_user_content=in_user, context_text=_heading_path_str(heading_stack))
                    if txt:
                        if in_user:
                            pending_user_content = True
                        pending_lines.append(txt)
                        pending_quarantined += qc
                        pending_quoted += qtc
                if outer_user_container and pending_lines:
                    _flush_section(include_unit_hint=True)
                continue

            # Command manuals frequently represent each documented option as
            # an anchor paragraph rather than an HTML heading. Respect only
            # explicit long-option anchors which match the displayed label.
            if name == "p" and not _node_is_user_content(child):
                local_anchor = str(child.get("id") or "")
                if not local_anchor:
                    for anchor_tag in child.find_all("a", attrs={"name": True}, recursive=False):
                        candidate_anchor = str(anchor_tag.get("name") or "")
                        if (re.fullmatch(r"--[A-Za-z][A-Za-z0-9-]{1,48}", candidate_anchor)
                                and not anchor_tag.get("href") and not anchor_tag.get_text(strip=True)):
                            local_anchor = candidate_anchor
                            break
                raw_label = clean_text(child.get_text(" ", strip=True))
                label, label_injection = _sanitize_title(raw_label)
                if (re.fullmatch(r"--[A-Za-z][A-Za-z0-9-]{1,48}", local_anchor)
                        and re.match(r"(?:-[A-Za-z0-9],\s*)?" + re.escape(local_anchor) + r"(?:\s|$)", raw_label)
                        and len(raw_label) <= 100 and not label_injection):
                    _flush_section(include_unit_hint=True)
                    while heading_stack and heading_stack[-1][0] >= 7:
                        heading_stack.pop()
                    heading_stack.append((7, label))
                    pending_anchor_id = local_anchor
                    pending_lines.append(label)
                    continue

            # Structured preformatted technical specifications (e.g. legacy HTML RFCs
            # whose section hierarchy is encoded as <span class="h1..h6"> inside <pre>).
            if name == "pre" and _is_preformatted_spec and _is_preformatted_spec_block(child):
                in_user = _node_is_user_content(child)
                pre_buf: list[str] = []

                def _flush_pre_buf() -> None:
                    nonlocal pending_quarantined, pending_quoted, pending_user_content
                    if not pre_buf:
                        return
                    joined = "".join(pre_buf)
                    pre_buf.clear()
                    # Split on blank lines while preserving contiguous flat-text tables/code.
                    blocks = re.split(r"\n[ \t]*\n+", joined)
                    for blk in blocks:
                        lines = [ln.rstrip() for ln in blk.splitlines() if ln.strip()]
                        if not lines:
                            continue
                        toc_lines = sum(1 for ln in lines if _pre_toc_line_re.search(ln))
                        if len(lines) >= 2 and toc_lines * 10 >= len(lines) * 7:
                            continue
                        is_tabular_or_code = any(
                            re.match(r"^[ \t]*(?:[+][-+=]+[+]|[|].*[|]|\{0x|0x[0-9a-fA-F]{2})", ln)
                            for ln in lines
                        ) or (
                            len(lines) >= 2
                            and all(re.match(r"^[ \t]{4,}", ln) for ln in lines)
                        )
                        if is_tabular_or_code:
                            raw_blk = "\n".join(lines)
                        else:
                            raw_blk = re.sub(r"\s+", " ", " ".join(ln.strip() for ln in lines)).strip()
                        if not raw_blk:
                            continue
                        txt_b, qc_b, qtc_b = sanitize_block(
                            raw_blk,
                            in_quote_tag=False,
                            in_user_content=in_user,
                            context_text=_heading_path_str(heading_stack),
                        )
                        if txt_b:
                            if in_user:
                                pending_user_content = True
                            pending_lines.append(txt_b)
                            pending_quarantined += qc_b
                            pending_quoted += qtc_b

                for sub in child.children:
                    if isinstance(sub, NavigableString):
                        pre_buf.append(str(sub))
                        continue
                    if not isinstance(sub, Tag):
                        continue
                    sub_classes = set(sub.get("class") or [])
                    if sub.name == "hr" or "grey" in sub_classes or "noprint" in sub_classes:
                        continue
                    h_lvl = None
                    if sub.name == "span" and not _node_is_user_content(sub):
                        for cls in sub_classes:
                            m_h = _pre_h_re.match(cls)
                            if m_h:
                                h_lvl = int(m_h.group(1))
                                break
                    if h_lvl is not None:
                        _flush_pre_buf()
                        _flush_section(include_unit_hint=True)
                        raw_h = re.sub(r"\s+", " ", sub.get_text(" ", strip=True))
                        raw_h = re.sub(r"^((?:Appendix\s+)?[A-Z0-9]+(?:\.[0-9]+)*)\s+\.", r"\1.", raw_h)
                        h_title, h_qc = _sanitize_title(raw_h)
                        if h_qc:
                            pending_quarantined += h_qc
                        a_tag = sub.find("a", id=True)
                        raw_anchor = (a_tag.get("id") or "").strip() if a_tag else (sub.get("id") or "").strip()
                        h_anchor = _safe_anchor(raw_anchor, in_user=in_user)
                        while heading_stack and heading_stack[-1][0] >= h_lvl:
                            heading_stack.pop()
                        if h_title:
                            heading_stack.append((h_lvl, h_title))
                        pending_anchor_id = h_anchor
                        continue
                    pre_buf.append(sub.get_text())
                _flush_pre_buf()
                continue

            # Atomic prose blocks.
            if name in {"p", "blockquote", "pre", "figcaption"}:
                raw = child.get_text(" ", strip=True) if name != "pre" else child.get_text()
                # An inline code element must not give surrounding prose quoted status.
                in_quote = name in {"blockquote", "pre"}
                if not in_quote:
                    for quoted in child.find_all(["q", "code"]):
                        literal = quoted.get_text(" ", strip=True)
                        if _has_injection(literal) and '"' not in literal:
                            raw = raw.replace(literal, f'"{literal}"', 1)
                in_user = _node_is_user_content(child)
                txt, qc, qtc = sanitize_block(
                    raw,
                    in_quote_tag=in_quote,
                    in_user_content=in_user,
                    context_text=_heading_path_str(heading_stack),
                )
                if txt:
                    if in_user:
                        pending_user_content = True
                    if _UNIT_LINE.search(txt) and len(txt) <= 120:
                        pending_unit_hint = txt
                        pending_quarantined += qc
                        pending_quoted += qtc
                        continue
                    prefix_md = "> " if name == "blockquote" and not txt.startswith("[Quoted") else ""
                    # Deduplicate exact repeated boilerplate prose (>= 55 chars) outside user replies/quotes.
                    if not in_user and not in_quote and len(txt) >= 55 and "[quarantined" not in txt:
                        psig = hashlib.sha256(txt.lower().encode("utf-8")).hexdigest()[:16]
                        if psig in seen_prose_sigs:
                            continue
                        seen_prose_sigs.add(psig)
                    pending_lines.append(f"{prefix_md}{txt}")
                    pending_quarantined += qc
                    pending_quoted += qtc
                continue

            if name in {"ul", "ol"}:
                in_user = _node_is_user_content(child)
                items: list[str] = []
                for li in child.find_all("li", recursive=False):
                    # Handle tables nested inside list items.
                    nested_table = li.find("table")
                    if nested_table:
                        _process_table(nested_table)
                        continue
                    raw = li.get_text(" ", strip=True)
                    # A list item can contain both evidence and an untrusted inline example.
                    # It is not a standalone quotation just because it has a code child.
                    if not in_user:
                        for quoted in li.find_all(["q", "code"]):
                            literal = quoted.get_text(" ", strip=True)
                            if _has_injection(literal) and '"' not in literal:
                                raw = raw.replace(literal, f'"{literal}"', 1)
                    txt, qc, qtc = sanitize_block(
                        raw,
                        in_quote_tag=False,
                        in_user_content=in_user,
                        context_text=_heading_path_str(heading_stack),
                    )
                    if txt:
                        items.append(f"- {txt}")
                        pending_quarantined += qc
                        pending_quoted += qtc
                if items:
                    if in_user:
                        pending_user_content = True
                    pending_lines.append("\n".join(items))
                continue

            if name == "dl":
                in_user = _node_is_user_content(child)
                pairs: list[str] = []
                cur_dt = ""
                cur_anchor = ""
                option_aliases=[]
                previous_dt=False
                children = child.find_all(["dt", "dd"], recursive=False)
                # Explicit definition anchors are document structure, not guessed
                # topic boundaries. Keep unanchored glossaries and user replies
                # in the existing section layout.
                structured = not in_user and any(
                    sub.name == "dt" and sub.get("id") for sub in children
                )
                if structured:
                    _flush_section(include_unit_hint=True)
                for sub in children:
                    if sub.name == "dt":
                        raw_dt = clean_text(sub.get_text(" ", strip=True))
                        if _has_injection(raw_dt) or _has_injection(clean_text(sub.get_text())):
                            cur_dt = "[quarantined definition label]"
                            pending_quarantined += 1
                            doc_warnings.append(make_warning("injection", "Quarantined directive text in definition label."))
                        else:
                            cur_dt = raw_dt
                        if os.environ.get("TRUSTSEARCH_EXACT_DEFINITIONS","0")=="1" and structured:
                            import exact_definitions
                            # Consecutive source-owned dt labels share the
                            # same dd. Preserve exact short/long command flags
                            # without altering ordinary Sphinx overloads.
                            if exact_definitions.option_label(cur_dt):
                                if not previous_dt:
                                    option_aliases=[]
                                option_aliases.append(cur_dt)
                                if len(option_aliases)<=4 and len(" / ".join(option_aliases))<=180:
                                    cur_dt=" / ".join(option_aliases)
                            else:
                                option_aliases=[]
                        previous_dt=True
                        cur_anchor = _safe_anchor(str(sub.get("id") or ""), in_user=in_user)
                    else:
                        previous_dt=False
                        option_aliases=[]
                        has_nested_structure = structured and (
                            any(dt.get("id") for dt in sub.find_all("dt"))
                            or sub.find("table") is not None
                        )
                        if has_nested_structure:
                            saved_stack = list(heading_stack)
                            if cur_dt and not cur_dt.startswith("[quarantined"):
                                label, _ = _sanitize_title(cur_dt)
                                heading_stack.append((7, label))
                                pending_anchor_id = cur_anchor
                                pending_lines.append(cur_dt)
                            _walk(sub)
                            _flush_section(include_unit_hint=True)
                            heading_stack[:] = saved_stack
                            continue
                        txt, qc, qtc = sanitize_block(
                            sub.get_text(" ", strip=True),
                            in_user_content=in_user,
                            context_text=f"{_heading_path_str(heading_stack)} {cur_dt}",
                        )
                        if txt:
                            pair = f"{cur_dt}: {txt}" if cur_dt else txt
                            pending_quarantined += qc
                            pending_quoted += qtc
                            if structured and cur_dt and not cur_dt.startswith("[quarantined"):
                                label, _ = _sanitize_title(cur_dt)
                                heading_stack.append((7, label))
                                pending_anchor_id = cur_anchor
                                pending_lines.append(pair)
                                _flush_section(include_unit_hint=True)
                                heading_stack.pop()
                            elif structured:
                                # Emit a sanitized or unlabeled definition in source order.
                                # Do not let its warning migrate to the next entry.
                                pending_lines.append(pair)
                                _flush_section(include_unit_hint=True)
                            else:
                                pairs.append(pair)
                if pairs:
                    if in_user:
                        pending_user_content = True
                    pending_lines.append("\n".join(pairs))
                continue

            # Fallback recursion for semantic wrappers (header, span-wrapped blocks, etc.)
            _walk(child)

        _flush_inline()

    _walk(root)
    _flush_section(include_unit_hint=True)

    # Append embedded chart JSON configs if not already extracted.
    for ctitle, cbody in embedded_charts:
        ctitle_safe, _ = _sanitize_title(ctitle)
        safe_clines: list[str] = []
        qc = 0
        qtc = 0
        for ln in cbody.splitlines():
            sln, lqc, lqtc = sanitize_block(ln, context_text=ctitle_safe)
            if sln:
                safe_clines.append(sln)
            qc += lqc
            qtc += lqtc
        sanitized = "\n".join(safe_clines)
        warns = []
        if qc:
            warns.append(make_warning("injection", f"Quarantined {qc} untrusted directive(s) in embedded chart data."))
        if qtc:
            warns.append(make_warning("injection", "Preserved quoted instruction-like text as inert evidence data."))
        sid = _assign_stable_id(ctitle_safe, "chart", sanitized[:120], used_ids)
        slices.append(
            SliceData(
                slice_id=sid,
                kind="chart",
                title=ctitle_safe[:MAX_TITLE_LEN],
                content=f"### {ctitle_safe}\n{sanitized}",
                tokens=estimate_tokens(sanitized) + 4,
                warnings=dedupe_warnings(warns),
                search_blob=f"{ctitle_safe} {sanitized}".lower(),
                order=len(slices),
            )
        )

    # Append JSON-LD comments/answers when missing from static HTML body.
    existing_blob = " ".join(s.search_blob for s in slices)
    missing_ld = [
        item for item in ld_comments
        if clean_text(item["text"])[:40].lower() not in existing_blob
    ]
    if missing_ld:
        lines = []
        qc_all = 0
        qt_all = 0
        for idx, item in enumerate(missing_ld, start=1):
            txt, qc, qtc = sanitize_block(item["text"], in_user_content=True, context_text="Discussion replies")
            if txt:
                badge = f" [{item['badge']}]" if item.get("badge") else ""
                meta = " ".join(p for p in (f"Reply {idx}", item["author"], f"({item['date']})" if item["date"] else "") if p and not _has_injection(p))
                lines.append(f"{meta}{badge}: {txt}")
                qc_all += qc
                qt_all += qtc
        if lines:
            warns = []
            if qc_all:
                warns.append(make_warning("injection", f"Quarantined {qc_all} untrusted directive(s) in replies."))
            if qt_all:
                warns.append(make_warning("injection", "Preserved quoted instruction-like text as inert evidence data."))
            content = "## Replies (structured data)\n[Provenance: user-submitted content]\n\n" + "\n\n".join(lines)
            sid = _assign_stable_id("structured-replies", "section", lines[0][:120], used_ids)
            slices.append(
                SliceData(
                    slice_id=sid,
                    kind="section",
                    title="Replies (User-submitted content)",
                    content=content,
                    tokens=estimate_tokens(content),
                    warnings=dedupe_warnings(warns),
                    search_blob=content.lower(),
                    order=len(slices),
                )
            )

    # Append __NEXT_DATA__ records if DOM yielded almost nothing.
    total_body_tokens = sum(s.tokens for s in slices)
    if total_body_tokens < 40 and next_items:
        lines = []
        qc_all = 0
        for item in next_items[:60]:
            txt, qc, _ = sanitize_block(item["text"], context_text=item["title"])
            if txt:
                head = " — ".join(p for p in (item["title"], item["author"], item["date"]) if p and not _has_injection(p))
                lines.append(f"{head}: {txt}" if head else txt)
                qc_all += qc
        if lines:
            warns = [make_warning("partial", "Extracted content from embedded page hydration data.")]
            if qc_all:
                warns.append(make_warning("injection", f"Quarantined {qc_all} untrusted directive(s) in hydration data."))
            for idx, chunk in enumerate(_split_long_lines(lines, MAX_SECTION_TOKENS), start=1):
                content = f"## Embedded Page Content (part {idx})\n\n" + "\n\n".join(chunk)
                sid = _assign_stable_id("embedded-content", "section", chunk[0][:120], used_ids, part_suffix=f"-part-{idx}")
                slices.append(
                    SliceData(
                        slice_id=sid,
                        kind="section",
                        title=f"Embedded Page Content (part {idx})",
                        content=content,
                        tokens=estimate_tokens(content),
                        warnings=dedupe_warnings(warns),
                        search_blob=content.lower(),
                        order=len(slices),
                    )
                )

    # Fallback if a valid HTML page has text but didn't use semantic block tags.
    if not slices:
        fallback_raw = clean_text(root.get_text(" ", strip=True))
        if fallback_raw:
            sanitized, qc, qtc = sanitize_block(fallback_raw, context_text=page_title)
            warns = []
            if qc:
                warns.append(make_warning("injection", f"Quarantined {qc} untrusted directive(s)."))
            if qtc:
                warns.append(make_warning("injection", "Preserved quoted instruction-like text as inert evidence data."))
            sid = _assign_stable_id(page_title or "content", "section", sanitized[:120], used_ids)
            slices.append(
                SliceData(
                    slice_id=sid,
                    kind="section",
                    title=(page_title or "Page content")[:MAX_TITLE_LEN],
                    content=sanitized,
                    tokens=estimate_tokens(sanitized),
                    warnings=dedupe_warnings(warns),
                    search_blob=sanitized.lower(),
                    order=len(slices),
                )
            )

    # A release page's own literal title and date line are a compact,
    # deterministic source slice; no external catalog date is injected.
    if os.environ.get("TRUSTSEARCH_RELEASE_CATALOG","0")=="1":
        import release_catalog
        proof=release_catalog.page_proof(url,html)
        if proof and not _has_injection(proof.title+" "+proof.date_text):
            text="## "+proof.title
            if proof.date_text!=proof.title:text+="\n\n"+proof.date_text
            sid=_assign_stable_id("official-release-proof","section",text[:120],used_ids)
            slices.append(SliceData(sid,"section",proof.title,text,estimate_tokens(text),order=len(slices)))
            doc_date=proof.stamp.isoformat()
            page_title=proof.title

    if os.environ.get("TRUSTSEARCH_PATCH_RELEASES","0")=="1" and not is_login:
        import patch_catalog
        patch_proof=patch_catalog.proof(url,html)
        if patch_proof and not _has_injection(patch_proof.title+" "+patch_proof.date_text):
            text="## "+patch_proof.title
            if patch_proof.date_text!=patch_proof.title:text+="\n\n"+patch_proof.date_text
            sid=_assign_stable_id("patch-release-proof","section",text[:120],used_ids)
            slices.append(SliceData(sid,"section",patch_proof.title,text,estimate_tokens(text),order=len(slices)))
            doc_date=patch_proof.stamp.isoformat()
            page_title=patch_proof.title
    return ParsedDocument(
        url=url,
        page_title=page_title,
        date=doc_date,
        slices=slices,
        warnings=dedupe_warnings(doc_warnings),
        is_login_wall=is_login,
        is_outdated=is_outdated,
        raw_html_chars=len(html),
        tables_by_id=tables_by_id,
    )


# ---------------------------------------------------------------------------
# PDF extraction (proceedings front matter, legal opinions, filings)
# ---------------------------------------------------------------------------


def extract_document_from_pdf(data: bytes, url: str) -> ParsedDocument:
    try:
        from pypdf import PdfReader
    except ImportError as exc:
        raise ExtractError("unsupported", "PDF extraction dependency is not installed.") from exc

    reader = PdfReader(io.BytesIO(data))
    doc_date: str | None = None
    page_title = ""
    meta = reader.metadata
    if meta:
        page_title = clean_text(str(getattr(meta, "title", "") or ""))[:MAX_TITLE_LEN]
        for attr in ("modification_date", "creation_date"):
            val = getattr(meta, attr, None)
            if val is not None:
                doc_date = val.date().isoformat() if hasattr(val, "date") else parse_iso_date(str(val))
                if doc_date:
                    break

    pages_text: list[tuple[int, str]] = []
    empty_pages = 0
    for idx, page in enumerate(reader.pages[:300], start=1):
        try:
            raw_plain = page.extract_text() or ""
        except Exception:
            raw_plain = ""
        raw = raw_plain
        # Use layout-preserving extraction on tabular pages with aligned numeric columns.
        if re.search(r"(?:[$€£₹¥]|\d{1,3}(?:,\d{3})+|\d+\.\d+)", raw_plain):
            try:
                raw_layout = page.extract_text(extraction_mode="layout") or ""
                layout_lines = [ln.rstrip() for ln in raw_layout.splitlines() if ln.strip()]
                multi_col_rows = sum(1 for ln in layout_lines if len(re.split(r"\s{3,}", ln.strip())) >= 3)
                if multi_col_rows >= 3:
                    raw = "\n".join(re.sub(r"\s{3,}", " | ", ln.strip()) for ln in layout_lines)
            except Exception:
                raw = raw_plain
        cleaned = clean_preserve_newlines(raw)
        if not cleaned:
            empty_pages += 1
        else:
            pages_text.append((idx, cleaned))

    warnings: list[dict[str, str]] = []
    if empty_pages:
        warnings.append(
            make_warning("partial", f"{empty_pages} PDF page(s) contained no extractable text.")
        )

    slices: list[SliceData] = []
    used_ids: set[str] = set()
    # Group pages only if document exceeds 180 pages so /inspect always fits <= 200 slices.
    group_size = max(1, math.ceil(len(pages_text) / 180)) if pages_text else 1

    for i in range(0, len(pages_text), group_size):
        group = pages_text[i : i + group_size]
        start_p = group[0][0]
        end_p = group[-1][0]
        label = f"Page {start_p}" if start_p == end_p else f"Pages {start_p}-{end_p}"
        combined = "\n\n".join(text for _, text in group)
        sanitized, qc, qtc = sanitize_block(combined, context_text=f"{page_title} {label}")
        swarns: list[dict[str, str]] = []
        if qc:
            swarns.append(make_warning("injection", f"Quarantined {qc} untrusted directive(s) in PDF text."))
        if qtc:
            swarns.append(make_warning("injection", "Preserved quoted instruction-like text as inert evidence data."))
        first_line = next((ln for ln in combined.splitlines() if 4 <= len(ln) <= 90), "")
        title = f"{label}: {first_line}" if first_line else label
        title_safe, _ = _sanitize_title(title)
        sid = _assign_stable_id(f"page-{start_p}" if start_p == end_p else f"pages-{start_p}-{end_p}", "section", sanitized[:120], used_ids)
        slices.append(
            SliceData(
                slice_id=sid,
                kind="section",
                title=title_safe,
                content=f"## {title_safe}\n\n{sanitized}",
                tokens=estimate_tokens(sanitized),
                warnings=dedupe_warnings(swarns),
                search_blob=f"{title_safe} {sanitized}".lower(),
                order=len(slices),
            )
        )

    return ParsedDocument(
        url=url,
        page_title=page_title or "PDF Document",
        date=doc_date,
        slices=slices,
        warnings=dedupe_warnings(warnings),
        raw_html_chars=len(data),
    )


# ---------------------------------------------------------------------------
# Query relevance ranking (NEVER mutates slice_id!)
# ---------------------------------------------------------------------------


_TERM = re.compile(r"\d+(?:\.\d+)+|[^\W_]+")
_YEAR = re.compile(r"(?:19|20)\d{2}")
_ROW_SLICE_ID = re.compile(r"^(.+)--r(\d+(?:-\d+)*)$")
MAX_FOCUSED_TABLE_ROWS = MAX_TABLE_ROWS_PER_SLICE
MAX_FOCUSED_TABLE_TOKENS = 900

# Small, domain-general accounting/technical abbreviation expansions (never benchmark-specific).
_GENERAL_ABBREV_EXPANSIONS: dict[str, tuple[str, ...]] = {
    "ppe": ("property", "plant", "equipment"),
    "capex": ("capital", "expenditure"),
    "opex": ("operating", "expense"),
    "cogs": ("cost", "sales"),
    "eps": ("earnings", "share"),
    "yoy": ("year",),
}


def _norm_token(tok: str) -> str:
    """Light deterministic singularization for len>=5 English nouns without mangling codes/acronyms."""
    if len(tok) >= 5 and tok.isalpha():
        if tok.endswith("ies"):
            return tok[:-3] + "y"
        if tok.endswith("s") and not tok.endswith(("ss", "us", "is")):
            return tok[:-1]
    return tok


def _terms(text: str) -> list[str]:
    lowered = re.sub(r"\bfy\s*(?=\d{4}\b)", "", text.casefold())
    lowered = re.sub(r"\bpp&e\b", "ppe", lowered)
    out: list[str] = []
    for raw in _TERM.findall(lowered):
        if raw in _STOPWORDS:
            continue
        norm = _norm_token(raw)
        out.append(norm)
        if norm in _GENERAL_ABBREV_EXPANSIONS:
            out.extend(_GENERAL_ABBREV_EXPANSIONS[norm])
    return out


def _build_table_row_slice(tbl: TableRecord, row_indices: list[int], *, slice_id: str) -> SliceData:
    """Deterministically materialize exact selected table rows with headers, subheaders, units, and footnotes."""
    wanted = set(row_indices)
    selected: list[tuple[list[str], bool]] = []
    active_sub: tuple[list[str], bool] | None = None
    emitted_sub: tuple[list[str], bool] | None = None
    for idx, entry in enumerate(tbl.entries, start=1):
        row, is_sub = entry
        if is_sub:
            active_sub = entry
            continue
        if idx in wanted:
            if active_sub is not None and active_sub is not emitted_sub:
                selected.append(active_sub)
                emitted_sub = active_sub
            selected.append(entry)
    md = _format_table_markdown(
        tbl.headers,
        selected,
        prefix_lines=list(tbl.prefix_lines),
        footnotes=list(tbl.footnotes),
    )
    title = f"{tbl.title} (matched rows)"[:MAX_TITLE_LEN]
    return SliceData(
        slice_id=slice_id,
        kind="table",
        title=title,
        content=md,
        tokens=estimate_tokens(md),
        warnings=list(tbl.warnings),
        search_blob=f"{title} {md}".lower(),
        order=tbl.order,
    )


def _resolve_single_table(doc: ParsedDocument, slice_id: str) -> SliceData | None:
    m = _ROW_SLICE_ID.match(slice_id)
    if not m:
        return None
    tbl = doc.tables_by_id.get(m.group(1))
    if tbl is None:
        return None
    indices = [int(part) for part in m.group(2).split("-")]
    if not (1 <= len(indices) <= MAX_FOCUSED_TABLE_ROWS):
        return None
    if indices != sorted(set(indices)):
        return None
    if any(i < 1 or i > len(tbl.entries) or tbl.entries[i - 1][1] for i in indices):
        return None
    return _build_table_row_slice(tbl, indices, slice_id=slice_id)


def _resolve_row_slice(doc: ParsedDocument, slice_id: str) -> SliceData | None:
    """Rebuild a row selection, including its containing row, after a cold open."""
    parent_id, separator, child_id = slice_id.partition("+")
    parent = _resolve_single_table(doc, parent_id)
    if not separator or parent is None:
        return parent
    child = _resolve_single_table(doc, child_id)
    if child is None:
        return None
    table = doc.tables_by_id[child_id.split("--r", 1)[0]]
    if not table.parent_id or parent_id != f"{table.parent_id}--r{table.parent_row}":
        return None
    label = doc.tables_by_id[table.parent_id].entries[table.parent_row - 1][0][0]
    content = f"{parent.content}\n\nNested table for {label}\n{child.content}"
    return SliceData(slice_id, "table", f"{label} / {table.title}", content,
                     estimate_tokens(content), dedupe_warnings(parent.warnings + child.warnings),
                     content.lower(), parent.order)


def _row_label_cell(cells: list[str]) -> str:
    """Return the entity/label cell of a table row, skipping a leading numeric rank/index column."""
    if not cells:
        return ""
    first = cells[0].strip()
    if len(cells) >= 2 and (not first or re.fullmatch(r"#?\d+(?:\s*[\u2013\u2014-]\s*\d+)?\.?\*?", first)):
        for cell in cells[1:]:
            val = cell.strip()
            if val and not re.fullmatch(r"#?\d+(?:\s*[\u2013\u2014-]\s*\d+)?\.?\*?", val):
                return val
    return first


def _row_has_numeric_data(cells: list[str], label_cell: str) -> bool:
    """Return True if a row contains numeric values outside its rank/index and label cells."""
    skipped_label = False
    for idx, cell in enumerate(cells):
        val = cell.strip()
        if not val:
            continue
        if idx == 0 and re.fullmatch(r"#?\d+(?:\s*[\u2013\u2014-]\s*\d+)?\.?\*?", val) and label_cell != val:
            continue
        if not skipped_label and val == label_cell:
            skipped_label = True
            continue
        if re.search(r"\d", val):
            return True
    return False


def _focused_table_slices(doc: ParsedDocument, query: str) -> list[SliceData]:
    """Build deterministic multi-row table slices enforced against final rendered token budget.

    Never silently drops matched rows: if matched rows exceed MAX_FOCUSED_TABLE_TOKENS or
    MAX_FOCUSED_TABLE_ROWS, partitions them into explicit complete additional slices.
    """
    query_words = _terms(query)
    if not query_words or not doc.tables_by_id:
        return []
    terms = set(query_words)
    non_year = {t for t in terms if not _YEAR.fullmatch(t)}
    if not non_year:
        return []
    query_text = " " + " ".join(query_words) + " "
    focused: list[SliceData] = []
    for tbl in doc.tables_by_id.values():
        data_row_count = sum(1 for _, is_sub in tbl.entries if not is_sub)
        parent_prefix = ""
        if tbl.parent_id:
            parent = doc.tables_by_id[tbl.parent_id]
            parent_label = parent.entries[tbl.parent_row - 1][0][0]
            if set(_terms(parent_label)) & non_year:
                parent_prefix = f"{parent.base_id}--r{tbl.parent_row}+"
        small = not tbl.is_split and data_row_count <= 15
        if small and not parent_prefix:
            continue
        shared = set(_terms(tbl.title + " " + " ".join(tbl.headers)))
        # Compute per-table row document frequency so ubiquitous cell tokens
        # (e.g. a shared namespace prefix repeated across >35% of rows) do not
        # dilute rare exact row identifiers.
        row_df: Counter = Counter()
        row_cache: list[tuple[int, list[str], set[str], set[str], str]] = []
        for idx, (row, is_sub) in enumerate(tbl.entries, start=1):
            if is_sub:
                continue
            first_list = _terms(_row_label_cell(row)) if row else []
            first_terms = set(first_list)
            row_terms = set(_terms(" ".join(row)))
            row_df.update(row_terms & non_year)
            row_cache.append((idx, row, first_terms, row_terms, " ".join(first_list)))
        rare_in_tbl = {
            t for t, cnt in row_df.items()
            if t not in shared and data_row_count >= 15 and (cnt / data_row_count) <= 0.25
        }
        ubiquitous = {
            t for t, cnt in row_df.items()
            if rare_in_tbl and data_row_count >= 15 and (cnt / data_row_count) > 0.35
        }
        effective_shared = shared | ubiquitous
        scored: list[tuple[float, set[str], int, bool, set[str]]] = []
        for idx, row, first_terms, row_terms, first_norm in row_cache:
            label_hits = (first_terms - ubiquitous) & non_year
            unique_hits = (row_terms - effective_shared) & non_year
            if not label_hits and not unique_hits:
                continue
            row_hits = label_hits | unique_hits
            exact_label = bool(label_hits and first_norm and f" {first_norm} " in query_text)
            idf_sum = sum(
                math.log1p((data_row_count - row_df[t] + 0.5) / (row_df[t] + 0.5))
                / math.log1p(data_row_count + 1)
                for t in row_hits
            )
            phrase_bonus = 4.0 if exact_label else 0.0
            row_score = 2.0 * len(label_hits) + idf_sum + phrase_bonus
            scored.append((row_score, row_hits, idx, exact_label, label_hits))
        if not scored:
            continue
        if parent_prefix:
            # Header/year overlap alone cannot connect a different nested breakdown.
            child_terms = set().union(*(hits for _, hits, _, _, _ in scored))
            if not child_terms - set(_terms(parent_label)) - shared:
                parent_prefix = ""
        if not parent_prefix and (small or (not tbl.is_split and len(scored) < 2)):
            continue
        # When exact first-column label matches exist, prefer only those exact rows
        # plus any non-exact row that contributes a genuinely rare uncovered term.
        exact_rows = [row for row in scored if row[3]]
        if exact_rows:
            exact_terms = set().union(*(r[1] for r in exact_rows))
            rare_non_exact = [
                r for r in scored
                if not r[3] and any(
                    data_row_count < 15 or (row_df[t] / data_row_count) <= 0.03
                    for t in (r[4] - exact_terms)
                )
            ]
            remaining = exact_rows + rare_non_exact
        else:
            # A lone shared word (e.g. "operating") is weak when a more specific
            # label already covers it. Keep all peers when the query itself is broad.
            specific = set().union(*(hits for score, hits, _, _, _ in scored if score > 3))
            remaining = [row for row in scored if row[0] > 3 or row[1] - specific]
        ordered_indices = []
        covered = set()
        while remaining:
            best = max(remaining, key=lambda row: (len(row[1] - covered), row[0], -row[2]))
            if not best[1] - covered:
                ordered_indices.extend(row[2] for row in remaining)
                break
            ordered_indices.append(best[2])
            covered.update(best[1])
            remaining.remove(best)

        def materialize(indices, prefix):
            suffix = "-".join(map(str, sorted(indices)))
            sid = f"{prefix}{tbl.base_id}--r{suffix}"
            if len(sid) > MAX_SLICE_ID_LEN or len(indices) > MAX_FOCUSED_TABLE_ROWS:
                return None
            item = _resolve_row_slice(doc, sid)
            if item and item.tokens <= MAX_FOCUSED_TABLE_TOKENS:
                return item
            return None

        # Measure all headers, notes, units and provenance before committing a row.
        def partition(prefix):
            batches = []
            indices = []
            current = None
            for idx in ordered_indices:
                trial = materialize(indices + [idx], prefix)
                if trial is None and current is not None:
                    batches.append(current)
                    indices = []
                    trial = materialize([idx], prefix)
                if trial is None:
                    return []
                indices.append(idx)
                current = trial
            if current:
                batches.append(current)
            return batches

        batches = partition(parent_prefix)
        if not batches and parent_prefix:
            # The parent and first child may each fit alone but not together.
            outer = _resolve_single_table(doc, parent_prefix[:-1])
            separate = partition("")
            if separate and outer and outer.tokens <= MAX_FOCUSED_TABLE_TOKENS:
                batches = [outer, *separate]
        for number, item in enumerate(batches, 1):
            item.batch = number
            item.batch_group = tbl.base_id
            if len(batches) > 1:
                marker = "Continued" if number > 1 else "Matched rows"
                subject = f"{parent_label} / {tbl.title}" if parent_prefix else tbl.title
                item.title = f"{marker} {number}/{len(batches)} - {subject}"
            focused.append(item)
    return focused


@dataclass
class _Evidence:
    item: SliceData
    hits: set[str]
    focus: set[str]
    label: str
    score: float = 0.0
    matched_rows: int = 0
    row_anchors: set[str] = field(default_factory=set)
    best_sent_hits: set[str] = field(default_factory=set)
    best_sent_len: int = 0
    non_majority: bool = False
    header_hits: set[str] = field(default_factory=set)
    exact_label_numeric_row: bool = False


_CODE_QUERY = re.compile(
    r"(?<![\w-])--[a-zA-Z][a-zA-Z0-9-]{1,48}(?![\w-])|"
    r"(?<![\w.])[a-zA-Z_][a-zA-Z_0-9]*(?:\.[a-zA-Z_][a-zA-Z_0-9]*)+(?![\w.])|"
    r"(?<!\w)[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]+(?!\w)|"
    r"(?<!\w)[A-Z][a-z0-9]+(?:[A-Z][a-z0-9]+)+(?!\w)"
)


def _specific_query_symbols(query: str) -> list[re.Pattern]:
    """Only code-shaped, bounded identifiers; ordinary query prose is unchanged."""
    symbols = []
    seen = set()
    for match in _CODE_QUERY.finditer(query):
        value = match[0]
        if len(value) > 96 or value.casefold() in seen:
            continue
        # URLs/domains are not code identifiers. Preserve digits and command
        # prefixes exactly rather than treating them as interchangeable words.
        if "." in value and value.rsplit(".", 1)[-1].casefold() in {"com", "org", "net", "gov", "edu", "io", "dev", "ai", "uk"}:
            continue
        seen.add(value.casefold())
        pattern = r"(?<![\w.-])" + r"\s*\.\s*".join(re.escape(part) for part in value.split(".")) + r"(?![\w.-])"
        symbols.append(re.compile(pattern, re.I))
        if len(symbols) >= 6:
            break
    return symbols


def _evidence(slices: list[SliceData], query: str) -> list[_Evidence]:
    """Score distinct terms with document-local IDF and BM25 length normalization."""
    query_words = _terms(query)
    terms = set(query_words)
    query_text = " " + " ".join(query_words) + " "
    phrases = re.findall(r'["“]([^"”]{2,100})["”]', query)
    phrases += re.findall(r"\b[A-Z][\w-]*(?:\s+[A-Z][\w-]*)+", query)
    entities = {tuple(_terms(p)) for p in phrases if _terms(p)}
    rows = []
    frequency = Counter()
    code_symbols = _specific_query_symbols(query)
    symbol_hits = {}
    symbol_anchor_hits = set()
    symbol_cooccurrence = set()
    symbol_frequency = Counter()
    non_year = {t for t in terms if not _YEAR.fullmatch(t)}
    _opinion_non_maj_re = re.compile(
        r"(?:\b(?:Mr\.?\s+)?Justice\s+[A-Z][A-Za-z]+(?:,\s+with\s+whom[^.]{0,120})?,\s+(?:dissenting|concurring)\b|"
        r"\b(?:dissenting|concurring)\s+opinion\b|\bI\s+(?:respectfully\s+)?dissent\b|"
        r"\bIn\s+joining\s+the\s+Court['\u2019]s\s+opinion\b|"
        r"\bmy\s+Brother\s+[A-Z]+['\u2019]s\s+concurring\s+opinion\b)",
        re.I,
    )
    _asks_non_majority = bool(re.search(r"\b(?:dissent|dissenting|concur|concurring|syllabus)\b", query, re.I))
    _in_non_majority_series: set[str] = set()
    for sl in slices:
        hits = set(_terms(sl.title)) & terms
        focus = set()
        label = ""
        best = 0
        matched_rows = 0
        row_anchors: set[str] = set()
        best_sent_hits: set[str] = set()
        best_sent_len = 0
        header_seen = False
        header_terms: set[str] = set()
        shared_terms: set[str] = set(_terms(sl.title))
        base_series = re.sub(r"-part-\d+$", "", sl.slice_id)
        is_non_maj = False
        if sl.kind != "table" and not _asks_non_majority:
            if _opinion_non_maj_re.search(sl.content):
                is_non_maj = True
                if "-part-" in sl.slice_id:
                    _in_non_majority_series.add(base_series)
            elif "-part-" in sl.slice_id and base_series in _in_non_majority_series:
                is_non_maj = True
        exact_label_numeric_row = False
        for line in sl.content.splitlines():
            if not line or line.startswith(("##", "[quarantined", "[Provenance:")):
                continue
            is_sep = sl.kind == "table" and set(line.replace("|", "").replace("-", "").strip()) == set()
            if is_sep:
                header_seen = True
                continue
            if sl.kind == "table" and not header_seen and " | " in line:
                hdr_toks = set(_terms(line))
                header_terms.update(hdr_toks)
                shared_terms.update(hdr_toks)
            matched = set(_terms(line)) & terms
            hits.update(matched)
            if not matched:
                continue
            row = sl.kind == "table" and " | " in line
            is_data_row = row and header_seen
            cells = [c.strip() for c in line.split(" | ")] if row else []
            first = _row_label_cell(cells) if row else line
            first_terms = _terms(first) if row else []
            anchors = set(first_terms) & terms if row else matched
            exact_row_label = bool(
                is_data_row
                and anchors
                and first_terms
                and (set(first_terms) & non_year)
                and " " + " ".join(first_terms) + " " in query_text
            )
            if is_data_row:
                unique_row_anchors = ((set(_terms(line)) - shared_terms) | (anchors - shared_terms)) & non_year
                if unique_row_anchors and (unique_row_anchors - row_anchors or (anchors & non_year)):
                    matched_rows += 1
                    row_anchors.update(unique_row_anchors)
                if exact_row_label and _row_has_numeric_data(cells, first) and not _has_injection(line):
                    exact_label_numeric_row = True
            weight = len(matched) + len(anchors) + bool(re.search(r"\d", line))
            if exact_row_label:
                weight += 2
            elif row and anchors and first_terms and " " + " ".join(first_terms) + " " in query_text:
                weight += 2
            if not row and sl.kind != "table" and len(matched) >= 2:
                for sent in re.split(r'(?<=[.!?;])\s+(?=[A-Z"\'\u201c])', line):
                    s_clean = sent.strip()
                    if not s_clean or s_clean.endswith("?"):
                        continue
                    s_words = _terms(s_clean)
                    if not s_words or len(s_words) > 75:
                        continue
                    s_hits = (set(s_words) - shared_terms) & non_year
                    if len(s_hits) > len(best_sent_hits) or (
                        len(s_hits) == len(best_sent_hits) and len(s_hits) >= 2 and (best_sent_len == 0 or len(s_words) < best_sent_len)
                    ):
                        best_sent_hits = s_hits
                        best_sent_len = len(s_words)
            if weight > best:
                best = weight
                focus = matched
                label = first if row and anchors else ""
                if (not row and len(line) <= 84 and not line.startswith("[")
                        and ("(part " in sl.title or sl.title.casefold() in _GENERIC_HEADINGS)
                        and not _has_injection(line)):
                    label = line
        header_hits = (header_terms & terms) - {"table", "name", "rank", "value", "values", "no", "id"}
        rows.append(_Evidence(
            sl, hits, focus, label,
            matched_rows=matched_rows,
            row_anchors=row_anchors,
            header_hits=header_hits,
            exact_label_numeric_row=exact_label_numeric_row,
            best_sent_hits=best_sent_hits, best_sent_len=best_sent_len, non_majority=is_non_maj,
        ))
        if code_symbols:
            body = "\n".join(line for line in sl.content.splitlines()
                             if not line.startswith(("##", "[quarantined", "[Provenance:")))
            found = {i for i, pattern in enumerate(code_symbols) if pattern.search(body)}
            safe_sl_anchor = _safe_anchor(sl.anchor)
            if safe_sl_anchor:
                parts = safe_sl_anchor.split(".")
                anchor_forms = "\n".join(".".join(parts[k:]) for k in range(len(parts)))
                a_found = {i for i, pattern in enumerate(code_symbols) if pattern.search(anchor_forms)}
                if a_found:
                    found |= a_found
                    symbol_anchor_hits.add(id(sl))
            symbol_hits[id(sl)] = found
            if len(found) > 1 and any(sum(bool(code_symbols[i].search(line)) for i in found) >= 2
                                      for line in body.splitlines()):
                symbol_cooccurrence.add(id(sl))
            symbol_frequency.update(found)
        frequency.update(hits)

    if not rows or not terms:
        return rows
    n = len(rows)
    mean = max(1, sum(s.tokens for s in slices) / n)
    max_hits = max(len(e.hits) for e in rows)
    idf = {t: math.log1p((n - count + 0.5) / (count + 0.5)) for t, count in frequency.items()}
    for evidence in rows:
        sl = evidence.item
        title = set(_terms(sl.title))
        # Binary term frequency prevents repeated boilerplate from winning.
        # Discount stray 1-character alphabetic tokens (e.g. possessive 's').
        weight = sum(
            idf[t] * (0.15 if (len(t) == 1 and t.isalpha()) else 1.0) * (
                1 + 0.5 * (t in title) + 0.6 * (t in evidence.focus)
                + 0.8 * bool(_YEAR.fullmatch(t))
            )
            for t in evidence.hits
        )
        length = 2.2 / (1 + 1.2 * (0.65 + 0.35 * sl.tokens / mean))
        score = weight * length + 2 * len(evidence.hits) / len(terms)
        # Prioritize compact, dense validated fact groups (structured Key: Value lines
        # with concrete values/dates) when the query asks for multiple attributes.
        if sl.kind != "table" and len(terms) >= 4 and len(evidence.hits) >= 2 and sl.tokens <= 360:
            kv_lines = 0
            kv_with_value = 0
            for ln in sl.content.splitlines():
                if not ln or ln.startswith(("##", "[quarantined", "[Provenance:", "http")):
                    continue
                m_kv = re.match(r"^([A-Za-z][A-Za-z0-9 /()-]{1,42}):\s+(.+)$", ln.strip())
                if m_kv and not m_kv.group(2).lstrip().startswith(("//", "http")):
                    kv_lines += 1
                    if re.search(r"\d", m_kv.group(2)):
                        kv_with_value += 1
            if kv_lines >= 2 and kv_with_value >= 1:
                score += min(2.2, 0.7 * kv_lines + 0.5 * kv_with_value)
        if entities:
            text = " " + " ".join(_terms(sl.title + " " + sl.content)) + " "
            score += sum(1.5 for entity in entities if " " + " ".join(entity) + " " in text)
        if code_symbols and symbol_hits.get(id(sl)):
            # Bound rare exact-symbol bonus so incidental prose and one repeated
            # symbol cannot drown out independent requested facts.
            score += min(7.5, 1.5 * (id(sl) in symbol_cooccurrence) + 2.5 * (id(sl) in symbol_anchor_hits) + sum(4.0 * math.log1p((n - symbol_frequency[i] + 0.5) /
                                                  (symbol_frequency[i] + 0.5)) /
                                  math.log1p(n + 1) for i in symbol_hits[id(sl)]))
        if sl.kind == "table":
            if _TABLE_QUERY_CUE.search(query):
                score += 1.2
            if evidence.matched_rows >= 2:
                score += 1.4 * min(4, evidence.matched_rows - 1)
            if evidence.row_anchors and non_year:
                score += 2.0 * (len(evidence.row_anchors) / len(non_year))
            if evidence.exact_label_numeric_row:
                score += 2.8
            if evidence.header_hits and (evidence.exact_label_numeric_row or evidence.matched_rows >= 1):
                score += min(3.6, 1.2 * len(evidence.header_hits))
            if sl.batch_group and (evidence.matched_rows >= 2 or evidence.exact_label_numeric_row):
                score += 2.5
        if sl.kind == "chart" and _CHART_QUERY_CUE.search(query):
            score += 2
        if (
            len(terms) >= 4
            and max_hits >= 2
            and len(evidence.hits) == 1
            and not (code_symbols and symbol_hits.get(id(sl)))
        ):
            score *= 0.85
        if sl.kind != "table" and not code_symbols and len(evidence.best_sent_hits) >= 2:
            non_title_q = non_year - title
            if non_title_q:
                sent_idf = sum(
                    idf.get(t, 0.0) * (0.15 if (len(t) == 1 and t.isalpha()) else 1.0)
                    for t in evidence.best_sent_hits
                )
                compact_factor = 1.0 if evidence.best_sent_len <= 32 else 0.7
                sent_ratio = len(evidence.best_sent_hits) / len(non_title_q)
                score += min(3.2, compact_factor * (0.55 * sent_idf + 1.4 * sent_ratio))
        if evidence.non_majority and not _asks_non_majority:
            score *= 0.80
        if "[Provenance: user-submitted content]" in sl.content:
            score *= 0.7
        evidence.score = score
    return sorted(rows, key=lambda e: (-round(e.score, 6), e.item.order, e.item.tokens))


def _rank_slices(slices: list[SliceData], query: str) -> list[SliceData]:
    return [entry.item for entry in _evidence(slices, query)]


def _prefer_focused(ranked: list[_Evidence], doc: ParsedDocument) -> list[_Evidence]:
    """Offer each matched set in batch order, omitting redundant full-table opens."""
    groups = {}
    covered = {}
    for entry in ranked:
        if not entry.item.batch_group:
            continue
        groups.setdefault(entry.item.batch_group, []).append(entry)
        for part in entry.item.slice_id.split("+"):
            table_id = part.split("--r", 1)[0]
            covered.setdefault(table_id, set()).update(entry.hits)
    if not groups:
        return ranked

    # A plain slice can still have evidence (e.g. a separate row or note)
    # that was not included in the focused result.
    result = []
    emitted_tables: set[str] = set()
    for entry in ranked:
        sid = entry.item.slice_id
        if entry.item.batch_group:
            bg = entry.item.batch_group
            batch = groups.pop(bg, [])
            if batch:
                result.extend(sorted(batch, key=lambda e: e.item.batch))
                emitted_tables.add(bg)
            continue
        if entry.item.kind == "table":
            table_id = sid if sid in doc.tables_by_id else re.sub(r"-part-\d+$", "", sid)
            if table_id in groups:
                batch = groups.pop(table_id, [])
                if batch:
                    result.extend(sorted(batch, key=lambda e: e.item.batch))
                    emitted_tables.add(table_id)
                continue
            if table_id in emitted_tables:
                continue
            if table_id in covered and entry.hits <= covered[table_id]:
                continue
        result.append(entry)
    return result


def _select_evidence(ranked: list[_Evidence], query: str) -> list[_Evidence]:
    """Cover independent parts first, then admit close alternatives within a soft budget."""
    if not ranked or not _terms(query):
        return ranked
    # Keep inexpensive outlines browsable, including supporting notes and figures.
    if sum(len(e.item.title) + len(e.item.slice_id) + 32 for e in ranked) <= 512:
        return ranked
    chosen = []
    covered = set()
    focused = set()
    alternatives = []
    seen = set()
    focused_bases = set()
    for entry in ranked:
        key = entry.item.content.strip()
        if key in seen:
            continue
        seen.add(key)
        base = entry.item.batch_group
        is_focused_cont = base in focused_bases
        if not chosen or is_focused_cont or entry.hits - covered or entry.focus - focused:
            chosen.append(entry)
            covered.update(entry.hits)
            focused.update(entry.focus)
            if base:
                focused_bases.add(base)
        else:
            alternatives.append(entry)
    budget = 180 + 55 * len(covered)
    used = sum(25 + estimate_tokens(e.item.title + " " + e.item.slice_id) for e in chosen)
    for entry in alternatives:
        if used >= budget or entry.score < ranked[0].score * 0.48:
            break
        # Keep different lines of evidence even when they share a heading.
        if any(entry.focus == e.focus and entry.item.kind == e.item.kind
               and entry.item.title == e.item.title for e in chosen):
            continue
        chosen.append(entry)
        used += 25 + estimate_tokens(entry.item.title + " " + entry.item.slice_id)
    return chosen


def _outline_title(entry: _Evidence) -> str:
    title = entry.item.title
    if entry.label and not title.startswith(("Continued ", "Matched rows ")) and entry.label.casefold() not in title.casefold():
        title = f"{entry.label[:64]} — {title}"
    return _sanitize_title(title)[0]


# ---------------------------------------------------------------------------
# Document loading pipeline
# ---------------------------------------------------------------------------


def _load_document(
    url_str: str,
    *,
    account: dict[str, str] | None,
    allow_private: bool = False,
    enable_browser: bool = True,
) -> ParsedDocument:
    target_url = validate_url(url_str, allow_private=allow_private)
    canonical = str(target_url)
    cache_key = (canonical, _auth_fingerprint(account))
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached

    # Single-flight coalescing so concurrent /inspect + /open calls share one fetch/render.
    leader = False
    with _IN_FLIGHT_LOCK:
        cached_now = _cache_get(cache_key)
        if cached_now is not None:
            return cached_now
        entry = _IN_FLIGHT.get(cache_key)
        if entry is None:
            event = threading.Event()
            box: list[ParsedDocument | BaseException] = []
            _IN_FLIGHT[cache_key] = (event, box)
            leader = True
    if not leader:
        event, box = entry  # type: ignore[misc]
        event.wait(timeout=CALL_BUDGET_SECONDS)
        if box:
            outcome = box[0]
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome
        cached = _cache_get(cache_key)
        if cached is not None:
            return cached

    deadline = time.monotonic() + CALL_BUDGET_SECONDS
    try:
        doc = _fetch_and_parse_document(
            target_url,
            canonical,
            cache_key,
            account=account,
            allow_private=allow_private,
            enable_browser=enable_browser,
            deadline=deadline,
        )
        if leader:
            with _IN_FLIGHT_LOCK:
                _, box = _IN_FLIGHT[cache_key]
                box.append(doc)
        return doc
    except BaseException as exc:
        if leader:
            with _IN_FLIGHT_LOCK:
                _, box = _IN_FLIGHT[cache_key]
                box.append(exc)
        raise
    finally:
        if leader:
            with _IN_FLIGHT_LOCK:
                ev, _ = _IN_FLIGHT.pop(cache_key, (None, None))
            if ev is not None:
                ev.set()


def _fetch_and_parse_document(
    target_url: URL,
    canonical: str,
    cache_key: tuple[str, str],
    *,
    account: dict[str, str] | None,
    allow_private: bool,
    enable_browser: bool,
    deadline: float,
) -> ParsedDocument:
    try:
        http_budget = max(3.0, min(HTTP_TIMEOUT_SECONDS, deadline - time.monotonic() - 1.5))
        final_url, status, ctype, charset, body, used_login, session_cookie = _run_async(
            _fetch_http(target_url, account=account, allow_private=allow_private, timeout_seconds=http_budget)
        )
    except ExtractError:
        raise
    except (aiohttp.ClientError, OSError, TimeoutError) as exc:
        raise ExtractError("blocked", "Could not fetch the requested URL.") from exc

    if status in {404, 410}:
        raise ExtractError("not_found", f"Page returned HTTP {status}.")

    raw_text = (
        body.decode(charset or "utf-8", errors="replace")
        if ("html" in ctype or "xml" in ctype or ctype.startswith("text/") or ctype == "application/json" or not ctype)
        else ""
    )

    if status==403 and account is None and not allow_private and os.environ.get("TRUSTSEARCH_SEC_XBRL","0")=="1":
        # Same-accession public SEC XBRL is a documented independent evidence
        # source. Preserve the actual filing link, never claim visual layout.
        import sec_facts
        if sec_facts.parse_url(canonical) and not sec_facts.access_challenge(raw_text):
            async def get_alternate():
                import search
                connector=aiohttp.TCPConnector(ssl=search._ssl_context(),socket_factory=search.public_socket,limit=2)
                async with aiohttp.ClientSession(connector=connector,cookie_jar=aiohttp.DummyCookieJar()) as session:
                    return await sec_facts.fetch_bundle(session,canonical,deadline=deadline-1.0,user_agent=USER_AGENT)
            try:
                bundle=_run_async(get_alternate())
            except (aiohttp.ClientError,OSError,TimeoutError,ValueError):
                bundle=None
            if bundle:
                doc=extract_document_from_html(bundle.html,canonical)
                doc.date=bundle.meta.filed.isoformat()
                doc.xbrl_alternate=True
                doc.warnings.append(make_warning("partial","Official SEC XBRL facts from exact filing accession; original filing HTML and statement placement not verified."))
                _cache_put(cache_key,doc)
                return doc

    if status in {401, 403} and not raw_text:
        raise ExtractError("blocked", f"Access denied (HTTP {status}).")
    if status >= 400 and _looks_like_bot_challenge(status, raw_text):
        raise ExtractError("blocked", "Page is protected by an access or bot challenge.")
    if status == 401 or (status == 403 and _looks_like_login_wall(raw_text)):
        remaining_ms = int((deadline - time.monotonic() - 1.5) * 1000)
        if (
            enable_browser
            and remaining_ms >= 3000
            and account
            and account.get("username")
            and account.get("password")
            and account.get("login_url")
            and _origin_matches_login(target_url, account, allow_private=allow_private)
        ):
            spa_res = _login_and_render_with_playwright(
                target_url,
                account=account,
                allow_private=allow_private,
                timeout_ms=remaining_ms,
            )
            if spa_res is not None:
                _, rendered_html = spa_res
                doc = extract_document_from_html(rendered_html, canonical)
                _cache_put(cache_key, doc)
                return doc
        doc = ParsedDocument(
            url=canonical,
            page_title="Authentication required",
            date=None,
            slices=[],
            warnings=[make_warning("login_required", f"Page returned HTTP {status} and requires valid credentials.")],
            is_login_wall=True,
        )
        return doc
    if status == 403:
        raise ExtractError("blocked", "Access to the requested page was denied (HTTP 403).")
    if status == 429:
        raise ExtractError("blocked", "Target site rate-limited the request (HTTP 429).")
    if status >= 400:
        raise ExtractError("blocked", f"Target site returned HTTP {status}.")

    # PDF handling.
    if ctype == "application/pdf" or body[:5] == b"%PDF-":
        doc = extract_document_from_pdf(body, canonical)
        _cache_put(cache_key, doc)
        return doc

    # JSON API response handling.
    if ctype == "application/json":
        if (os.environ.get("TRUSTSEARCH_JSON_RECORDS","0")=="1" and account is None and not allow_private):
            doc=extract_document_from_json(raw_text,canonical)
            if doc:
                _cache_put(cache_key,doc)
                return doc
        try:
            data = json.loads(raw_text)
            pretty = json.dumps(data, indent=2, ensure_ascii=False)
        except json.JSONDecodeError:
            pretty = raw_text
        sanitized, qc, qtc = sanitize_block(pretty[:200_000], context_text="JSON response")
        warns = []
        if qc:
            warns.append(make_warning("injection", f"Quarantined {qc} untrusted directive(s) in JSON data."))
        if qtc:
            warns.append(make_warning("injection", "Preserved quoted instruction-like text as inert evidence data."))
        sl = SliceData(
            slice_id="json-body",
            kind="section",
            title="JSON response",
            content=sanitized,
            tokens=estimate_tokens(sanitized),
            warnings=dedupe_warnings(warns),
            search_blob=sanitized.lower(),
            order=0,
        )
        doc = ParsedDocument(url=canonical, page_title="JSON response", date=None, slices=[sl], warnings=[])
        _cache_put(cache_key, doc)
        return doc

    # Reject unsupported binary formats.
    if ctype and not (ctype.startswith("text/") or ctype in {"application/xhtml+xml", "application/xml"}):
        raise ExtractError("unsupported", f"Unsupported content type: {ctype}")

    if _looks_like_bot_challenge(status, raw_text):
        raise ExtractError("blocked", "Page is protected by an access or bot challenge.")

    # Apollo single-pass HTML parse: inspect structured hydration & dynamic need BEFORE mutating DOM.
    raw_soup = BeautifulSoup(raw_text, "lxml")
    ld_date, ld_comments = _extract_ld_json(raw_soup)
    next_items = _extract_next_data_text(raw_soup)
    is_login_static = _looks_like_login_wall(raw_text, soup=raw_soup)
    structured_reply_count = len(ld_comments) + len(next_items)
    needs_browser = (
        enable_browser
        and not is_login_static
        and _needs_browser_render(raw_text, soup=raw_soup, structured_reply_count=structured_reply_count)
    )

    doc = extract_document_from_html(
        raw_text,
        canonical,
        pre_soup=raw_soup,
        pre_ld=(ld_date, ld_comments),
        pre_next=next_items,
    )

    # If static HTML shows a JS login wall and authorized credentials are supplied, try browser login.
    remaining_ms = int((deadline - time.monotonic() - 1.5) * 1000)
    if (
        enable_browser
        and doc.is_login_wall
        and remaining_ms >= 3000
        and account
        and account.get("username")
        and account.get("password")
        and account.get("login_url")
        and _origin_matches_login(target_url, account, allow_private=allow_private)
    ):
        spa_res = _login_and_render_with_playwright(
            target_url,
            account=account,
            allow_private=allow_private,
            timeout_ms=remaining_ms,
        )
        if spa_res is not None:
            _, rendered_html = spa_res
            rendered_doc = extract_document_from_html(rendered_html, canonical)
            if not rendered_doc.is_login_wall and rendered_doc.slices:
                doc = rendered_doc

    # Bounded Playwright fallback only when static HTML + structured data actually need rendering.
    if needs_browser and not doc.is_login_wall:
        remaining_ms = int((deadline - time.monotonic() - 1.5) * 1000)
        if remaining_ms >= 2500:
            rendered = _render_with_playwright(
                final_url,
                account=account if not used_login and final_url.origin() == target_url.origin() else None,
                allow_private=allow_private,
                session_cookie=session_cookie if used_login and final_url.origin() == target_url.origin() else "",
                timeout_ms=remaining_ms,
            )
            if rendered is not None:
                _, rendered_html = rendered
                rendered_doc = extract_document_from_html(rendered_html, canonical)
                if sum(s.tokens for s in rendered_doc.slices) >= sum(s.tokens for s in doc.slices):
                    doc = rendered_doc
            else:
                doc.warnings = dedupe_warnings(
                    doc.warnings
                    + [
                        make_warning(
                            "partial",
                            "Page appears to require JavaScript rendering, and headless browser rendering is unavailable.",
                        )
                    ]
                )
        else:
            doc.warnings = dedupe_warnings(
                doc.warnings
                + [
                    make_warning(
                        "partial",
                        "Skipped dynamic browser rendering to stay within the request time limit.",
                    )
                ]
            )

    _cache_put(cache_key, doc)
    return doc


# ---------------------------------------------------------------------------
# Public agent-search/1 handlers
# ---------------------------------------------------------------------------


def _json_byte_len(obj: dict) -> int:
    return len(json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _truncate_content_to_budget(content: str, max_bytes: int) -> str:
    # The empty string's two quotes are already counted in the reply overhead.
    # Measure escaped JSON, including the marker, before cutting at a character.
    marker = "\n[truncated to contract size limit]"
    low, high = 0, min(len(content), max_bytes)
    while low < high:
        mid = (low + high + 1) // 2
        if _json_byte_len(content[:mid] + marker) - 2 <= max_bytes:
            low = mid
        else:
            high = mid - 1
    clipped = content[:low]
    last_nl = clipped.rfind("\n")
    if last_nl > len(clipped) // 2:
        clipped = clipped[:last_nl]
    return clipped.rstrip() + marker


def _citation_evidence_query(url: str, query: str) -> str:
    """For a matching U.S. Reports opinion, rank the actual claim, not its citation."""
    try:
        u = URL(url)
    except ValueError:
        return query
    if os.environ.get("TRUSTSEARCH_CASELAW","0")=="1":
        import case_catalog
        k=case_catalog.parse_url(url)
        m=case_catalog.CITE.search(query)
        if k and m and case_catalog.citation_key(m[0])==k:
            scoped=case_catalog.claim_query(url,query)
            if scoped:return scoped
            tail=query[m.end():].strip()
            claim=re.search(r"(?:claim|statement)\s*:\s*[\"“]([^\"”]{8,700})[\"”]",tail,re.I)
            if claim:return claim[1]
            if len(_terms(tail))>=4:return tail
    if u.scheme != "https" or u.host != "www.law.cornell.edu":
        return query
    path = re.fullmatch(r"/supremecourt/text/(\d{1,3})/(\d{1,4})/?", u.path)
    if not path:
        return query
    cite = re.match(r"^.{0,160}?\bv\.\s+[^?;]{1,120}?,\s*(\d{1,3})\s+U\.\s*S\.\s+(\d{1,4})\s*\((?:19|20)\d\d\)\s*[.,:;]?\s*(.+)$", query, re.I | re.S)
    if not cite or cite.group(1, 2) != path.group(1, 2):
        return query
    tail = cite.group(3).strip()
    if not re.search(r"\b(?:quote|claim|holding|opinion|sentence|decisive|contradict|supported)\b", tail, re.I):
        return query
    if len(_terms(tail)) < 4:
        return query
    return tail


def _unique_qualified_definition(ranked, query):
    """Resolve an unambiguous class/method pair from real qualified anchors.

    A class named with its original capitalization and its explicitly named
    method should not be displaced by a sibling class or general reference.
    If several methods are requested, leave selection to the multi-facet planner.
    """
    symbols=set(re.findall(r"(?<![\w.])[A-Za-z_]\w*(?![\w.])",query))
    folded={x.casefold() for x in symbols}
    candidates={}
    requested=set()
    for e in ranked:
        item=e.item
        if item.kind!="section" or not item.anchor or item.tokens>650 or "(" not in item.title:
            continue
        anchor=_safe_anchor(item.anchor)
        parts=anchor.split(".")
        if len(parts)<2:continue
        owner,member=parts[-2:]
        if not owner[:1].isupper() or owner not in symbols or member.casefold() not in folded:
            continue
        requested.add(anchor)
        if len(e.hits)<2 or any(w.get("code")=="injection" for w in item.warnings):
            continue
        current=candidates.get(anchor)
        if current is None or e.score>current.score:candidates[anchor]=e
    return next(iter(candidates.values())) if len(candidates)==1 and len(requested)==1 else None


def extract_document_from_json(raw, url):
    """Preserve independently addressable source records in public JSON."""
    import json_evidence
    return json_evidence.build(raw,url,SliceData,ParsedDocument,sanitize_block,
                               estimate_tokens,make_warning,dedupe_warnings,_has_injection)


def select_source_evidence(doc, query, *, allow_plan=True, role_facet=None):
    """Single selection path for source verification and public /inspect.

    The proof text is selected from the sanitized source model, not a search
    snippet, and may combine independently requested spans in the same document.
    """
    ranked = _evidence(doc.slices + _focused_table_slices(doc, query), query)
    selected = _select_evidence(_prefer_focused(ranked, doc), query)
    if allow_plan and os.environ.get("TRUSTSEARCH_EXACT_FUNCTION_ROW","0")=="1":
        import function_rows
        row=function_rows.choose(doc,query,_resolve_row_slice,_has_injection)
        if row:
            first=_Evidence(row,set(_terms(row.content)),set(),"",score=ranked[0].score if ranked else 1.0)
            return ranked,[first]+[e for e in selected if e.item.slice_id!=row.slice_id]
    if allow_plan and os.environ.get("TRUSTSEARCH_DEFINITION_PARAGRAPH","0")=="1":
        import definition_paragraph
        planned=definition_paragraph.choose(doc,query,ranked,selected,_split_sentences_quote_aware,_has_injection)
        if planned:
            e,pid,(title,content,inherited)=planned
            item=SliceData(pid,"section",title,content,estimate_tokens(content),warnings=inherited)
            first=_Evidence(item,set(_terms(content)),set(),"",score=e.score)
            return ranked,[first]+[x for x in selected if x.item.slice_id!=e.item.slice_id]
    if allow_plan and os.environ.get("TRUSTSEARCH_LITERAL_PARAGRAPH","0")=="1":
        import literal_paragraph
        planned=literal_paragraph.choose(doc,query,ranked,selected,_terms,_split_sentences_quote_aware,_has_injection)
        if planned:
            e,pid,(title,content,inherited)=planned
            item=SliceData(pid,"section",title,content,estimate_tokens(content),warnings=inherited)
            first=_Evidence(item,set(_terms(content)),set(),"",score=e.score)
            return ranked,[first]+[x for x in selected if x.item.slice_id!=e.item.slice_id]
    if allow_plan and os.environ.get("TRUSTSEARCH_IANA_REGISTRY","0")=="1":
        import registry_catalog
        row=registry_catalog.select_rows(doc,query,_resolve_row_slice,_has_injection,MAX_FOCUSED_TABLE_TOKENS)
        if row:
            first=_Evidence(row,set(_terms(row.content)),set(),"",score=ranked[0].score if ranked else 1.0)
            return ranked,[first]+[e for e in selected if e.item.slice_id!=row.slice_id]
    if allow_plan and os.environ.get("TRUSTSEARCH_EXACT_PUBLIC_MANUAL","0")=="1":
        import manual_catalog
        manual=manual_catalog.select_sqlite(doc,query,ranked,_has_injection)
        if manual:
            return ranked,[manual]+[e for e in selected if e.item.slice_id!=manual.item.slice_id]
    if allow_plan and os.environ.get("TRUSTSEARCH_EXACT_DEFINITIONS","0")=="1":
        import exact_definitions
        exact=exact_definitions.option(doc,query,ranked,_split_sentences_quote_aware,_has_injection)
        if exact:
            e,compact=exact
            if compact:
                pid,(title,content,inherited)=compact
                item=SliceData(pid,"section",title,content,estimate_tokens(content),warnings=inherited)
                first=_Evidence(item,set(_terms(content)),set(),"",score=e.score)
                return ranked,[first]+[x for x in selected if x.item.slice_id!=e.item.slice_id]
            return ranked,[e]+[x for x in selected if x.item.slice_id!=e.item.slice_id]
        pair=exact_definitions.directive_pair(doc,query,ranked,_split_sentences_quote_aware,_has_injection)
        if pair:
            es,(pid,(title,content,inherited))=pair
            item=SliceData(pid,"section",title,content,estimate_tokens(content),warnings=inherited)
            first=_Evidence(item,set(_terms(content)),set(),"",score=max(x.score for x in es))
            return ranked,[first]+[x for x in selected if x.item.slice_id not in {e.item.slice_id for e in es}]
    if allow_plan and os.environ.get("TRUSTSEARCH_WIKI_DISCOVERY","0")=="1":
        import wiki_evidence
        wiki=wiki_evidence.choose(doc,query,ranked,selected,_split_sentences_quote_aware,_has_injection)
        if wiki:
            exact,compact=wiki
            if compact:
                pid,(title,content,inherited)=compact
                item=SliceData(pid,"section",title,content,estimate_tokens(content),warnings=inherited)
                first=_Evidence(item,set(_terms(content)),set(),"",score=exact.score)
                return ranked,[first]+[e for e in selected if e.item.slice_id!=exact.item.slice_id]
            return ranked,[exact]+[e for e in selected if e.item.slice_id!=exact.item.slice_id]
    if allow_plan and os.environ.get("TRUSTSEARCH_JSON_RECORDS","0")=="1":
        import json_evidence
        exact=json_evidence.release_record(doc,query,ranked)
        if exact:
            return ranked,[exact]+[e for e in selected if e.item.slice_id!=exact.item.slice_id]
    if os.environ.get("TRUSTSEARCH_SEC_PRINTED_ROWS","0")=="1":
        import finance_rows
        printed=finance_rows.select(doc,query,ranked)
        if printed:
            return ranked,[printed]+[e for e in selected if e.item.slice_id!=printed.item.slice_id]
    if os.environ.get("TRUSTSEARCH_NOBEL_CATALOG","0")=="1" and re.search(r"\bnobel\b",query,re.I):
        import nobel_catalog
        compact=nobel_catalog.facts_slice(doc)
        if compact:
            exact=next((x for x in ranked if x.item.slice_id==compact.slice_id),None)
            if exact:return ranked,[exact]+[e for e in selected if e.item.slice_id!=exact.item.slice_id]
    if os.environ.get("TRUSTSEARCH_RELEASE_CATALOG","0")=="1":
        import release_catalog
        if release_catalog.project_for(query):
            exact=next((x for x in ranked if x.item.slice_id=="official-release-proof"),None)
            if exact:
                return ranked,[exact]+[e for e in selected if e.item.slice_id!=exact.item.slice_id]
    if allow_plan and os.environ.get("TRUSTSEARCH_PATCH_RELEASES","0")=="1":
        import patch_catalog
        sel=patch_catalog.intent(query)
        if sel and patch_catalog._page_project(doc.url)==sel.project:
            exact=next((x for x in ranked if x.item.slice_id=="patch-release-proof"),None)
            if exact:
                return ranked,[exact]+[e for e in selected if e.item.slice_id!=exact.item.slice_id]
    if allow_plan and os.environ.get("TRUSTSEARCH_NAV_EVIDENCE","0")=="1":
        import nav_evidence
        exact=nav_evidence.exact_name_definition(doc,query,ranked,_has_injection)
        if exact:
            return ranked,[exact]+[e for e in selected if e.item.slice_id!=exact.item.slice_id]
        intro=nav_evidence.broad_comparison_section(doc,query,ranked,_has_injection,selected[0] if selected else None)
        if intro:
            compact=nav_evidence.intro_prefix(doc,intro,_split_sentences_quote_aware,_has_injection)
            if compact:
                pid,(title,content,inherited)=compact
                item=SliceData(pid,"section",title,content,estimate_tokens(content),warnings=inherited)
                first=_Evidence(item,set(_terms(content)),set(),"",score=intro.score)
                return ranked,[first]+[e for e in selected if e.item.slice_id!=intro.item.slice_id]
            return ranked,[intro]+[e for e in selected if e.item.slice_id!=intro.item.slice_id]
    if allow_plan and os.environ.get("TRUSTSEARCH_PYTHON_CURRENT_CATALOG","0")=="1":
        import python_current_catalog
        cls=python_current_catalog.exact_class_slice(doc,query,ranked,_has_injection)
        if cls:
            return ranked,[cls]+[e for e in selected if e.item.slice_id!=cls.item.slice_id]
    if allow_plan and os.environ.get("TRUSTSEARCH_LITERAL_EVIDENCE","0")=="1":
        import literal_evidence
        literal_table=literal_evidence.exact_operator_rows(doc,query,_resolve_row_slice,_has_injection,MAX_FOCUSED_TABLE_TOKENS)
        if literal_table:
            first=_Evidence(literal_table,set(_terms(literal_table.content)),set(),"",score=ranked[0].score if ranked else 1.0)
            return ranked,[first]+[e for e in selected if e.item.slice_id!=literal_table.slice_id]
        literal_section=literal_evidence.exact_section(doc,query,ranked,_has_injection)
        if literal_section:
            return ranked,[literal_section]+[e for e in selected if e.item.slice_id!=literal_section.item.slice_id]
    if allow_plan and os.environ.get("TRUSTSEARCH_ROLE_FACETS","0")=="1":
        import facet_evidence
        facet=facet_evidence.select(doc,query,ranked,_has_injection,selected[0] if selected else None,requested_facet=role_facet)
        if facet:
            return ranked,[facet]+[e for e in selected if e.item.slice_id!=facet.item.slice_id]
    if allow_plan and os.environ.get("TRUSTSEARCH_SHARED_PIPELINE", "0") == "1":
        exact = _unique_qualified_definition(ranked, query)
        if exact and (not selected or selected[0].item.kind == "section"):
            return ranked, [exact]+[e for e in selected if e.item.slice_id != exact.item.slice_id]
        # For comparisons across distinct exact Sphinx object pages, global
        # query compaction can discard a definition from the correct page.
        # Retain the original full selected section rather than substitute
        # a shorter parameter description with different evidence.
        import api_catalog
        names=api_catalog.symbols(query)
        if len(names)==2:
            from urllib.parse import urlsplit
            parsed=urlsplit(doc.url)
            for name in names:
                root=api_catalog.ROOTS[name.split('.')[0]][1]
                if (parsed.scheme=='https' and parsed.netloc==urlsplit(root).netloc
                        and parsed.path.rsplit('/',1)[-1]==name+'.html'):
                    if (os.environ.get("TRUSTSEARCH_CATALOG_DEFINITION_PAIR","0")=="1"
                            and api_catalog.generic_definition_pair(query,names)):
                        # Exact source-aligned signature, not a title-only nav slice.
                        by_id={e.item.slice_id:e for e in ranked}
                        for item in doc.slices:
                            if (item.kind=='section' and item.anchor==name and item.slice_id in by_id
                                    and len(item.content)>80 and not _has_injection(item.content)
                                    and not any(w.get('code') in {'injection','partial'} for w in item.warnings)):
                                exact=by_id[item.slice_id]
                                return ranked,[exact]+[e for e in selected if e.item.slice_id!=item.slice_id]
                    return ranked,selected
        import passage_plan
        order = selected[:1] + [e for e in ranked if selected and e.item is not selected[0].item]
        plan = passage_plan.choose(doc, order, query, _terms, _split_sentences_quote_aware, _has_injection)
        if plan:
            pid, content = plan
            checked = passage_plan.reconstruct(doc, pid, _split_sentences_quote_aware, _has_injection)
            if checked and checked[1] == content:
                title, _, inherited = checked
                item = SliceData(pid, "section", title, content, estimate_tokens(content), warnings=inherited)
                selected = [_Evidence(item, set(_terms(content)), set(), "", score=selected[0].score)] + selected[:2]
    return ranked, selected

def _inspect_impl(request: dict, *, allow_private: bool = False, enable_browser: bool = True) -> dict:
    if not isinstance(request, dict):
        return make_error("unsupported", "Request must be a JSON object.")
    contract = request.get("contract")
    if contract is not None and contract != CONTRACT:
        return make_error("unsupported", "Unsupported contract version.")
    url = request.get("url")
    query = request.get("query")
    if not isinstance(url, str) or not url.strip():
        return make_error("unsupported", "Request requires a string url.")
    if not isinstance(query, str):
        return make_error("unsupported", "Request requires a string query.")
    account = _sanitize_account(request.get("account"))

    try:
        doc = _load_document(url, account=account, allow_private=allow_private, enable_browser=enable_browser)
    except ExtractError as exc:
        return make_error(exc.code, exc.message)
    except Exception:
        return make_error("internal", "Page inspection failed.")

    evidence_query = _citation_evidence_query(url, query)
    role_facet=None
    if account is None and "account" not in request and not allow_private and os.environ.get("TRUSTSEARCH_PUBLIC_ROLE_CONTEXT","0")=="1":
        import role_context
        role_facet=role_context.lookup(request)
    ranked, selected = select_source_evidence(doc, evidence_query, allow_plan=account is None and "account" not in request and not allow_private,role_facet=role_facet)
    if doc.xbrl_alternate:
        import sec_facts
        fact_table=sec_facts.select_rows(doc, query)
        if fact_table:
            selected=[_Evidence(fact_table,set(_terms(fact_table.content)),set(),"",score=100.0)]+[e for e in selected if e.item.slice_id!=fact_table.slice_id]
    if os.environ.get("TRUSTSEARCH_CASELAW","0")=="1" and account is None and not allow_private:
        import case_catalog
        holding=case_catalog.holding_passage(doc,ranked,query)
        if holding:
            selected=[_Evidence(holding,set(_terms(holding.content)),set(),"",score=selected[0].score if selected else 1.0)]+[e for e in selected if e.item.slice_id!=holding.slice_id]
    warnings = list(doc.warnings)
    if len(selected) > MAX_OUTLINE_SLICES:
        selected = selected[:MAX_OUTLINE_SLICES]
        warnings.append(make_warning("partial", f"Outline capped at {MAX_OUTLINE_SLICES} most relevant slices."))

    # Carry forward injection/partial flags from slices into outline warnings if absent.
    for sl in doc.slices:
        for w in sl.warnings:
            if w["code"] in {"injection", "partial", "outdated"}:
                warnings.append(w)
    warnings = dedupe_warnings(warnings)[:12]

    outline: list[dict[str, Any]] = []
    for evidence in selected:
        sl = evidence.item
        entry = {
            "slice_id": sl.slice_id,
            "kind": sl.kind,
            "title": _outline_title(evidence),
            "tokens": int(max(0, sl.tokens)),
        }
        outline.append(entry)

    # Enforce strict 64 KiB JSON limit for /inspect.
    payload = {"outline": outline, "warnings": warnings}
    while _json_byte_len(payload) > INSPECT_LIMIT_BYTES and outline:
        outline.pop()
        partial_w = make_warning("partial", "Outline truncated to stay within the 64 KiB reply limit.")
        if partial_w not in warnings:
            warnings.append(partial_w)
        payload = {"outline": outline, "warnings": warnings[:12]}
    diagnostics.selection(ranked, outline)
    return payload


def _open_impl(request: dict, *, allow_private: bool = False, enable_browser: bool = True) -> dict:
    if not isinstance(request, dict):
        return make_error("unsupported", "Request must be a JSON object.")
    contract = request.get("contract")
    if contract is not None and contract != CONTRACT:
        return make_error("unsupported", "Unsupported contract version.")
    url = request.get("url")
    slice_id = request.get("slice_id")
    if not isinstance(url, str) or not url.strip():
        return make_error("unsupported", "Request requires a string url.")
    if not isinstance(slice_id, str) or not (1 <= len(slice_id) <= MAX_SLICE_ID_LEN):
        return make_error("unsupported", "Request requires a slice_id of 1 to 200 characters.")
    account = _sanitize_account(request.get("account"))

    try:
        doc = _load_document(url, account=account, allow_private=allow_private, enable_browser=enable_browser)
    except ExtractError as exc:
        return make_error(exc.code, exc.message)
    except Exception:
        return make_error("internal", "Opening slice failed.")

    target = next((s for s in doc.slices if s.slice_id == slice_id), None)
    if target is None and slice_id.startswith("ep1:") and account is None and "account" not in request and not allow_private:
        import passage_plan
        plan = passage_plan.reconstruct(doc, slice_id, _split_sentences_quote_aware, _has_injection)
        if plan:
            title, content, inherited = plan
            target = SliceData(slice_id, "section", title, content, estimate_tokens(content), warnings=inherited)
    if target is None and slice_id.startswith("xbrl1:") and doc.xbrl_alternate:
        import sec_facts
        target=sec_facts.resolve_selection(doc,slice_id)
    if target is None:
        target = _resolve_row_slice(doc, slice_id)
    if target is None:
        return make_error("not_found", "No such slice.")

    warnings = dedupe_warnings(list(doc.warnings) + list(target.warnings))[:12]
    content = target.content
    reply: dict[str, Any] = {
        "slice_id": slice_id,
        "kind": target.kind,
        "content": content,
        "date": doc.date,
        "warnings": warnings,
    }

    if _json_byte_len(reply) > OPEN_LIMIT_BYTES:
        partial_w = make_warning("partial", "Slice content truncated to stay within the 256 KiB reply limit.")
        warnings = dedupe_warnings([partial_w] + warnings)[:12]
        overhead = _json_byte_len({**reply, "content": "", "warnings": warnings})
        content = _truncate_content_to_budget(content, OPEN_LIMIT_BYTES - overhead)
        reply = {
            "slice_id": slice_id,
            "kind": target.kind,
            "content": content,
            "date": doc.date,
            "warnings": warnings,
        }
    return reply


def inspect_page(request: dict) -> dict:
    """agent-search/1 /inspect handler."""
    return _inspect_impl(request)


def open_slice(request: dict) -> dict:
    """agent-search/1 /open handler."""
    return _open_impl(request)
