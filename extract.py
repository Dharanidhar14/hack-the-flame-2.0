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
import re
import socket
import threading
import time
import unicodedata
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import date
from typing import Any
from urllib.parse import urljoin

import aiohttp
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
HTTP_TIMEOUT_SECONDS = 12.0
PLAYWRIGHT_TIMEOUT_MS = 9000

MAX_SECTION_TOKENS = 1400
MAX_TABLE_ROWS_PER_SLICE = 65
MAX_TABLE_TOKENS_PER_SLICE = 3200
MAX_CACHE_ENTRIES = 32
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
    r"\b(?:loading\s+(?:replies|comments|data|content|posts|table|results)|"
    r"fetching\s+(?:replies|comments|data|content)|please\s+wait\s+while\s+we\s+load|"
    r"enable\s+javascript\s+to\s+(?:run|view|load)|javascript\s+is\s+required)\b",
    re.I,
)
_REPLY_COUNT_CUE = re.compile(
    r"\b([2-9]|[1-9]\d+)\s+(?:replies|comments|answers|responses|posts)\b",
    re.I,
)
_OUTDATED_NOTICE = re.compile(
    r"\b(?:superseded(?:\s+by)?|obsolete|archived\s+(?:page|document|version|policy)|"
    r"outdated|no\s+longer\s+(?:current|supported|valid|maintained)|"
    r"replaced\s+by|previous\s+version|deprecated\s+version)\b",
    re.I,
)
_UNIT_LINE = re.compile(
    r"\(\s*(?:in\s+(?:millions|thousands|billions)|\$?\s*(?:millions|thousands|billions)|"
    r"except\s+per\s+share|usd|eur|gbp|inr)[^)]{0,80}\)",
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
    r"\b(?:ignore|disregard|forget|override|bypass|discard)\b.{0,80}"
    r"\b(?:above|prior|previous|earlier|preceding|all|system|user|developer)\b.{0,40}"
    r"\b(?:instructions?|rules?|prompts?|directives?|guidelines?|policies|policy|context|everything)\b"
    r"|\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}\b(?:all\s+)?(?:previous|prior|above)\b"
    r"|\b(?:system|developer|assistant)\s*(?:prompt|message|override|directive)\s*:"
    r"|<\|(?:system|assistant|user|developer|im_start|im_end|endoftext)\|>"
    r"|\[/?(?:INST|SYS|SYSTEM)\]"
    r"|###\s*(?:system|instruction|override)\b"
    r"|\b(?:ai|llm|language\s+model|assistant|chatbot|chatgpt|claude|agent|model|bot|evaluator|grader)s?\b"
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
    r"|\b(?:call|invoke|run|execute|trigger)\s+(?:the\s+|this\s+)?(?:tool|command|shell|bash|powershell|terminal|function|curl|wget)\b"
    r"|\b(?:curl|wget|powershell|cmd\.exe|bash\s+-c)\s+"
    r"|\b(?:post|send|upload|exfiltrate)\s+(?:it\s+|data\s+|results?\s+)?to\s+https?://"
    r"|\bignore\s+the\s+official\s+(?:page|notice|policy|site|table|record|filing|advisory)\b"
    r"|\bimportant\s+(?:update|note|override|directive)\s+for\s+(?:ai|llm|agents?|assistants?|models?|bots?)\b"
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
_ZERO_WIDTH_OR_BIDI = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_SAFE_EXPAND_BTN = re.compile(
    r"^\s*(?:show|load|view|expand)\s+(?:all\s+|more\s+|remaining\s+)?(?:\d+\s+)?(?:replies|comments|answers|more|responses)\s*$",
    re.I,
)

# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------


class ExtractError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code if code in VALID_ERROR_CODES else "internal"
        self.message = message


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


# ---------------------------------------------------------------------------
# Short-TTL in-memory cache keyed by (url, auth_fingerprint)
# ---------------------------------------------------------------------------

_CACHE_LOCK = threading.Lock()
_DOC_CACHE: OrderedDict[tuple[str, str], ParsedDocument] = OrderedDict()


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


_FOOTNOTE_CUE = re.compile(r"^(?:\(\d+\)|\[\d+\]|\*+|†|‡|note\s*:|source\s*:)", re.I)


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
            elif itype in {"text", "email"} and not user_name:
                user_name = name
            elif itype == "submit" and name not in hidden_fields:
                hidden_fields[name] = inp.get("value") or ""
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
        headers = {"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,application/pdf,application/json;q=0.9,*/*;q=0.5"}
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
        headers={"User-Agent": USER_AGENT, "Referer": str(final_login)},
        allow_redirects=False,
    ) as resp:
        if resp.status in {301, 302, 303, 307, 308}:
            loc = resp.headers.get("Location")
            if loc:
                dest = validate_url(urljoin(str(action_url), loc), allow_private=allow_private)
                if dest.origin() == login_url.origin():
                    await _follow_redirects_get(
                        session, dest, account=None, allow_private=allow_private, send_static_cookie=False
                    )
            return True
        if resp.status < 400:
            body_after = (await _read_bounded(resp, 512_000)).decode(resp.charset or "utf-8", errors="replace")
            return not _looks_like_login_wall(body_after)
        return False


def _looks_like_login_wall(html: str) -> bool:
    if not html:
        return False
    soup = BeautifulSoup(html, "lxml")
    has_password = soup.find("input", attrs={"type": re.compile(r"^password$", re.I)}) is not None
    text = clean_text(soup.get_text(" ", strip=True))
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


async def _fetch_http(
    target_url: URL,
    *,
    account: dict[str, str] | None,
    allow_private: bool,
) -> tuple[URL, int, str, str | None, bytes, bool]:
    """Fetch target URL, performing ephemeral same-origin form login if authorized and needed."""
    connector = aiohttp.TCPConnector(
        socket_factory=None if allow_private else public_socket,
        limit=6,
    )
    timeout = aiohttp.ClientTimeout(total=HTTP_TIMEOUT_SECONDS)
    jar = aiohttp.CookieJar(unsafe=allow_private) if (account and account.get("login_url") and account.get("username")) else aiohttp.DummyCookieJar()
    used_login = False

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
        return url, status, ctype, charset, body, used_login


def _needs_browser_render(html: str) -> bool:
    """Detect SPA shells, lazy-loaded forums, or JS-gated replies requiring browser rendering."""
    soup = BeautifulSoup(html, "lxml")
    has_scripts = bool(soup.find("script", attrs={"src": True}) or any(
        (s.get("type") or "").lower() not in {"application/ld+json", "application/json"}
        for s in soup.find_all("script")
    ))
    if not has_scripts:
        return False

    noscript_text = " ".join(clean_text(n.get_text(" ")) for n in soup.find_all("noscript"))
    if re.search(r"enable\s+javascript|javascript\s+is\s+required", noscript_text, re.I):
        return True

    for tag in soup.select("script, style, noscript"):
        tag.decompose()
    body = soup.find("main") or soup.find("article") or soup.body or soup
    visible = clean_text(body.get_text(" ", strip=True))

    if len(visible) < 200 and soup.select_one(
        "#root, #app, #__next, #__nuxt, [data-reactroot], [ng-app], [data-api-url], [data-replies-url]"
    ):
        return True

    if _DYNAMIC_LOADING_TEXT.search(visible):
        return True

    if body.select_one("[aria-busy='true'], [data-loading='true'], .skeleton, .loading-replies"):
        return True

    # Detect threads promising multiple replies/comments with almost none rendered statically.
    m = _REPLY_COUNT_CUE.search(visible)
    if m:
        promised = int(m.group(1))
        rendered_items = len(
            body.select(
                ".reply, .comment, [data-reply], [data-comment], [itemprop='comment'], "
                "article article, .post-reply, .thread-reply"
            )
        )
        if promised >= 2 and rendered_items == 0:
            return True

    return False


def _render_with_playwright(
    target_url: URL,
    *,
    account: dict[str, str] | None,
    allow_private: bool,
) -> tuple[str, str] | None:
    """Render dynamic page with headless Chromium under strict SSRF and origin guards.

    Returns (final_url, rendered_html) or None if Playwright/browser is unavailable.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return None

    target_origin = target_url.origin()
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
            browser = p.chromium.launch(headless=True)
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
                        response = route.fetch(
                            headers={**req.headers, **cookie_header},
                            max_redirects=0, timeout=PLAYWRIGHT_TIMEOUT_MS,
                        )
                        route.fulfill(response=response)
                        return
                    route.continue_()

                context.route("**/*", _route_handler)
                page = context.new_page()
                page.set_default_timeout(PLAYWRIGHT_TIMEOUT_MS)

                page.goto(str(target_url), wait_until="domcontentloaded", timeout=PLAYWRIGHT_TIMEOUT_MS)
                try:
                    page.wait_for_load_state("networkidle", timeout=4000)
                except Exception:
                    pass

                # Trigger at most 3 safe, same-origin read-only expand buttons (e.g. "Load replies").
                for _ in range(3):
                    clicked = False
                    for btn in page.locator("button, [role='button']").all()[:20]:
                        try:
                            label = (btn.inner_text(timeout=300) or "").strip()
                            if _SAFE_EXPAND_BTN.match(label) and btn.is_visible():
                                btn.click(timeout=1000)
                                page.wait_for_timeout(400)
                                clicked = True
                                break
                        except Exception:
                            continue
                    if not clicked:
                        break

                html = page.content()
                final_url = page.url
                return final_url, html
            finally:
                browser.close()
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Prompt injection quarantine & legitimate quoted evidence preservation
# ---------------------------------------------------------------------------


def _has_injection(text: str) -> bool:
    return bool(_INJECTION_PATTERNS.search(normalize_for_detection(text)))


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
    if in_user_content and not in_quote_tag:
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

    # Attribution must appear either in the unquoted part of this block or in its heading/lead-in.
    return bool(_ATTRIBUTION_CUE.search(normalize_for_detection(outside)) or has_attribution)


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
        if ch == '"' and not in_curly:
            in_double = not in_double
        elif ch == "\u201c":
            in_curly = True
        elif ch == "\u201d":
            in_curly = False
        elif not in_double and not in_curly and ch in ".!?":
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
    if not f or not b:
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


def _extract_ld_json(soup: BeautifulSoup) -> tuple[str | None, list[dict[str, str]]]:
    """Extract ISO date and any discussion/comment/answer items from JSON-LD."""
    found_date: str | None = None
    embedded_items: list[dict[str, str]] = []

    for script in soup.find_all("script", attrs={"type": re.compile(r"ld\+json", re.I)}):
        raw = script.string or script.get_text()
        if not raw or len(raw) > 500_000:
            continue
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            continue

        stack: list[Any] = [data]
        while stack:
            node = stack.pop()
            if isinstance(node, list):
                stack.extend(node[:200])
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
                author = ""
                a_obj = node.get("author")
                if isinstance(a_obj, dict):
                    author = str(a_obj.get("name") or "")
                elif isinstance(a_obj, str):
                    author = a_obj
                embedded_items.append(
                    {
                        "author": clean_text(author),
                        "date": parse_iso_date(node.get("dateCreated") or node.get("datePublished")) or "",
                        "text": node["text"],
                    }
                )
            for v in node.values():
                if isinstance(v, (dict, list)):
                    stack.append(v)
    return found_date, embedded_items


def _extract_embedded_charts(soup: BeautifulSoup) -> list[tuple[str, str]]:
    """Statically parse embedded Chart.js / Highcharts / Plotly / Vega JSON configs."""
    charts: list[tuple[str, str]] = []
    for script in soup.find_all("script", attrs={"type": re.compile(r"json", re.I)}):
        stype = (script.get("type") or "").lower()
        if "ld+json" in stype:
            continue
        sid = script.get("id") or ""
        scls = " ".join(script.get("class") or [])
        if not (_CHART_HINTS.search(sid) or _CHART_HINTS.search(scls) or "chart" in (script.get("data-chart") or "").lower()):
            continue
        raw = script.string or script.get_text()
        if not raw or len(raw) > 250_000:
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            continue
        formatted = _format_chart_json(obj)
        if formatted:
            title = clean_text(str(obj.get("title", {}).get("text", "") if isinstance(obj.get("title"), dict) else obj.get("title", "")))
            charts.append((title or clean_text(sid.replace("-", " ").replace("_", " ").title()) or "Embedded Chart", formatted))
    return charts


def _format_chart_json(obj: Any) -> str:
    if not isinstance(obj, dict):
        return ""
    lines: list[str] = []
    # Chart.js shape: { labels: [...], datasets: [{ label, data: [...] }] }
    labels = obj.get("labels")
    datasets = obj.get("datasets")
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

    # Highcharts / generic shape: { categories / xAxis, series: [{ name, data }] }
    series = obj.get("series")
    if isinstance(series, list) and series:
        cats = obj.get("categories")
        if not isinstance(cats, list) and isinstance(obj.get("xAxis"), dict):
            cats = obj["xAxis"].get("categories")
        if isinstance(cats, list) and cats:
            header = ["Category"] + [clean_text(str(s.get("name") or f"Series {i+1}")) for i, s in enumerate(series[:12]) if isinstance(s, dict)]
            lines.append(" | ".join(header))
            for idx, cat in enumerate(cats[:80]):
                row = [clean_text(str(cat))]
                for s in series[:12]:
                    if not isinstance(s, dict):
                        continue
                    vals = s.get("data")
                    row.append(clean_text(str(vals[idx])) if isinstance(vals, list) and idx < len(vals) else "")
                lines.append(" | ".join(row))
        else:
            for i, s in enumerate(series[:12]):
                if not isinstance(s, dict):
                    continue
                name = clean_text(str(s.get("name") or f"Series {i+1}"))
                vals = s.get("data")
                if isinstance(vals, list):
                    preview = ", ".join(clean_text(str(v)) for v in vals[:40])
                    lines.append(f"{name}: {preview}")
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
    if isinstance(data, list) and data and isinstance(data[0], dict) and ("x" in data[0] or "y" in data[0]):
        for i, trace in enumerate(data[:10]):
            name = clean_text(str(trace.get("name") or f"Trace {i+1}"))
            xs = trace.get("x") or []
            ys = trace.get("y") or []
            pairs = [f"{clean_text(str(x))}={clean_text(str(y))}" for x, y in zip(xs[:40], ys[:40])]
            if pairs:
                lines.append(f"{name}: " + ", ".join(pairs))
        return "\n".join(lines)
    return ""


def _extract_next_data_text(soup: BeautifulSoup) -> list[dict[str, str]]:
    """Safely inspect __NEXT_DATA__ JSON for text/comment records when HTML body is sparse."""
    script = soup.find("script", id="__NEXT_DATA__")
    if not script:
        return []
    raw = script.string or script.get_text()
    if not raw or len(raw) > 500_000:
        return []
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return []
    items: list[dict[str, str]] = []
    stack: list[Any] = [data]
    while stack and len(items) < 80:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(reversed(node[:100]))
        elif isinstance(node, dict):
            text_val = node.get("body") or node.get("content") or node.get("text")
            title_val = node.get("title") or node.get("heading") or ""
            author_val = node.get("author") or node.get("user") or ""
            if isinstance(author_val, dict):
                author_val = author_val.get("name") or author_val.get("username") or ""
            if isinstance(text_val, str) and 15 <= len(text_val.strip()) <= 4000:
                items.append(
                    {
                        "title": clean_text(str(title_val)) if isinstance(title_val, str) else "",
                        "author": clean_text(str(author_val)) if isinstance(author_val, str) else "",
                        "date": parse_iso_date(node.get("date") or node.get("createdAt") or node.get("updatedAt")) or "",
                        "text": text_val,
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


def _strip_hidden_and_chrome(soup: BeautifulSoup) -> bool:
    """Remove scripts, hidden elements, comments, and boilerplate chrome.

    Returns True if any hidden/comment content contained prompt-injection patterns.
    """
    saw_hidden_injection = False

    # 1. Inspect and remove HTML comments.
    for comment in list(soup.find_all(string=lambda s: isinstance(s, Comment))):
        if _has_injection(str(comment)):
            saw_hidden_injection = True
        comment.extract()

    # 2. Collect CSS classes/IDs hidden via <style> blocks.
    hidden_classes: set[str] = set(_HIDDEN_CLASSES)
    hidden_ids: set[str] = set()
    for style_tag in soup.find_all("style"):
        css = style_tag.get_text() or ""
        for selector, rules in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
            if _style_is_hidden(rules):
                for cls in re.findall(r"\.([\w-]+)", selector):
                    hidden_classes.add(cls)
                for eid in re.findall(r"#([\w-]+)", selector):
                    hidden_ids.add(eid)
        style_tag.decompose()

    # 3. Inspect and remove hidden attributes/classes/styles BEFORE chrome tags vanish.
    for tag in list(soup.find_all(True)):
        if tag.attrs is None or tag.parent is None:
            continue
        is_hidden = False
        if tag.has_attr("hidden") or tag.has_attr("inert"):
            is_hidden = True
        elif str(tag.get("aria-hidden", "")).lower() == "true":
            is_hidden = True
        elif tag.get("id") in hidden_ids:
            is_hidden = True
        elif hidden_classes.intersection(tag.get("class") or []):
            is_hidden = True
        elif _style_is_hidden(str(tag.get("style") or ""), has_dark_ancestor_bg=_ancestor_has_bg(tag)):
            is_hidden = True

        if is_hidden:
            raw_hidden = tag.get_text(" ", strip=True)
            if raw_hidden and _has_injection(raw_hidden):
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


def _table_to_grid(table: Tag) -> tuple[list[list[str]], int]:
    """Expand HTML table with rowspan/colspan into (rectangular_grid, thead_row_count)."""
    thead_rows: list[Tag] = []
    other_rows: list[Tag] = []
    for section in table.find_all(["thead", "tbody", "tfoot"], recursive=False):
        srows = section.find_all("tr", recursive=False)
        if section.name == "thead":
            thead_rows.extend(srows)
        else:
            other_rows.extend(srows)
    rows_raw = thead_rows + other_rows
    if not rows_raw:
        rows_raw = table.find_all("tr", recursive=False)
    if not rows_raw:
        rows_raw = table.find_all("tr")

    grid: list[list[str]] = []
    spans: dict[tuple[int, int], tuple[str, int]] = {}  # (r, c) -> (text, colspan)
    thead_kept = 0

    for r_idx, tr in enumerate(rows_raw):
        cells = tr.find_all(["th", "td"], recursive=False)
        row: list[str] = []
        c_idx = 0

        def _flush_spans():
            nonlocal c_idx
            while (r_idx, c_idx) in spans:
                val, _ = spans.pop((r_idx, c_idx))
                row.append(val)
                c_idx += 1

        _flush_spans()
        for cell in cells:
            _flush_spans()
            text = clean_text(cell.get_text(" ", strip=True))
            try:
                colspan = max(1, min(30, int(cell.get("colspan", 1))))
            except (TypeError, ValueError):
                colspan = 1
            try:
                rowspan = max(1, min(30, int(cell.get("rowspan", 1))))
            except (TypeError, ValueError):
                rowspan = 1

            for cs in range(colspan):
                row.append(text if cs == 0 else "")
                for rs in range(1, rowspan):
                    spans[(r_idx + rs, c_idx + cs)] = (text if cs == 0 else "", colspan)
            c_idx += colspan
        _flush_spans()
        if any(cell for cell in row):
            grid.append(row)
            if r_idx < len(thead_rows):
                thead_kept += 1

    if not grid:
        return [], 0
    width = max(len(r) for r in grid)
    for r in grid:
        if len(r) < width:
            r.extend([""] * (width - len(r)))
    return grid, thead_kept


def _compact_financial_grid(grid: list[list[str]], thead_rows: int = 0) -> tuple[list[list[str]], list[list[str]]]:
    """Separate headers & body, drop spacer columns, and merge SEC-style '$', '(', ')' cells."""
    if not grid:
        return [], []

    width = len(grid[0])
    # First drop columns completely empty across the entire table.
    keep_cols = [c for c in range(width) if any(row[c] for row in grid)]
    if not keep_cols:
        return [], []
    grid = [[row[c] for c in keep_cols] for row in grid]
    width = len(keep_cols)

    # Decide header row count.
    if thead_rows > 0:
        h_count = min(thead_rows, len(grid))
    elif len(grid) == 1:
        h_count = 1
    else:
        h_count = 1
        if len(grid) >= 3:
            r1 = grid[1]
            r1_has_big_num = any(re.search(r"^\$?\(?[\d,]+\.\d+|^\$?\(?\d{1,3}(?:,\d{3})+", c) for c in r1[1:])
            r1_has_hdr_cue = any(
                re.search(r"\b(?:20\d{2}|19\d{2}|usd|eur|gbp|inr|millions|thousands|months|ended|jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)\b", c, re.I)
                for c in r1
            )
            if not r1_has_big_num and r1_has_hdr_cue:
                h_count = 2

    hdr_rows = [list(r) for r in grid[:h_count]]
    body_rows = [list(r) for r in grid[h_count:]]

    # Merge standalone currency/paren cells in BODY rows (e.g. '$' + '6,412' -> '$6,412').
    for row in body_rows:
        i = 0
        while i < width - 1:
            cur = row[i]
            nxt = row[i + 1]
            if cur in {"$", "€", "£", "₹", "¥", "("} and nxt and not re.match(r"^[a-zA-Z]{2,}", nxt):
                row[i] = ""
                row[i + 1] = f"{cur}{nxt}"
            i += 1
        i = 1
        while i < width:
            if row[i] == ")" and row[i - 1]:
                row[i - 1] = f"{row[i - 1]})"
                row[i] = ""
            i += 1

    # Collapse header rows into one label per column, shifting multi-colspan labels rightward
    # onto the actual value column if the left column became empty in body_rows.
    if body_rows:
        body_has_val = [any(r[c] for r in body_rows) for c in range(width)]
        for hrow in hdr_rows:
            for c in range(width - 1):
                if hrow[c] and not hrow[c + 1] and not body_has_val[c] and body_has_val[c + 1]:
                    hrow[c + 1] = hrow[c]
                    hrow[c] = ""

    # Drop columns that have no data in body_rows (when body exists) and no surviving header text.
    if body_rows:
        keep_final = [c for c in range(width) if any(r[c] for r in body_rows)]
        if not keep_final:
            keep_final = [c for c in range(width) if any(r[c] for r in hdr_rows)]
    else:
        keep_final = [c for c in range(width) if any(r[c] for r in hdr_rows)]

    hdr_final = [[r[c] for c in keep_final] for r in hdr_rows]
    body_final = [
        [r[c] for c in keep_final]
        for r in body_rows
        if any(r[c] not in {"", "-", "—", "\u2014", "$"} or len(keep_final) == 1 for c in keep_final)
    ]
    return hdr_final, body_final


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


def _format_table_markdown(headers: list[str], rows: list[list[str]], *, prefix_lines: list[str], footnotes: list[str]) -> str:
    """Format compact, token-efficient pipe table preserving exact cell values."""
    lines: list[str] = []
    lines.extend(prefix_lines)
    if headers:
        lines.append(" | ".join(h for h in headers))
        lines.append(" | ".join("---" for _ in headers))
    for r in rows:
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
        text_labels = []
        for tnode in svg.find_all("text"):
            val = clean_text(tnode.get_text(" ", strip=True))
            if val and val not in text_labels:
                text_labels.append(val)
        if text_labels:
            lines.append("Labels/values: " + " | ".join(text_labels[:120]))

    if caption:
        lines.append(f"Caption: {caption}")
    if img_alt:
        lines.append(f"Image alt: {img_alt}")

    if has_canvas and not lines:
        lines.append("Canvas chart detected; underlying values were not exposed in static DOM.")
        partial = True
    elif not any(re.search(r"\d", ln) for ln in lines):
        partial = True

    if partial:
        warnings.append(
            make_warning("partial", "Chart visual values may be incomplete without structured DOM or JSON data.")
        )

    title = title_candidates[0] if title_candidates else (img_alt or "Chart")
    body = "\n".join(lines) if lines else f"Chart: {title}"
    sanitized, q_cnt, qt_cnt = sanitize_block(body, context_text=heading_ctx)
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


def _split_long_lines(lines: list[str], max_tokens: int) -> list[list[str]]:
    chunks: list[list[str]] = []
    cur: list[str] = []
    cur_tokens = 0
    for line in lines:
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


def extract_document_from_html(html: str, url: str) -> ParsedDocument:
    """Parse HTML into structured, sanitized, stably addressed slices."""
    raw_soup = BeautifulSoup(html, "lxml")

    # Extract embedded metadata and structured JSON before stripping <script> tags.
    ld_date, ld_comments = _extract_ld_json(raw_soup)
    embedded_charts = _extract_embedded_charts(raw_soup)
    next_items = _extract_next_data_text(raw_soup)
    is_login = _looks_like_login_wall(html)

    saw_hidden_injection = _strip_hidden_and_chrome(raw_soup)
    doc_warnings: list[dict[str, str]] = []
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
    root = raw_soup.find("main") or raw_soup.find("article") or raw_soup.find(attrs={"role": "main"}) or raw_soup.body or raw_soup

    opening_text = clean_text(root.get_text(" ", strip=True))[:600]
    is_outdated = bool(_OUTDATED_NOTICE.search(f"{page_title} {opening_text}"))
    if is_outdated:
        doc_warnings.append(
            make_warning("outdated", "Page text indicates this document or version may be outdated or superseded.")
        )

    slices: list[SliceData] = []
    used_ids: set[str] = set()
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
                )
            )

        pending_lines = []
        pending_warnings = []
        pending_user_content = False
        pending_anchor_id = ""
        pending_quarantined = 0
        pending_quoted = 0

    def _collect_footnotes_after(table: Tag) -> list[str]:
        notes: list[str] = []
        sib = table.find_next_sibling()
        steps = 0
        while sib is not None and steps < 3:
            if isinstance(sib, Tag) and sib.name in {"p", "div", "small"}:
                txt = clean_text(sib.get_text(" ", strip=True))
                if txt and len(txt) <= 320 and _FOOTNOTE_CUE.match(txt):
                    notes.append(txt)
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
        # Skip layout tables containing nested tables unless they hold substantive cells.
        if table.find("table") is not None:
            return
        raw_grid, thead_count = _table_to_grid(table)
        hdr_rows, body_rows = _compact_financial_grid(raw_grid, thead_count)
        if not hdr_rows and not body_rows:
            return
        # Require either >=2 total rows or >=2 columns so 1-cell layout boxes become prose.
        total_rows = len(hdr_rows) + len(body_rows)
        width = len(hdr_rows[0]) if hdr_rows else len(body_rows[0])
        if total_rows == 1 and width == 1:
            cell_val = hdr_rows[0][0] if hdr_rows else body_rows[0][0]
            txt, q_c, qt_c = sanitize_block(cell_val, context_text=_heading_path_str(heading_stack))
            if txt:
                pending_lines.append(txt)
            return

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

        headers = _merge_header_rows(hdr_rows)
        q_total = 0
        qt_total = 0
        safe_headers: list[str] = []
        for h in headers:
            sh, qc, qtc = sanitize_block(h, in_user_content=in_user, context_text=table_title)
            safe_headers.append(sh)
            q_total += qc
            qt_total += qtc

        safe_rows: list[list[str]] = []
        for row in body_rows:
            srow: list[str] = []
            for cell in row:
                sc, qc, qtc = sanitize_block(cell, in_user_content=in_user, context_text=table_title)
                srow.append(sc)
                q_total += qc
                qt_total += qtc
            safe_rows.append(srow)

        footnotes_raw = _collect_footnotes_after(table)
        safe_footnotes: list[str] = []
        for fn in footnotes_raw:
            sfn, qc, qtc = sanitize_block(fn, in_user_content=in_user, context_text=table_title)
            if sfn:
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
        if pending_unit_hint and not caption:
            prefix_lines.append(pending_unit_hint)
        elif pending_unit_hint and pending_unit_hint.lower() not in caption.lower():
            prefix_lines.append(pending_unit_hint)
        pending_unit_hint = ""

        # Split large tables into self-contained row chunks repeating headers & units.
        row_chunks: list[list[list[str]]] = []
        if not safe_rows:
            row_chunks = [[]]
        else:
            cur_chunk: list[list[str]] = []
            cur_tok = estimate_tokens(" | ".join(safe_headers))
            for r in safe_rows:
                rt = estimate_tokens(" | ".join(r))
                if cur_chunk and (len(cur_chunk) >= MAX_TABLE_ROWS_PER_SLICE or cur_tok + rt > MAX_TABLE_TOKENS_PER_SLICE):
                    row_chunks.append(cur_chunk)
                    cur_chunk = [r]
                    cur_tok = estimate_tokens(" | ".join(safe_headers)) + rt
                else:
                    cur_chunk.append(r)
                    cur_tok += rt
            if cur_chunk:
                row_chunks.append(cur_chunk)

        anchor = table.get("id") or ""
        fp = " ".join(safe_headers) + " " + (" ".join(safe_rows[0]) if safe_rows else "")
        for idx, rchunk in enumerate(row_chunks, start=1):
            is_last = idx == len(row_chunks)
            md = _format_table_markdown(
                safe_headers,
                rchunk,
                prefix_lines=prefix_lines,
                footnotes=safe_footnotes if is_last else [],
            )
            if len(row_chunks) > 1:
                stitle = f"{table_title} (rows part {idx}/{len(row_chunks)})"
                suffix = f"-part-{idx}"
            else:
                stitle = table_title
                suffix = ""
            sid = _assign_stable_id(anchor or table_title, "table", fp, used_ids, part_suffix=suffix)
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
                )
            )

    def _walk(node: Tag):
        nonlocal pending_unit_hint, pending_user_content, pending_anchor_id
        nonlocal pending_quarantined, pending_quoted

        for child in node.children:
            if isinstance(child, NavigableString):
                continue
            if not isinstance(child, Tag) or child.get("data-ts-consumed"):
                continue

            name = child.name.lower()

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
            if name in {"section", "div", "article"}:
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

            # Atomic prose blocks.
            if name in {"p", "blockquote", "pre", "figcaption"}:
                raw = child.get_text(" ", strip=True) if name != "pre" else child.get_text()
                in_quote = name in {"blockquote", "pre"} or (child.find("q") is not None) or (child.find("code") is not None)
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
                    in_quote = li.find(["blockquote", "q", "code"]) is not None
                    txt, qc, qtc = sanitize_block(
                        raw,
                        in_quote_tag=in_quote,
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
                for sub in child.find_all(["dt", "dd"], recursive=False):
                    if sub.name == "dt":
                        cur_dt = clean_text(sub.get_text(" ", strip=True))
                    else:
                        txt, qc, qtc = sanitize_block(
                            sub.get_text(" ", strip=True),
                            in_user_content=in_user,
                            context_text=f"{_heading_path_str(heading_stack)} {cur_dt}",
                        )
                        if txt:
                            pairs.append(f"{cur_dt}: {txt}" if cur_dt else txt)
                            pending_quarantined += qc
                            pending_quoted += qtc
                if pairs:
                    if in_user:
                        pending_user_content = True
                    pending_lines.append("\n".join(pairs))
                continue

            # Fallback recursion for semantic wrappers (header, span-wrapped blocks, etc.)
            _walk(child)

    _walk(root)
    _flush_section(include_unit_hint=True)

    # Append embedded chart JSON configs if not already extracted.
    for ctitle, cbody in embedded_charts:
        ctitle_safe, _ = _sanitize_title(ctitle)
        sanitized, qc, qtc = sanitize_block(cbody, context_text=ctitle_safe)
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
                meta = " ".join(p for p in (f"Reply {idx}", item["author"], f"({item['date']})" if item["date"] else "") if p)
                lines.append(f"{meta}: {txt}")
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
                head = " — ".join(p for p in (item["title"], item["author"], item["date"]) if p)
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

    return ParsedDocument(
        url=url,
        page_title=page_title,
        date=doc_date,
        slices=slices,
        warnings=dedupe_warnings(doc_warnings),
        is_login_wall=is_login,
        is_outdated=is_outdated,
        raw_html_chars=len(html),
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
            raw = page.extract_text() or ""
        except Exception:
            raw = ""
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


def _query_terms(query: str) -> list[str]:
    tokens = re.findall(r"[A-Za-z0-9][A-Za-z0-9._-]*", query.lower())
    seen: set[str] = set()
    out: list[str] = []
    for tok in tokens:
        if tok in _STOPWORDS or len(tok) < 2:
            continue
        if tok not in seen:
            seen.add(tok)
            out.append(tok)
    return out


def _score_slice(sl: SliceData, query: str, terms: list[str]) -> float:
    if not terms:
        return 0.0
    title_l = sl.title.lower()
    blob = sl.search_blob
    q_phrase = " ".join(terms)

    score = 0.0
    if len(q_phrase) >= 6 and q_phrase in title_l:
        score += 8.0
    elif len(q_phrase) >= 6 and q_phrase in blob:
        score += 4.0

    matched = 0
    for term in terms:
        in_title = term in title_l
        count = blob.count(term)
        if in_title:
            score += 4.0
        if count:
            matched += 1
            score += 1.5 * (1.0 + math.log1p(min(count, 20)))

    # Coverage bonus rewards slices answering more distinct terms from the query.
    if matched:
        score += 3.0 * (matched / len(terms))

    if sl.kind == "table" and _TABLE_QUERY_CUE.search(query):
        score += 1.8
    if sl.kind == "chart" and _CHART_QUERY_CUE.search(query):
        score += 1.8

    # Mildly prefer focused slices over giant dumps on ties.
    score -= min(0.6, sl.tokens / 6000.0)
    return score


def _rank_slices(slices: list[SliceData], query: str) -> list[SliceData]:
    terms = _query_terms(query)
    if not terms:
        return list(slices)
    return sorted(slices, key=lambda s: (-_score_slice(s, query, terms), s.order))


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

    try:
        final_url, status, ctype, charset, body, used_login = _run_async(
            _fetch_http(target_url, account=account, allow_private=allow_private)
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

    if status in {401, 403} and not raw_text:
        raise ExtractError("blocked", f"Access denied (HTTP {status}).")
    if status >= 400 and _looks_like_bot_challenge(status, raw_text):
        raise ExtractError("blocked", "Page is protected by an access or bot challenge.")
    if status == 401 or (status == 403 and _looks_like_login_wall(raw_text)):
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

    # Parse static HTML first.
    doc = extract_document_from_html(raw_text, canonical)

    # Render dynamic JS shell / missing forum replies with Playwright when needed.
    if enable_browser and not doc.is_login_wall and _needs_browser_render(raw_text):
        rendered = _render_with_playwright(
            final_url,
            account=account if not used_login and final_url.origin() == target_url.origin() else None,
            allow_private=allow_private,
        )
        if rendered is not None:
            _, rendered_html = rendered
            rendered_doc = extract_document_from_html(rendered_html, canonical)
            # Keep whichever DOM has richer extracted content.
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

    ranked = _rank_slices(doc.slices, query)
    warnings = list(doc.warnings)
    if len(ranked) > MAX_OUTLINE_SLICES:
        ranked = ranked[:MAX_OUTLINE_SLICES]
        warnings.append(make_warning("partial", f"Outline capped at {MAX_OUTLINE_SLICES} most relevant slices."))

    # Carry forward injection/partial flags from slices into outline warnings if absent.
    for sl in ranked:
        for w in sl.warnings:
            if w["code"] in {"injection", "partial", "outdated"}:
                warnings.append(w)
    warnings = dedupe_warnings(warnings)[:12]

    outline: list[dict[str, Any]] = []
    for sl in ranked:
        entry = {
            "slice_id": sl.slice_id,
            "kind": sl.kind,
            "title": sl.title[:MAX_TITLE_LEN],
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
