"""Optional Tavily Search API adapter (disabled by default; requires explicit opt-in and API key).

Uses caller's public-socket, TLS-verified aiohttp session. Never logs, prints, caches to disk,
or returns the API key; never sends cookies/credentials or rotates clients to evade access denials.
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import date
from email.utils import parsedate_to_datetime
from typing import Any

import aiohttp
from yarl import URL

TAVILY_SEARCH_URL = "https://api.tavily.com/search"
DEFAULT_MAX_CREDITS = 500
MAX_RESPONSE_BYTES = 1_500_000
MAX_RESULTS = 8
COOLDOWN_TRANSIENT_SECONDS = 15.0
COOLDOWN_RATELIMIT_SECONDS = 60.0
COOLDOWN_AUTH_OR_QUOTA_SECONDS = 300.0
REQUEST_TIMEOUT_SECONDS = 4.5
MIN_ADVANCED_SECONDS = 3.0

_ENABLE_VALUES = frozenset({"1", "true", "yes", "on"})
_PRIVATE_QUERY_RE = re.compile(
    r"(?:tvly-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,}|"
    r"\bsk-[A-Za-z0-9_-]{12,}|\bbearer\s+[A-Za-z0-9._-]{12,}|"
    r"\bcookie\s*[:=]|https?://[^/\s]+:[^/\s]+@|"
    r"[?&](?:token|access_token|api_key|apikey|password|secret|session|auth)=)",
    re.I,
)

_LOCK = threading.Lock()
_CREDITS_USED = 0
_COOLDOWN_UNTIL = 0.0
_COOLDOWN_REASON = ""


@dataclass
class TavilyResponse:
    rows: list[dict[str, Any]] = field(default_factory=list)
    reason: str = "disabled"
    credits: int = 0
    status: int | None = None


def _reset_state() -> None:
    """Reset process-local credit counters and cooldown (for tests)."""
    global _CREDITS_USED, _COOLDOWN_UNTIL, _COOLDOWN_REASON
    with _LOCK:
        _CREDITS_USED = 0
        _COOLDOWN_UNTIL = 0.0
        _COOLDOWN_REASON = ""


def _max_credits() -> int:
    raw = os.environ.get("TAVILY_MAX_CREDITS", "").strip()
    if not raw:
        return DEFAULT_MAX_CREDITS
    try:
        return max(0, int(raw))
    except ValueError:
        # Fail closed on malformed cap values to avoid unexpected spend.
        return 0


def _api_key() -> str:
    return os.environ.get("TAVILY_API_KEY", "").strip()


def is_enabled() -> bool:
    """Require explicit local enablement AND a non-empty TAVILY_API_KEY."""
    flag = os.environ.get("TRUSTSEARCH_ENABLE_TAVILY", "").strip().lower()
    return flag in _ENABLE_VALUES and bool(_api_key())


def advanced_enabled() -> bool:
    """Opt in to Advanced for the original public discovery query."""
    return os.environ.get("TRUSTSEARCH_TAVILY_ADVANCED", "").strip().lower() in _ENABLE_VALUES


def credits_used() -> int:
    with _LOCK:
        return _CREDITS_USED


def credits_remaining() -> int:
    limit = _max_credits()
    with _LOCK:
        return max(0, limit - _CREDITS_USED)


def query_looks_private(query: str) -> bool:
    """Reject queries containing obvious credentials, tokens, cookies, or signed auth params."""
    return bool(_PRIVATE_QUERY_RE.search(query))


def _cooldown_reason() -> str | None:
    now = time.monotonic()
    with _LOCK:
        if _COOLDOWN_UNTIL <= 0:
            return None
        if now >= _COOLDOWN_UNTIL:
            return None
        return _COOLDOWN_REASON or "rate_limited"


def _set_cooldown(reason: str, seconds: float) -> None:
    global _COOLDOWN_UNTIL, _COOLDOWN_REASON
    with _LOCK:
        _COOLDOWN_UNTIL = time.monotonic() + seconds
        _COOLDOWN_REASON = reason


def _reserve_search(prefer_advanced: bool) -> int:
    """Reserve the request's full cost atomically, using Basic if only one credit remains."""
    global _CREDITS_USED
    limit = _max_credits()
    with _LOCK:
        remaining = limit - _CREDITS_USED
        if remaining < 1:
            return 0
        reserved = 2 if prefer_advanced and remaining >= 2 else 1
        _CREDITS_USED += reserved
        return reserved


def _reconcile_credit(reserved: int, actual: int | None) -> int:
    """Adjust reserved credit count to actual reported usage (or refund when actual == 0)."""
    global _CREDITS_USED
    final_val = reserved if actual is None else max(0, actual)
    delta = final_val - reserved
    with _LOCK:
        _CREDITS_USED = max(0, _CREDITS_USED + delta)
    return final_val


def _parse_published_date(raw: Any, as_date_fn) -> date | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    parsed = as_date_fn(text)
    if parsed is not None:
        return parsed
    try:
        dt = parsedate_to_datetime(text)
        return dt.date()
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


async def search(
    session: aiohttp.ClientSession,
    query: str,
    *,
    deadline: float,
    user_agent: str,
    as_date_fn,
    prefer_advanced: bool = False,
) -> TavilyResponse:
    """Execute one Tavily call within the caller's existing deadline and credit cap."""
    if not is_enabled():
        return TavilyResponse(reason="disabled")
    if query_looks_private(query):
        return TavilyResponse(reason="privacy_skip")

    cool = _cooldown_reason()
    if cool is not None:
        return TavilyResponse(reason=cool)

    remaining = deadline - time.monotonic()
    if remaining < 0.5:
        return TavilyResponse(reason="timeout")

    reserved = _reserve_search(
        prefer_advanced and advanced_enabled() and remaining >= MIN_ADVANCED_SECONDS
    )
    if not reserved:
        return TavilyResponse(reason="quota_exceeded")

    key = _api_key()
    if not key:
        _reconcile_credit(reserved, 0)
        return TavilyResponse(reason="disabled")

    payload = {
        "query": query.strip()[:400],
        "search_depth": "advanced" if reserved == 2 else "basic",
        "max_results": MAX_RESULTS,
        "include_answer": False,
        "include_raw_content": False,
        "auto_parameters": False,
        "include_usage": True,
    }
    headers = {
        "Authorization": f"Bearer {key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": user_agent,
    }
    timeout = max(0.5, min(REQUEST_TIMEOUT_SECONDS, remaining))

    try:
        async with asyncio.timeout(timeout):
            async with session.post(
                URL(TAVILY_SEARCH_URL),
                json=payload,
                headers=headers,
                allow_redirects=False,
            ) as resp:
                status = resp.status
                if status in {401, 403}:
                    _reconcile_credit(reserved, 0)
                    _set_cooldown("access_denied", COOLDOWN_AUTH_OR_QUOTA_SECONDS)
                    return TavilyResponse(reason="access_denied", status=status)
                if status == 429:
                    _reconcile_credit(reserved, 0)
                    _set_cooldown("rate_limited", COOLDOWN_RATELIMIT_SECONDS)
                    return TavilyResponse(reason="rate_limited", status=status)
                if status in {432, 433}:
                    _reconcile_credit(reserved, 0)
                    _set_cooldown("quota_exceeded", COOLDOWN_AUTH_OR_QUOTA_SECONDS)
                    return TavilyResponse(reason="quota_exceeded", status=status)
                if status != 200:
                    # Statuses other than explicit unbilled rejections may still be billed; count conservatively.
                    if status >= 500:
                        _set_cooldown("transport_error", COOLDOWN_TRANSIENT_SECONDS)
                    return TavilyResponse(reason="transport_error", credits=reserved, status=status)

                buf = bytearray()
                async for chunk in resp.content.iter_chunked(65536):
                    buf.extend(chunk)
                    if len(buf) > MAX_RESPONSE_BYTES:
                        _reconcile_credit(reserved, reserved)
                        return TavilyResponse(reason="transport_error", credits=reserved, status=status)
                data = json.loads(buf.decode(resp.charset or "utf-8", errors="replace"))
    except TimeoutError:
        # Request was likely sent before timeout; count the reserved credit conservatively.
        return TavilyResponse(reason="timeout", credits=reserved)
    except aiohttp.ClientConnectorError:
        # Connection never established, so request was not transmitted.
        _reconcile_credit(reserved, 0)
        return TavilyResponse(reason="transport_error", credits=0)
    except (aiohttp.ClientError, OSError):
        # Mid-flight disconnect/reset is uncertain; count the reserved credit conservatively.
        return TavilyResponse(reason="transport_error", credits=reserved)
    except ValueError:
        _reconcile_credit(reserved, reserved)
        return TavilyResponse(reason="transport_error", credits=reserved)

    if not isinstance(data, dict) or not isinstance(data.get("results"), list):
        _reconcile_credit(reserved, reserved)
        return TavilyResponse(reason="transport_error", credits=reserved, status=200)

    usage = data.get("usage")
    raw_credits = usage.get("credits") if isinstance(usage, dict) else None
    reported_credits = (
        max(1, math.ceil(raw_credits))
        if isinstance(raw_credits, (int, float))
        and not isinstance(raw_credits, bool)
        and math.isfinite(raw_credits)
        and raw_credits > 0
        else None
    )
    used = _reconcile_credit(reserved, reported_credits)

    rows: list[dict[str, Any]] = []
    for item in data["results"][:MAX_RESULTS]:
        if not isinstance(item, dict):
            continue
        url = item.get("url")
        if not isinstance(url, str) or not url.strip():
            continue
        rows.append({
            "url": url.strip(),
            "title": str(item.get("title") or "")[:150],
            # Provider snippet is strictly an unverified lead, never cited as evidence.
            "body": str(item.get("content") or "")[:1000],
            "date": _parse_published_date(item.get("published_date"), as_date_fn),
        })

    return TavilyResponse(
        rows=rows,
        reason="ok" if rows else "empty",
        credits=used,
        status=200,
    )
