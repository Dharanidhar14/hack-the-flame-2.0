"""Authoritative public-source resolver for explicit query intent (SEC EDGAR, RFC, Python, GitHub).

Only triggers on explicit identifiers/artifacts. Returns verified canonical URLs from
official public metadata APIs without fabricating answers, hardcoding task mappings,
spoofing identity, rotating clients, or bypassing access controls.
"""

from __future__ import annotations

import asyncio
import os
import json
import re
import threading
import time
from datetime import date
from typing import Any

import aiohttp
import http_identity
from yarl import URL
import python_inventory
import release_catalog
import case_catalog
import nobel_catalog

# Cache TTLs for slow-changing official index JSON files (in seconds).
INDEX_CACHE_TTL_SECONDS = 3600.0
API_COOLDOWN_SECONDS = 30.0
MAX_API_JSON_BYTES = 2_500_000
SEC_MIN_INTERVAL_SECONDS = 0.15

SEC_TICKERS_URL = "https://www.sec.gov/files/company_tickers.json"
SEC_SUBMISSIONS_TMPL = "https://data.sec.gov/submissions/CIK{cik10}.json"
SEC_ARCHIVE_TMPL = "https://www.sec.gov/Archives/edgar/data/{cik_num}/{acc_nodash}/{doc}"
RFC_JSON_TMPL = "https://www.rfc-editor.org/rfc/rfc{num}.json"
RFC_HTML_TMPL = "https://www.rfc-editor.org/rfc/rfc{num}.html"
RFC_TXT_TMPL = "https://www.rfc-editor.org/rfc/rfc{num}.txt"
PEPS_API_URL = "https://peps.python.org/api/peps.json"
PYTHON_RELEASE_CYCLE_URL = "https://peps.python.org/api/release-cycle.json"
PYTHON_DOWNLOADS_API_URL = "https://www.python.org/api/v2/downloads/release/?is_published=true&pre_release=false"
PYTHON_VERSIONS_URL = "https://devguide.python.org/versions/"
NODEJS_INDEX_URL = "https://nodejs.org/dist/index.json"
NODEJS_RELEASE_TMPL = "https://nodejs.org/en/blog/release/{version}"
GITHUB_RELEASES_TMPL = "https://api.github.com/repos/{owner}/{repo}/releases?per_page=100"

# Intent matchers (strict explicit intent only).
_SEC_FORM_RE = re.compile(r"\b(?:form\s+)?(10-[kq](?:/a)?|8-k|20-f|40-f|def\s*14a|s-1)\b", re.I)
_SEC_CIK_RE = re.compile(r"\bcik[\s:#-]*(\d{1,10})\b", re.I)
_RFC_RE = re.compile(r"\brfc[\s-]?(\d{3,5})\b", re.I)
_US_REPORTS_RE = re.compile(r"(?<![\w.])(\d{1,3})\s+U\.\s*S\.\s+(\d{1,4})(?![\w.])", re.I)
_PEP_RE = re.compile(r"\bpep[\s-]?(\d{1,4})\b", re.I)
_PYTHON_RE = re.compile(r"\bpython\b|devguide\.python\.org|python\.org", re.I)
_PYTHON_VERSION_RE = re.compile(r"\b(3\.\d{1,2}(?:\.\d{1,2})?)\b")
_PYTHON_LIFECYCLE_RE = re.compile(
    r"\b(?:versions?|end[\s-]?of[\s-]?life|eol|release\s+cycle|supported\s+versions?|first\s+release|lifecycle)\b"
    r"|devguide\.python\.org",
    re.I,
)
_GH_URL_RE = re.compile(r"\bgithub\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)", re.I)
_GH_SLASH_RE = re.compile(r"(?<![/\w.-])([A-Za-z0-9][A-Za-z0-9_.-]{1,38})/([A-Za-z0-9][A-Za-z0-9_.-]{1,99})(?![/\w.-])")
_GH_RELEASE_CUE_RE = re.compile(r"\b(?:releases?|latest|changelog|tag|version|v\d+(?:\.\d+)*)\b", re.I)
_GH_PRERELEASE_CUE_RE = re.compile(r"\b(?:pre-?release|alpha|beta|rc\d*)\b", re.I)
_TWO_SERIES_RE = re.compile(
    r"\b(?:two|2)\s+(?:most\s+recent|latest|newest)\b.{0,40}\b(?:releases?|versions?|series|minor|feature|lts)\b"
    r"|\b(?:latest|newest|most\s+recent)\s+(?:two|2)\b.{0,40}\b(?:releases?|versions?|series|minor|feature|lts)\b",
    re.I,
)
_AS_OF_DATE_RE = re.compile(
    r"\bas of\s+(\d{4}-\d\d-\d\d|[A-Za-z]{3,9} \d{1,2},? \d{4}|\d{1,2} [A-Za-z]{3,9} \d{4})\b",
    re.I,
)
_LTS_CUE_RE = re.compile(r"\blts\b|long[\s-]?term\s+support", re.I)
_NODE_RE = re.compile(r"\bnode(?:\.js|js)?\b|nodejs\.org", re.I)
_SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$", re.I)
_PRERELEASE_TAG_RE = re.compile(r"(?:[-._]?(?:alpha|beta|rc|pre|dev|nightly)|[ab]\d+)", re.I)
_YEAR_RE = re.compile(r"\b(?:fy\s*)?((?:19|20)\d\d)\b", re.I)
_QUARTER_RE = re.compile(r"\bq([1-4])\b", re.I)

_LEGAL_SUFFIX_RE = re.compile(
    r"\b(?:incorporated|inc|corporation|corp|company|co|limited|ltd|llc|plc|holdings?|group|the|nv|sa|ag)\b\.?",
    re.I,
)
_SAFE_DOC_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")
_NON_REPO_TOKENS = frozenset({
    "http", "https", "tcp", "udp", "tls", "ssl", "fy", "q1", "q2", "q3", "q4",
    "text", "application", "image", "audio", "video", "en-us", "en-gb", "us",
    "api", "doc", "docs", "src", "and", "or", "io", "ci", "cd", "ui", "ux",
})
_NON_TICKER_WORDS = frozenset({
    "FORM", "SEC", "GOV", "INC", "CORP", "LTD", "FY", "USD", "NET", "AND", "FOR",
    "THE", "WITH", "FROM", "JUNE", "JULY", "MAY", "DATE", "FILE", "DATA", "PDF",
    "HTML", "JSON", "XML", "INFO", "YEAR", "ARE", "ALL", "NEW", "OLD", "HAS",
    "NOT", "DEF", "TOTAL", "ASSETS", "CASH", "DEBT", "RATE", "COST", "ITEM",
})

_CACHE_LOCK = threading.Lock()
_JSON_CACHE: dict[str, tuple[float, Any]] = {}
_ADAPTER_COOLDOWNS: dict[str, float] = {}
_SEC_LAST_CALL = 0.0
_SEC_RATE_LOCK = asyncio.Lock()


def _reset_caches() -> None:
    with _CACHE_LOCK:
        _JSON_CACHE.clear()
        _ADAPTER_COOLDOWNS.clear()


def _cache_get(key: str) -> Any | None:
    now = time.monotonic()
    with _CACHE_LOCK:
        item = _JSON_CACHE.get(key)
        if not item:
            return None
        expires, value = item
        if now >= expires:
            del _JSON_CACHE[key]
            return None
        return value


def _cache_set(key: str, value: Any, ttl: float = INDEX_CACHE_TTL_SECONDS) -> None:
    with _CACHE_LOCK:
        _JSON_CACHE[key] = (time.monotonic() + ttl, value)


def _in_cooldown(adapter: str) -> bool:
    now = time.monotonic()
    with _CACHE_LOCK:
        until = _ADAPTER_COOLDOWNS.get(adapter)
        if until is None:
            return False
        if now >= until:
            del _ADAPTER_COOLDOWNS[adapter]
            return False
        return True


def _trip_cooldown(adapter: str, duration: float = API_COOLDOWN_SECONDS) -> None:
    with _CACHE_LOCK:
        _ADAPTER_COOLDOWNS[adapter] = time.monotonic() + duration


def _norm_company(text: str) -> str:
    cleaned = _LEGAL_SUFFIX_RE.sub(" ", text.casefold())
    cleaned = re.sub(r"[^a-z0-9]+", " ", cleaned)
    return " ".join(cleaned.split())


def _normalize_form(raw: str) -> str:
    compact = re.sub(r"\s+", "", raw).upper()
    if compact == "DEF14A":
        return "DEF 14A"
    return compact


async def _sec_pace() -> None:
    global _SEC_LAST_CALL
    async with _SEC_RATE_LOCK:
        now = time.monotonic()
        wait = SEC_MIN_INTERVAL_SECONDS - (now - _SEC_LAST_CALL)
        if wait > 0:
            await asyncio.sleep(wait)
        _SEC_LAST_CALL = time.monotonic()


async def _fetch_json(
    session: aiohttp.ClientSession,
    url: str,
    *,
    adapter: str,
    deadline: float,
    user_agent: str,
    accept: str = "application/json",
    cache_key: str | None = None,
    pace_sec: bool = False,
    max_bytes: int = MAX_API_JSON_BYTES,
) -> Any | None:
    """Fetch bounded JSON from an official public endpoint with strict TLS and zero bypasses."""
    if _in_cooldown(adapter):
        return None
    if cache_key:
        cached = _cache_get(cache_key)
        if cached is not None:
            return cached
    remaining = deadline - time.monotonic()
    if remaining < 0.4:
        return None
    if pace_sec:
        await _sec_pace()
        remaining = deadline - time.monotonic()
        if remaining < 0.4:
            return None

    headers = {"User-Agent": http_identity.user_agent_for_url(url, default=user_agent), "Accept": accept}
    timeout = max(0.4, min(4.0, remaining))
    try:
        async with asyncio.timeout(timeout):
            async with session.get(URL(url), headers=headers, allow_redirects=False) as resp:
                if resp.status == 429:
                    _trip_cooldown(adapter, API_COOLDOWN_SECONDS)
                    return None
                if resp.status in {401, 403, 404}:
                    # Respect access denials explicitly; never retry, rotate clients, or spoof UA.
                    if resp.status == 403 and adapter == "github":
                        _trip_cooldown(adapter, API_COOLDOWN_SECONDS)
                    return None
                if resp.status != 200:
                    return None
                buf = bytearray()
                async for chunk in resp.content.iter_chunked(65536):
                    buf.extend(chunk)
                    if len(buf) > min(max_bytes, 6_500_000):
                        return None
                data = json.loads(buf.decode(resp.charset or "utf-8", errors="replace"))
    except (aiohttp.ClientError, OSError, TimeoutError, ValueError):
        return None

    if cache_key:
        _cache_set(cache_key, data)
    return data


_GENERIC_COMPANY_HEADS = frozenset({
    "first", "united", "global", "american", "national", "pacific", "general",
    "digital", "common", "state", "capital", "standard", "international",
    "federal", "central", "atlantic", "western", "eastern", "northern", "southern",
    "advanced", "applied", "integrated", "universal", "premier", "horizon", "apex",
    "summit", "vanguard", "strategic", "equity", "energy", "cloud", "bio", "med",
})


def _parse_pep_date(raw: str, as_date_fn) -> date | None:
    normalized = re.sub(r"^(\d{1,2})-([A-Za-z]{3})-(\d{4})$", r"\1 \2 \3", raw.strip())
    return as_date_fn(normalized)


def _match_cik_from_tickers(query: str, tickers_obj: dict[str, Any]) -> tuple[int, str, str] | None:
    """Match an explicit company name or ticker token against SEC company_tickers.json."""
    q_norm = " " + _norm_company(query) + " "
    q_words = set(q_norm.split())
    q_upper_tokens = set(re.findall(r"(?<![A-Za-z0-9])[A-Z]{2,5}(?![A-Za-z0-9])", query)) - _NON_TICKER_WORDS

    best: tuple[int, int, str, str] | None = None
    best_tied = False
    for entry in tickers_obj.values():
        if not isinstance(entry, dict):
            continue
        cik_raw = entry.get("cik_str")
        ticker = str(entry.get("ticker") or "").upper()
        title = str(entry.get("title") or "")
        if not isinstance(cik_raw, int) or not title:
            continue
        t_norm = _norm_company(title)
        t_words = t_norm.split()
        score = 0
        if t_norm and f" {t_norm} " in q_norm:
            # Prefer exact longer company-name matches (e.g., "microsoft" -> MICROSOFT CORP).
            score = 100 + len(t_norm)
        elif ticker and ticker in q_upper_tokens and (
            f"({ticker})" in query.upper() or f"${ticker}" in query.upper()
        ):
            score = 90 + len(ticker)
        elif t_words and len(t_words[0]) >= 5 and t_words[0] not in _GENERIC_COMPANY_HEADS and t_words[0] in q_words:
            # Unique distinctive leading name (e.g. "Widgetex" -> "Widgetex Systems Inc.").
            score = 70 + len(t_words[0])
        elif ticker and ticker in q_upper_tokens and len(ticker) >= 3:
            score = 60 + len(ticker)
        if score <= 0:
            continue
        if best is None or score > best[0]:
            best = (score, cik_raw, ticker, title)
            best_tied = False
        elif score == best[0] and cik_raw != best[1]:
            best_tied = True
    if best is None or best_tied:
        return None
    return best[1], best[2], best[3]


def _pick_sec_filing(
    recent: dict[str, Any],
    *,
    form: str,
    target_years: set[str],
    target_quarter: str | None,
) -> dict[str, str] | None:
    forms = recent.get("form") or []
    accessions = recent.get("accessionNumber") or []
    docs = recent.get("primaryDocument") or []
    filing_dates = recent.get("filingDate") or []
    report_dates = recent.get("reportDate") or []
    count = min(len(forms), len(accessions), len(docs), len(filing_dates), len(report_dates))

    candidates_found: list[tuple[int, dict[str, str]]] = []
    for i in range(count):
        if str(forms[i]).strip().upper() != form:
            continue
        doc = str(docs[i] or "").strip()
        acc = str(accessions[i] or "").strip()
        fdate = str(filing_dates[i] or "").strip()
        rdate = str(report_dates[i] or "").strip()
        if not _SAFE_DOC_RE.fullmatch(doc) or not re.fullmatch(r"\d{10}-\d{2}-\d{6}", acc):
            continue
        r_year = rdate[:4] if len(rdate) >= 4 else ""
        f_year = fdate[:4] if len(fdate) >= 4 else ""
        score = 0
        if target_years:
            if r_year in target_years:
                score = 3
            elif f_year in target_years:
                score = 1
            else:
                continue
        else:
            score = 2
        if target_quarter and len(rdate) >= 7:
            try:
                month = int(rdate[5:7])
                q_num = (month - 1) // 3 + 1
                if str(q_num) == target_quarter:
                    score += 1
            except ValueError:
                pass
        candidates_found.append((score, {
            "form": form,
            "accession": acc,
            "doc": doc,
            "filingDate": fdate,
            "reportDate": rdate,
        }))

    if not candidates_found:
        return None
    candidates_found.sort(key=lambda pair: (pair[0], pair[1]["reportDate"], pair[1]["filingDate"]), reverse=True)
    return candidates_found[0][1]


async def resolve_sec(
    session: aiohttp.ClientSession,
    query: str,
    *,
    deadline: float,
    user_agent: str,
    as_date_fn,
    candidate_cls,
) -> list[Any]:
    form_match = _SEC_FORM_RE.search(query)
    cik_match = _SEC_CIK_RE.search(query)
    if not form_match and not cik_match:
        return []
    form = _normalize_form(form_match.group(1)) if form_match else "10-K"
    years = set(_YEAR_RE.findall(query))
    q_match = _QUARTER_RE.search(query)
    quarter = q_match.group(1) if q_match else None

    cik_num: int | None = None
    company_label = ""
    if cik_match:
        cik_num = int(cik_match.group(1))
        company_label = f"CIK {cik_num}"
    else:
        tickers = await _fetch_json(
            session, SEC_TICKERS_URL, adapter="sec", deadline=deadline,
            user_agent=user_agent, cache_key="sec_tickers", pace_sec=True,
        )
        if not isinstance(tickers, dict):
            return []
        matched = _match_cik_from_tickers(query, tickers)
        if not matched:
            return []
        cik_num, ticker, title = matched
        company_label = f"{title} ({ticker})" if ticker else title

    cik10 = f"{cik_num:010d}"
    sub = await _fetch_json(
        session, SEC_SUBMISSIONS_TMPL.format(cik10=cik10), adapter="sec",
        deadline=deadline, user_agent=user_agent, pace_sec=True,
    )
    if not isinstance(sub, dict):
        return []
    filings = sub.get("filings") or {}
    recent = filings.get("recent") or {}
    picked = _pick_sec_filing(recent, form=form, target_years=years, target_quarter=quarter)

    # Check at most one archived submissions shard if a requested year is older than `recent`.
    if picked is None and years:
        min_year = min(int(y) for y in years)
        for shard in (filings.get("files") or []):
            if not isinstance(shard, dict):
                continue
            fname = str(shard.get("name") or "")
            f_from = str(shard.get("filingFrom") or "")[:4]
            f_to = str(shard.get("filingTo") or "")[:4]
            if not _SAFE_DOC_RE.fullmatch(fname):
                continue
            if f_from.isdigit() and f_to.isdigit() and int(f_from) <= min_year + 1 and int(f_to) >= min_year:
                shard_data = await _fetch_json(
                    session, f"https://data.sec.gov/submissions/{fname}",
                    adapter="sec", deadline=deadline, user_agent=user_agent, pace_sec=True,
                )
                if isinstance(shard_data, dict):
                    picked = _pick_sec_filing(shard_data, form=form, target_years=years, target_quarter=quarter)
                break

    if not picked:
        return []
    acc_nodash = picked["accession"].replace("-", "")
    filing_url = SEC_ARCHIVE_TMPL.format(cik_num=cik_num, acc_nodash=acc_nodash, doc=picked["doc"])
    pub_date = as_date_fn(picked["filingDate"])
    title = f"{company_label or sub.get('name', 'SEC Filing')} Form {picked['form']} (period {picked['reportDate']})"
    summary = (
        f"SEC EDGAR Form {picked['form']} filed {picked['filingDate']} "
        f"for reporting period ending {picked['reportDate']} (CIK {cik10})."
    )
    return [candidate_cls(filing_url, title[:150], summary, pub_date)]


async def resolve_rfc(
    session: aiohttp.ClientSession,
    query: str,
    *,
    deadline: float,
    user_agent: str,
    as_date_fn,
    candidate_cls,
) -> list[Any]:
    nums: list[int] = []
    for raw in _RFC_RE.findall(query):
        n = int(raw)
        if n > 0 and n not in nums:
            nums.append(n)
    if not nums:
        return []

    out = []
    for num in nums[:2]:
        meta = await _fetch_json(
            session, RFC_JSON_TMPL.format(num=num), adapter="rfc",
            deadline=deadline, user_agent=user_agent,
        )
        if not isinstance(meta, dict):
            continue
        doc_id = str(meta.get("doc_id") or "").upper()
        if doc_id != f"RFC{num}":
            continue
        formats = {str(f).upper() for f in (meta.get("format") or [])}
        if "HTML" in formats:
            target = RFC_HTML_TMPL.format(num=num)
        elif "TEXT" in formats:
            target = RFC_TXT_TMPL.format(num=num)
        else:
            continue
        title = f"RFC {num}: {str(meta.get('title') or '').strip()}"
        abstract = " ".join(str(meta.get("abstract") or "").split())[:320]
        obs = meta.get("obsoleted_by") or []
        note = f" (Obsoleted by {', '.join(str(x) for x in obs)})" if obs else ""
        # RFC JSON `pub_date` is typically Month YYYY (no day); do not fabricate a day.
        pub_raw = str(meta.get("pub_date") or "")
        pub_date = as_date_fn(pub_raw) if re.match(r"^\d{4}-\d\d-\d\d", pub_raw) else None
        out.append(candidate_cls(target, title[:150], f"{abstract}{note}".strip(), pub_date))
    return out


def _historical_two_series_cutoff(query: str, as_date_fn) -> tuple[date, bool] | None:
    """Return (cutoff_date, lts_only) strictly for comparative two-series as-of queries."""
    if not _TWO_SERIES_RE.search(query):
        return None
    m = _AS_OF_DATE_RE.search(query)
    if not m:
        return None
    cutoff = as_date_fn(m.group(1))
    if not cutoff or cutoff > date.today():
        return None
    return cutoff, bool(_LTS_CUE_RE.search(query))


def select_two_latest_series(
    entries: list[dict[str, Any]],
    *,
    cutoff: date,
    today: date | None = None,
    lts_only: bool = False,
) -> list[dict[str, Any]]:
    """Select the two newest eligible distinct release series as of cutoff.

    Each entry requires: series (tuple[int, ...]), version (str), date (date | None),
    url (str), title (str), is_initial (bool), is_prerelease (bool), is_lts (bool).
    Excludes previews, maintenance/patch updates, missing dates, and future dates.
    """
    cap = today or date.today()
    effective_cutoff = min(cutoff, cap)
    by_series: dict[tuple[int, ...], dict[str, Any]] = {}
    for e in entries:
        if e.get("is_prerelease") or _PRERELEASE_TAG_RE.search(str(e.get("version") or "")):
            continue
        stamp = e.get("date")
        if not isinstance(stamp, date) or stamp > effective_cutoff:
            continue
        if lts_only:
            if not e.get("is_lts"):
                continue
        elif not e.get("is_initial"):
            continue
        series = e.get("series")
        if not isinstance(series, tuple) or not series:
            continue
        prev = by_series.get(series)
        # Keep the earliest verified eligible release per series (initial stable / initial LTS).
        if prev is None or (stamp, str(e.get("version") or "")) < (prev["date"], str(prev.get("version") or "")):
            by_series[series] = e
    ordered = sorted(by_series.values(), key=lambda x: (x["date"], x["series"]), reverse=True)
    return ordered[:2]


async def resolve_nodejs(
    session: aiohttp.ClientSession,
    query: str,
    *,
    deadline: float,
    user_agent: str,
    as_date_fn,
    candidate_cls,
) -> list[Any]:
    hist = _historical_two_series_cutoff(query, as_date_fn)
    if not hist or not _NODE_RE.search(query):
        return []
    cutoff, lts_only = hist
    data = await _fetch_json(
        session, NODEJS_INDEX_URL, adapter="nodejs", deadline=deadline,
        user_agent=user_agent, cache_key="node_index",
    )
    if not isinstance(data, list):
        return []
    parsed: list[dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            continue
        raw_ver = str(item.get("version") or "").strip()
        m = _SEMVER_RE.fullmatch(raw_ver)
        if not m:
            continue
        major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
        stamp = as_date_fn(str(item.get("date") or "")[:10])
        is_lts = bool(item.get("lts"))
        ver_norm = f"v{major}.{minor}.{patch}"
        lts_name = str(item.get("lts")) if isinstance(item.get("lts"), str) and item.get("lts") else ""
        label = f"Node.js {ver_norm}" + (f" (LTS: {lts_name})" if lts_name else "")
        parsed.append({
            "series": (major,),
            "version": ver_norm,
            "date": stamp,
            "url": NODEJS_RELEASE_TMPL.format(version=ver_norm),
            "title": label[:150],
            "is_initial": (minor == 0 and patch == 0),
            "is_prerelease": "-" in raw_ver,
            "is_lts": is_lts,
        })
    chosen = select_two_latest_series(parsed, cutoff=cutoff, lts_only=lts_only)
    out = []
    for item in chosen:
        summary = (
            f"Official Node.js release {item['version']} "
            f"(released {item['date'].isoformat()}, as of {cutoff.isoformat()})."
        )
        out.append(candidate_cls(item["url"], item["title"], summary, item["date"]))
    return out


async def resolve_python(
    session: aiohttp.ClientSession,
    query: str,
    *,
    deadline: float,
    user_agent: str,
    as_date_fn,
    candidate_cls,
) -> list[Any]:
    pep_nums: list[int] = []
    for raw in _PEP_RE.findall(query):
        n = int(raw)
        if n > 0 and n not in pep_nums:
            pep_nums.append(n)
    is_py_version = bool(
        _PYTHON_RE.search(query)
        and (
            _PYTHON_VERSION_RE.search(query)
            or _PYTHON_LIFECYCLE_RE.search(query)
            or _historical_two_series_cutoff(query, as_date_fn) is not None
        )
    )
    if not pep_nums and not is_py_version:
        return []

    out = []
    peps_data: dict[str, Any] | None = None
    if pep_nums:
        peps_data = await _fetch_json(
            session, PEPS_API_URL, adapter="python", deadline=deadline,
            user_agent=user_agent, cache_key="py_peps",
        )
        if isinstance(peps_data, dict):
            for num in pep_nums[:2]:
                entry = peps_data.get(str(num))
                if not isinstance(entry, dict):
                    continue
                url = str(entry.get("url") or "")
                if not url.startswith("https://peps.python.org/pep-"):
                    continue
                title = f"PEP {num}: {str(entry.get('title') or '').strip()}"
                status = str(entry.get("status") or "").strip()
                created = _parse_pep_date(str(entry.get("created") or ""), as_date_fn)
                summary = f"Official Python PEP {num} ({status})." if status else f"Official Python PEP {num}."
                out.append(candidate_cls(url, title[:150], summary, created))

    if is_py_version:
        req_versions = _PYTHON_VERSION_RE.findall(query)
        patch_versions = [v for v in req_versions if v.count(".") == 2]
        minor_versions = []
        for v in req_versions:
            minor = ".".join(v.split(".")[:2])
            if minor not in minor_versions:
                minor_versions.append(minor)

        # Resolve comparative two-series cutoff queries directly from the downloads feed
        # without spending cold deadline budget on the unused release-cycle JSON fetch.
        hist_py = _historical_two_series_cutoff(query, as_date_fn)
        if hist_py and not patch_versions and not pep_nums:
            cutoff_py, lts_py = hist_py
            if not lts_py:
                releases = await _fetch_json(
                    session, PYTHON_DOWNLOADS_API_URL, adapter="python", deadline=deadline,
                    user_agent=user_agent, cache_key="py_releases",
                )
                if isinstance(releases, list):
                    parsed_py: list[dict[str, Any]] = []
                    for rel in releases:
                        if not isinstance(rel, dict) or not rel.get("is_published") or rel.get("pre_release"):
                            continue
                        name = str(rel.get("name") or "").strip()
                        mv = re.fullmatch(r"Python\s+(\d+)\.(\d+)\.(\d+)", name, re.I)
                        if not mv:
                            continue
                        major, minor, patch = int(mv.group(1)), int(mv.group(2)), int(mv.group(3))
                        slug = str(rel.get("slug") or "")
                        if not re.fullmatch(r"python-\d+[a-z0-9-]*", slug):
                            continue
                        stamp = as_date_fn(str(rel.get("release_date") or "")[:10])
                        parsed_py.append({
                            "series": (major, minor),
                            "version": f"{major}.{minor}.{patch}",
                            "date": stamp,
                            "url": f"https://www.python.org/downloads/release/{slug}/",
                            "title": name[:150],
                            "is_initial": (patch == 0),
                            "is_prerelease": bool(rel.get("pre_release")),
                            "is_lts": False,
                        })
                    for item in select_two_latest_series(parsed_py, cutoff=cutoff_py, lts_only=False):
                        out.append(candidate_cls(
                            item["url"],
                            item["title"],
                            f"Official initial stable release {item['version']} (released {item['date'].isoformat()}, as of {cutoff_py.isoformat()}).",
                            item["date"],
                        ))
                    if out:
                        return out

        cycles = await _fetch_json(
            session, PYTHON_RELEASE_CYCLE_URL, adapter="python", deadline=deadline,
            user_agent=user_agent, cache_key="py_cycles",
        )

        if patch_versions:
            releases = await _fetch_json(
                session, PYTHON_DOWNLOADS_API_URL, adapter="python", deadline=deadline,
                user_agent=user_agent, cache_key="py_releases",
            )
            if isinstance(releases, list):
                for pv in patch_versions[:2]:
                    target_name = f"python {pv}".casefold()
                    for rel in releases:
                        if not isinstance(rel, dict) or not rel.get("is_published"):
                            continue
                        if str(rel.get("name") or "").strip().casefold() == target_name:
                            slug = str(rel.get("slug") or "")
                            if re.fullmatch(r"python-\d+[a-z0-9-]*", slug):
                                r_url = f"https://www.python.org/downloads/release/{slug}/"
                                r_date = as_date_fn(str(rel.get("release_date") or "")[:10])
                                out.append(candidate_cls(
                                    r_url,
                                    str(rel.get("name") or f"Python {pv}")[:150],
                                    f"Official Python {pv} release page ({str(rel.get('release_date') or '')[:10]}).",
                                    r_date,
                                ))
                            break

        if isinstance(cycles, dict) and (_PYTHON_LIFECYCLE_RE.search(query) or minor_versions):
            matched_notes = []
            pep_refs: list[int] = []
            for mv in minor_versions[:3]:
                info = cycles.get(mv)
                if isinstance(info, dict):
                    matched_notes.append(
                        f"Python {mv} ({info.get('status', '')}, first release {info.get('first_release', '')}, "
                        f"end of life {info.get('end_of_life', '')})"
                    )
                    pep_id = info.get("pep")
                    if isinstance(pep_id, int) and pep_id not in pep_nums and pep_id not in pep_refs:
                        pep_refs.append(pep_id)
            if matched_notes or _PYTHON_LIFECYCLE_RE.search(query):
                summary = (
                    "Official Python release cycle table: " + "; ".join(matched_notes)
                    if matched_notes
                    else "Official Python Developer's Guide status, first release, and end-of-life versions table."
                )
                # Leave date=None so future first_release / end_of_life dates are not treated as pub dates.
                out.append(candidate_cls(PYTHON_VERSIONS_URL, "Status of Python versions", summary, None))

            if pep_refs:
                if peps_data is None:
                    peps_data = await _fetch_json(
                        session, PEPS_API_URL, adapter="python", deadline=deadline,
                        user_agent=user_agent, cache_key="py_peps",
                    )
                if isinstance(peps_data, dict):
                    for pid in pep_refs[:2]:
                        entry = peps_data.get(str(pid))
                        if isinstance(entry, dict):
                            p_url = str(entry.get("url") or "")
                            if p_url.startswith("https://peps.python.org/pep-"):
                                out.append(candidate_cls(
                                    p_url,
                                    f"PEP {pid}: {str(entry.get('title') or '').strip()}"[:150],
                                    f"Official Python release schedule PEP {pid}.",
                                    _parse_pep_date(str(entry.get("created") or ""), as_date_fn),
                                ))
    return out


def _extract_github_repo(query: str) -> tuple[str, str] | None:
    m = _GH_URL_RE.search(query)
    if m:
        owner, repo = m.group(1), m.group(2).removesuffix(".git")
        if owner and repo:
            return owner, repo
    if not _GH_RELEASE_CUE_RE.search(query):
        return None
    for m in _GH_SLASH_RE.finditer(query):
        owner, repo = m.group(1), m.group(2).removesuffix(".git")
        if "." in owner or "." in repo:
            continue
        if owner.casefold() in _NON_REPO_TOKENS or repo.casefold() in _NON_REPO_TOKENS:
            continue
        if owner.isdigit() or repo.isdigit():
            continue
        return owner, repo
    return None


async def resolve_github_releases(
    session: aiohttp.ClientSession,
    query: str,
    *,
    deadline: float,
    user_agent: str,
    as_date_fn,
    candidate_cls,
) -> list[Any]:
    pair = _extract_github_repo(query)
    if not pair:
        return []
    owner, repo = pair
    data = await _fetch_json(
        session,
        GITHUB_RELEASES_TMPL.format(owner=owner, repo=repo),
        adapter="github",
        deadline=deadline,
        user_agent=user_agent,
        accept="application/vnd.github+json",
    )
    if not isinstance(data, list) or not data:
        return []
    allow_pre = bool(_GH_PRERELEASE_CUE_RE.search(query))
    want_tag = re.search(r"\bv?(\d+\.\d+(?:\.\d+)?)\b", query, re.I)
    expected_prefix = f"https://github.com/{owner}/{repo}/releases".casefold()

    eligible = []
    for rel in data:
        if not isinstance(rel, dict) or rel.get("draft"):
            continue
        if rel.get("prerelease") and not allow_pre:
            continue
        html_url = str(rel.get("html_url") or "")
        if not html_url.casefold().startswith(expected_prefix):
            continue
        eligible.append(rel)
    if not eligible:
        return []

    hist = _historical_two_series_cutoff(query, as_date_fn)
    if hist and not allow_pre and not want_tag:
        cutoff, lts_only = hist
        if not lts_only:
            parsed_gh: list[dict[str, Any]] = []
            for rel in eligible:
                tag = str(rel.get("tag_name") or "").strip()
                ms = _SEMVER_RE.fullmatch(tag)
                if not ms:
                    continue
                major, minor, patch = int(ms.group(1)), int(ms.group(2)), int(ms.group(3))
                stamp = as_date_fn(str(rel.get("published_at") or "")[:10])
                ver = f"{major}.{minor}.{patch}"
                rel_name = str(rel.get("name") or tag).strip()
                parsed_gh.append({
                    "series": (major, minor),
                    "version": ver,
                    "date": stamp,
                    "url": str(rel["html_url"]),
                    "title": f"{owner}/{repo} {rel_name}"[:150],
                    "is_initial": (patch == 0),
                    "is_prerelease": bool(rel.get("prerelease")),
                    "is_lts": False,
                })
            chosen_two = select_two_latest_series(parsed_gh, cutoff=cutoff, lts_only=False)
            if chosen_two:
                return [
                    candidate_cls(
                        it["url"],
                        it["title"],
                        f"Official GitHub initial stable release {it['version']} for {owner}/{repo} (published {it['date'].isoformat()}, as of {cutoff.isoformat()}).",
                        it["date"],
                    )
                    for it in chosen_two
                ]

    chosen = eligible[0]
    if want_tag:
        needle = want_tag.group(1).casefold()
        for rel in eligible:
            tag = str(rel.get("tag_name") or "").casefold().lstrip("v")
            if tag == needle:
                chosen = rel
                break

    tag_name = str(chosen.get("tag_name") or "")
    rel_name = str(chosen.get("name") or tag_name or f"{owner}/{repo} release").strip()
    pub_raw = str(chosen.get("published_at") or "")[:10]
    pub_date = as_date_fn(pub_raw)
    summary = f"Official GitHub release {tag_name} for {owner}/{repo} (published {pub_raw})."
    return [candidate_cls(str(chosen["html_url"]), f"{owner}/{repo} {rel_name}"[:150], summary, pub_date)]


async def resolve_python_docs(session, query, *, deadline, user_agent, as_date_fn, candidate_cls):
    """Discover official version-specific API pages from the public Sphinx inventory."""
    version = python_inventory.requested_version(query)
    if not version or _in_cooldown("python_docs"):
        return []
    cache_key = "python_docs_inventory_" + version
    raw = _cache_get(cache_key)
    if raw is None:
        remaining = deadline - time.monotonic()
        if remaining < 0.5:
            return []
        try:
            async with asyncio.timeout(min(2.0, remaining)):
                async with session.get(
                    URL(f"https://docs.python.org/{version}/objects.inv"),
                    headers={"User-Agent": user_agent, "Accept": "application/octet-stream"},
                    allow_redirects=False,
                ) as resp:
                    if resp.status in {403, 429}:
                        _trip_cooldown("python_docs", API_COOLDOWN_SECONDS)
                        return []
                    if resp.status != 200:
                        return []
                    buf = bytearray()
                    async for chunk in resp.content.iter_chunked(65536):
                        buf.extend(chunk)
                        if len(buf) > python_inventory.MAX_COMPRESSED:
                            return []
                    raw = bytes(buf)
        except (aiohttp.ClientError, OSError, TimeoutError, ValueError):
            return []
        if not python_inventory.parse_inventory(raw, version):
            return []
        _cache_set(cache_key, raw)
    return [candidate_cls(url, f"Python {version} documentation: {name}",
                          f"Official Python {version} documentation for {name}.", None)
            for url, name in python_inventory.lookup(query, raw)]


async def resolve_python_with_inventory(session, query, *, deadline, user_agent, as_date_fn, candidate_cls):
    """Try the authoritative versioned inventory only for explicit API lookups.

    Retain E's original resolver on every miss, including all explicit PEPs
    and lifecycle queries. Do not send unrelated API queries to any extra
    provider beyond the existing deadline budget.
    """
    kwargs = dict(deadline=deadline, user_agent=user_agent, as_date_fn=as_date_fn, candidate_cls=candidate_cls)
    if not _PEP_RE.search(query) and python_inventory.requested_version(query):
        # Reserve the remainder of the adapter's original time budget for
        # unchanged lifecycle/PEP resolution if inventory has no match.
        leads = await resolve_python_docs(session, query, **{
            **kwargs, "deadline": min(deadline - 1.0, time.monotonic() + 1.7)})
        if leads:
            return leads
    return await resolve_python(session, query, **kwargs)


def us_reports_candidates(query: str, candidate_cls) -> list[Any]:
    """Resolve explicit U.S. Reports citations to public Cornell LII mirror leads.

    These are leads, not claims of successful retrieval: normal page fetch
    and evidence ranking still run, without fabricating an answer or date.
    """
    matches = list(dict.fromkeys((int(v), int(p)) for v, p in _US_REPORTS_RE.findall(query)
                                  if int(v) > 0 and int(p) > 0))
    return [candidate_cls(f"https://www.law.cornell.edu/supremecourt/text/{v}/{p}",
                          f"{v} U.S. {p}", "U.S. Reports judicial opinion citation.")
            for v, p in matches[:2]]


async def resolve(
    session: aiohttp.ClientSession,
    query: str,
    *,
    deadline: float,
    user_agent: str,
    as_date_fn,
    candidate_cls,
) -> tuple[list[Any], list[str]]:
    """Run only adapters matching explicit query intent; return (candidates, matched_adapter_names)."""
    tasks: list[tuple[str, Any]] = []
    if os.environ.get("TRUSTSEARCH_NOBEL_CATALOG","0")=="1" and re.search(r"\bnobel\b",query,re.I):
        tasks.append(("nobel",nobel_catalog.resolve(session,query,deadline=deadline,user_agent=user_agent,candidate_cls=candidate_cls,fetch_json=_fetch_json)))
    if os.environ.get("TRUSTSEARCH_CASELAW","0")=="1" and case_catalog.CITE.search(query):
        tasks.append(("caselaw",case_catalog.resolve(
            session,query,deadline,user_agent,candidate_cls,_fetch_json)))
    if os.environ.get("TRUSTSEARCH_RELEASE_CATALOG","0")=="1" and release_catalog.project_for(query):
        tasks.append(("release_catalog",release_catalog.resolve(
            session,query,deadline=deadline,user_agent=user_agent,candidate_cls=candidate_cls)))
    if _SEC_FORM_RE.search(query) or _SEC_CIK_RE.search(query):
        tasks.append(("sec", resolve_sec(
            session, query, deadline=deadline, user_agent=user_agent,
            as_date_fn=as_date_fn, candidate_cls=candidate_cls,
        )))
    if _RFC_RE.search(query):
        tasks.append(("rfc", resolve_rfc(
            session, query, deadline=deadline, user_agent=user_agent,
            as_date_fn=as_date_fn, candidate_cls=candidate_cls,
        )))
    if _PEP_RE.search(query) or (
        _PYTHON_RE.search(query)
        and (
            _PYTHON_VERSION_RE.search(query)
            or _PYTHON_LIFECYCLE_RE.search(query)
            or _historical_two_series_cutoff(query, as_date_fn) is not None
        )
    ):
        tasks.append(("python", resolve_python_with_inventory(
            session, query, deadline=deadline, user_agent=user_agent,
            as_date_fn=as_date_fn, candidate_cls=candidate_cls,
        )))
    if _NODE_RE.search(query) and _historical_two_series_cutoff(query, as_date_fn) is not None:
        tasks.append(("nodejs", resolve_nodejs(
            session, query, deadline=deadline, user_agent=user_agent,
            as_date_fn=as_date_fn, candidate_cls=candidate_cls,
        )))
    if _extract_github_repo(query) is not None:
        tasks.append(("github", resolve_github_releases(
            session, query, deadline=deadline, user_agent=user_agent,
            as_date_fn=as_date_fn, candidate_cls=candidate_cls,
        )))
    legal_leads = us_reports_candidates(query, candidate_cls)
    if not tasks and not legal_leads:
        return [], []
    results = await asyncio.gather(*(coro for _, coro in tasks), return_exceptions=True)
    leads: list[Any] = list(legal_leads)
    used: list[str] = ["us_reports"] if legal_leads else []
    for (name, _), res in zip(tasks, results):
        if isinstance(res, BaseException) or not res:
            continue
        used.append(name)
        leads.extend(res)
    return leads, used
