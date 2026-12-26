"""Authoritative public-source resolver for explicit query intent (SEC EDGAR, RFC, Python, GitHub).

Only triggers on explicit identifiers/artifacts. Returns verified canonical URLs from
official public metadata APIs without fabricating answers, hardcoding task mappings,
spoofing identity, rotating clients, or bypassing access controls.
"""

from __future__ import annotations

import asyncio
import json
import re
import threading
import time
from datetime import date
from typing import Any

import aiohttp
from yarl import URL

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
GITHUB_RELEASES_TMPL = "https://api.github.com/repos/{owner}/{repo}/releases?per_page=10"

# Intent matchers (strict explicit intent only).
_SEC_FORM_RE = re.compile(r"\b(?:form\s+)?(10-[kq](?:/a)?|8-k|20-f|40-f|def\s*14a|s-1)\b", re.I)
_SEC_CIK_RE = re.compile(r"\bcik[\s:#-]*(\d{1,10})\b", re.I)
_RFC_RE = re.compile(r"\brfc[\s-]?(\d{3,5})\b", re.I)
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

    headers = {"User-Agent": user_agent, "Accept": accept}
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
                    if len(buf) > MAX_API_JSON_BYTES:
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


def _match_ciks_from_tickers(query: str, tickers_obj: dict[str, Any], limit: int = 2) -> list[tuple[int, str, str]]:
    """Match up to `limit` distinct explicit company names or tickers against SEC company_tickers.json."""
    q_norm = " " + _norm_company(query) + " "
    q_words = set(q_norm.split())
    q_upper_tokens = set(re.findall(r"(?<![A-Za-z0-9])[A-Z]{2,5}(?![A-Za-z0-9])", query)) - _NON_TICKER_WORDS

    matches_by_key: dict[str, list[tuple[int, int, str, str]]] = {}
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
        match_key = ""
        if t_norm and f" {t_norm} " in q_norm:
            score = 100 + len(t_norm)
            match_key = f"name:{t_norm}"
        elif ticker and ticker in q_upper_tokens and (
            f"({ticker})" in query.upper() or f"${ticker}" in query.upper()
        ):
            score = 90 + len(ticker)
            match_key = f"tick:{ticker}"
        elif t_words and len(t_words[0]) >= 5 and t_words[0] not in _GENERIC_COMPANY_HEADS and t_words[0] in q_words:
            score = 70 + len(t_words[0])
            match_key = f"head:{t_words[0]}"
        elif ticker and ticker in q_upper_tokens and len(ticker) >= 3:
            score = 60 + len(ticker)
            match_key = f"tick:{ticker}"
        if score <= 0:
            continue
        matches_by_key.setdefault(match_key, []).append((score, cik_raw, ticker, title))

    winners: list[tuple[int, int, str, str]] = []
    seen_ciks: set[int] = set()
    for _, items in sorted(matches_by_key.items(), key=lambda kv: max(x[0] for x in kv[1]), reverse=True):
        top_score = max(x[0] for x in items)
        top_items = [x for x in items if x[0] == top_score]
        distinct_ciks = {x[1] for x in top_items}
        # Skip ambiguous keys matching multiple distinct CIKs equally.
        if len(distinct_ciks) != 1:
            continue
        best = top_items[0]
        if best[1] in seen_ciks:
            continue
        seen_ciks.add(best[1])
        winners.append(best)
        if len(winners) >= limit:
            break
    return [(w[1], w[2], w[3]) for w in winners]


def _match_cik_from_tickers(query: str, tickers_obj: dict[str, Any]) -> tuple[int, str, str] | None:
    found = _match_ciks_from_tickers(query, tickers_obj, limit=1)
    return found[0] if found else None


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

    companies: list[tuple[int, str]] = []
    if cik_match:
        for raw_cik in _SEC_CIK_RE.findall(query)[:2]:
            cnum = int(raw_cik)
            if (cnum, f"CIK {cnum}") not in companies:
                companies.append((cnum, f"CIK {cnum}"))
    else:
        tickers = await _fetch_json(
            session, SEC_TICKERS_URL, adapter="sec", deadline=deadline,
            user_agent=user_agent, cache_key="sec_tickers", pace_sec=True,
        )
        if not isinstance(tickers, dict):
            return []
        matched_list = _match_ciks_from_tickers(query, tickers, limit=2)
        if not matched_list:
            return []
        for cik_num, ticker, title in matched_list:
            label = f"{title} ({ticker})" if ticker else title
            companies.append((cik_num, label))

    out: list[Any] = []
    for cik_num, company_label in companies:
        cik10 = f"{cik_num:010d}"
        sub = await _fetch_json(
            session, SEC_SUBMISSIONS_TMPL.format(cik10=cik10), adapter="sec",
            deadline=deadline, user_agent=user_agent, pace_sec=True,
        )
        if not isinstance(sub, dict):
            continue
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
            continue
        acc_nodash = picked["accession"].replace("-", "")
        filing_url = SEC_ARCHIVE_TMPL.format(cik_num=cik_num, acc_nodash=acc_nodash, doc=picked["doc"])
        pub_date = as_date_fn(picked["filingDate"])
        title = f"{company_label or sub.get('name', 'SEC Filing')} Form {picked['form']} (period {picked['reportDate']})"
        summary = (
            f"SEC EDGAR Form {picked['form']} filed {picked['filingDate']} "
            f"for reporting period ending {picked['reportDate']} (CIK {cik10})."
        )
        out.append(candidate_cls(filing_url, title[:150], summary, pub_date))
    return out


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
    for num in nums[:4]:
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
    is_py_version = bool(_PYTHON_RE.search(query) and (_PYTHON_VERSION_RE.search(query) or _PYTHON_LIFECYCLE_RE.search(query)))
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
            for num in pep_nums[:3]:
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
        cycles = await _fetch_json(
            session, PYTHON_RELEASE_CYCLE_URL, adapter="python", deadline=deadline,
            user_agent=user_agent, cache_key="py_cycles",
        )
        req_versions = _PYTHON_VERSION_RE.findall(query)
        patch_versions = [v for v in req_versions if v.count(".") == 2]
        minor_versions = []
        for v in req_versions:
            minor = ".".join(v.split(".")[:2])
            if minor not in minor_versions:
                minor_versions.append(minor)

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


def _extract_github_repos(query: str, limit: int = 2) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for m in _GH_URL_RE.finditer(query):
        owner, repo = m.group(1), m.group(2).removesuffix(".git")
        key = (owner.casefold(), repo.casefold())
        if owner and repo and key not in seen:
            seen.add(key)
            found.append((owner, repo))
            if len(found) >= limit:
                return found
    if not _GH_RELEASE_CUE_RE.search(query):
        return found
    for m in _GH_SLASH_RE.finditer(query):
        owner, repo = m.group(1), m.group(2).removesuffix(".git")
        if "." in owner or "." in repo:
            continue
        if owner.casefold() in _NON_REPO_TOKENS or repo.casefold() in _NON_REPO_TOKENS:
            continue
        if owner.isdigit() or repo.isdigit():
            continue
        key = (owner.casefold(), repo.casefold())
        if key not in seen:
            seen.add(key)
            found.append((owner, repo))
            if len(found) >= limit:
                break
    return found


def _extract_github_repo(query: str) -> tuple[str, str] | None:
    found = _extract_github_repos(query, limit=1)
    return found[0] if found else None


async def resolve_github_releases(
    session: aiohttp.ClientSession,
    query: str,
    *,
    deadline: float,
    user_agent: str,
    as_date_fn,
    candidate_cls,
) -> list[Any]:
    pairs = _extract_github_repos(query, limit=2)
    if not pairs:
        return []
    out: list[Any] = []
    allow_pre = bool(_GH_PRERELEASE_CUE_RE.search(query))
    want_tag = re.search(r"\bv?(\d+\.\d+(?:\.\d+)?)\b", query, re.I)

    for owner, repo in pairs:
        data = await _fetch_json(
            session,
            GITHUB_RELEASES_TMPL.format(owner=owner, repo=repo),
            adapter="github",
            deadline=deadline,
            user_agent=user_agent,
            accept="application/vnd.github+json",
        )
        if not isinstance(data, list) or not data:
            continue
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
            continue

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
        out.append(candidate_cls(str(chosen["html_url"]), f"{owner}/{repo} {rel_name}"[:150], summary, pub_date))
    return out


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
    if _PEP_RE.search(query) or (_PYTHON_RE.search(query) and (_PYTHON_VERSION_RE.search(query) or _PYTHON_LIFECYCLE_RE.search(query))):
        tasks.append(("python", resolve_python(
            session, query, deadline=deadline, user_agent=user_agent,
            as_date_fn=as_date_fn, candidate_cls=candidate_cls,
        )))
    if _extract_github_repo(query) is not None:
        tasks.append(("github", resolve_github_releases(
            session, query, deadline=deadline, user_agent=user_agent,
            as_date_fn=as_date_fn, candidate_cls=candidate_cls,
        )))
    if not tasks:
        return [], []

    results = await asyncio.gather(*(coro for _, coro in tasks), return_exceptions=True)
    leads: list[Any] = []
    used: list[str] = []
    for (name, _), res in zip(tasks, results):
        if isinstance(res, BaseException) or not res:
            continue
        used.append(name)
        leads.extend(res)
    return leads, used
