"""Targeted offline tests for search-recovery: bounded executor, cooldowns, diagnostics, ranking, downloads."""

from __future__ import annotations

import asyncio
import io
import json
import ssl
import threading
import time
from collections import OrderedDict
from datetime import date, timedelta
from types import SimpleNamespace

import aiohttp
import httpx
import pytest
from ddgs.exceptions import DDGSException, RatelimitException, TimeoutException
from yarl import URL

import diagnostics
import extract
import search
import server


@pytest.fixture(autouse=True)
def clean_search_state():
    search._reset_search_state(max_workers=4, max_queued=4)
    yield
    search._reset_search_state(max_workers=4, max_queued=4)


def _make_pdf_bytes(text: str) -> bytes:
    """Build a minimal valid single-page PDF containing readable text (no external binary)."""
    escaped = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = f"BT /F1 12 Tf 72 720 Td ({escaped}) Tj ET".encode("latin-1")
    objs = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /Resources << /Font << /F1 4 0 R >> >> /MediaBox [0 0 612 792] /Contents 5 0 R >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        f"5 0 obj << /Length {len(stream)} >> stream\n".encode("ascii") + stream + b"\nendstream endobj\n",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objs:
        offsets.append(len(out))
        out.extend(obj)
    xref_pos = len(out)
    out.extend(f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    out.extend(
        f"trailer << /Size {len(objs) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(out)


def test_bounded_executor_holds_slot_until_exit_and_protects_inspect(monkeypatch):
    """A slow provider holds its executor slot until exit, rejects overflow, and does not starve /inspect."""
    search._reset_search_state(max_workers=1, max_queued=1)
    release = threading.Event()
    started = threading.Event()

    def slow_provider(query: str):
        started.set()
        release.wait(timeout=5.0)
        return [{"url": "https://example.org/a", "title": query}]

    monkeypatch.setattr(search, "web_search", slow_provider)

    url = "https://fast.example/doc"
    doc = extract.ParsedDocument(
        url,
        "Fast Guide",
        None,
        [extract.SliceData("intro", "section", "Intro", "Widget latency is 12 ms.", 6)],
        [],
    )
    monkeypatch.setattr(extract, "_DOC_CACHE", OrderedDict())
    monkeypatch.setattr(extract, "_load_document", lambda *args, **kwargs: doc)

    async def scenario():
        # Call 1 starts and times out while the synchronous worker is still blocked.
        with pytest.raises(search.SearchError) as exc1:
            await search._SEARCH_POOL.run(
                slow_provider, "slow one", deadline=time.monotonic() + 0.12
            )
        assert exc1.value.reason == "timeout"
        assert started.is_set()
        # Capacity is NOT prematurely released while worker is still running.
        assert search._SEARCH_POOL.snapshot() == (1, 0)

        # Call 2 occupies the single queue slot and times out cleanly without starting.
        t_q = asyncio.create_task(
            search._SEARCH_POOL.run(slow_provider, "queued", deadline=time.monotonic() + 0.12)
        )
        await asyncio.sleep(0.02)
        assert search._SEARCH_POOL.snapshot() == (1, 1)

        # Call 3 immediately fails fast with overloaded while (active=1, queued=1).
        with pytest.raises(search.SearchError) as exc3:
            await search._SEARCH_POOL.run(
                slow_provider, "overflow", deadline=time.monotonic() + 1.0
            )
        assert exc3.value.reason == "overloaded"

        with pytest.raises(search.SearchError) as exc2:
            await t_q
        assert exc2.value.reason == "timeout"

        # /inspect remains fast and unstarved even while the dedicated search worker is still blocked!
        t0 = time.perf_counter()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=server.app), base_url="http://127.0.0.1:8787"
        ) as client:
            resp = await client.post(
                "/inspect",
                json={"contract": "agent-search/1", "url": url, "query": "widget latency"},
            )
        insp_ms = (time.perf_counter() - t0) * 1000.0
        assert resp.status_code == 200
        assert resp.json()["outline"][0]["slice_id"] == "intro"
        assert insp_ms < 1000.0

        # Release blocked worker and confirm capacity returns to (0, 0).
        release.set()
        for _ in range(50):
            if search._SEARCH_POOL.snapshot() == (0, 0):
                break
            await asyncio.sleep(0.02)
        assert search._SEARCH_POOL.snapshot() == (0, 0)

    asyncio.run(scenario())


def test_cooldown_skips_failed_provider_but_not_clean_empty(monkeypatch):
    """Rate limits and transient errors cool down only the failing batch; clean [] never cools down."""
    calls: list[str] = []

    def rate_limited_first(query, max_results, backend):
        calls.append(backend)
        if backend == search.PROVIDER_BATCHES[0]:
            raise RatelimitException("429 Too Many Requests")
        return [{"url": "https://docs.example/guide", "title": "Cedar quota guide"}]

    monkeypatch.setattr(search, "DDGS", lambda timeout: SimpleNamespace(text=rate_limited_first))
    rows1 = search.public_rows("Cedar quota guide", 10)
    assert rows1[0]["url"] == "https://docs.example/guide"
    assert calls == [search.PROVIDER_BATCHES[0], search.PROVIDER_BATCHES[1]]

    # On the next window, batch 0 must be skipped due to active cooldown.
    calls.clear()
    rows2 = search.public_rows("Cedar quota guide", 11)
    assert rows2[0]["url"] == "https://docs.example/guide"
    assert calls == [search.PROVIDER_BATCHES[1]]

    # Clean zero-result search MUST NOT set a cooldown.
    search._reset_search_state()
    empty_calls: list[str] = []

    def clean_empty(query, max_results, backend):
        empty_calls.append(backend)
        return []

    monkeypatch.setattr(search, "DDGS", lambda timeout: SimpleNamespace(text=clean_empty))
    assert search.public_rows("Nonexistent topic xyz", 20) == []
    assert empty_calls == list(search.PROVIDER_BATCHES)
    for batch in search.PROVIDER_BATCHES:
        assert search._cooldown_reason(batch) is None

    # ddgs 9.x raises DDGSException("No results found.") on clean zero results — must NOT cool down.
    def ddgs_no_results(query, max_results, backend):
        raise DDGSException("No results found.")

    monkeypatch.setattr(search, "DDGS", lambda timeout: SimpleNamespace(text=ddgs_no_results))
    assert search.public_rows("Another nonexistent topic", 21) == []
    for batch in search.PROVIDER_BATCHES:
        assert search._cooldown_reason(batch) is None

    # A single transient timeout does NOT black out a provider; 2 consecutive transient errors do.
    def timeout_once(query, max_results, backend):
        raise TimeoutException("timed out")

    monkeypatch.setattr(search, "DDGS", lambda timeout: SimpleNamespace(text=timeout_once))
    with pytest.raises(search.SearchError):
        search.public_rows("Transient blip 1", 22)
    for batch in search.PROVIDER_BATCHES:
        assert search._cooldown_reason(batch) is None
    with pytest.raises(search.SearchError):
        search.public_rows("Transient blip 2", 23)
    for batch in search.PROVIDER_BATCHES:
        assert search._cooldown_reason(batch) == "timeout"


def test_all_providers_error_raises_typed_reason(monkeypatch):
    """Timeout and rate-limit errors surface distinct SearchError.reason values."""
    def timeout_all(query, max_results, backend):
        raise TimeoutException("request timed out")

    monkeypatch.setattr(search, "DDGS", lambda timeout: SimpleNamespace(text=timeout_all))
    with pytest.raises(search.SearchError) as exc_t:
        search.public_rows("Maple release notes", 30)
    assert exc_t.value.code == "blocked"
    assert exc_t.value.reason == "timeout"
    assert "timed out" in str(exc_t.value).lower()

    search._reset_search_state()

    def rate_all(query, max_results, backend):
        raise RatelimitException("rate limit exceeded")

    monkeypatch.setattr(search, "DDGS", lambda timeout: SimpleNamespace(text=rate_all))
    with pytest.raises(search.SearchError) as exc_r:
        search.public_rows("Maple release notes", 31)
    assert exc_r.value.code == "blocked"
    assert exc_r.value.reason == "rate_limited"


def test_partial_results_kept_and_single_relaxed_fallback(monkeypatch):
    """Weak initial discovery runs at most one compact fallback; partial successes are preserved."""
    seen: list[str] = []

    def provider(query: str):
        seen.append(query)
        if "law.example.edu" in query or "section 9.2.2" in query:
            raise search.SearchError("blocked", "Public search providers timed out.", reason="timeout")
        return [
            {"url": "https://law.example.edu/spec", "title": "RFC 9110 Idempotent Methods"},
            {"url": "https://notes.example/http", "title": "HTTP Semantics Idempotent Methods"},
        ]

    monkeypatch.setattr(search, "web_search", provider)
    leads = asyncio.run(
        search.discover_public(
            "RFC 9110 HTTP Semantics section 9.2.2 Idempotent Methods",
            "",
            deadline=time.monotonic() + 8.0,
        )
    )
    assert len(seen) == 2
    assert "section 9.2.2" not in seen[1].lower()
    assert len(leads) == 2

    # When insufficient time remains, NO fallback query is issued.
    seen.clear()
    monkeypatch.setattr(
        search,
        "web_search",
        lambda q: (seen.append(q), [{"url": "https://one.example/a", "title": "Single"}])[1],
    )
    leads_short = asyncio.run(
        search.discover_public(
            "Example spec section 4.1 guide example.org",
            "",
            deadline=time.monotonic() + 0.8,
        )
    )
    assert len(seen) == 1
    assert len(leads_short) == 1


def test_diagnostics_distinguishes_timeout_transport_denied_ratelimit_and_empty(monkeypatch, tmp_path):
    run = "b" * 32
    monkeypatch.setenv("TRUSTSEARCH_TRACE", run)
    monkeypatch.setattr(diagnostics.tempfile, "gettempdir", lambda: str(tmp_path))

    traced = server.FastAPI()
    traced.router.route_class = diagnostics.TraceRoute
    traced.post("/find")(server.find_sources)

    modes = [
        ("timeout", search.SearchError("blocked", "Public search providers timed out.", reason="timeout")),
        ("transport_error", search.SearchError("blocked", "Public search providers encountered a transport failure.", reason="transport_error")),
        ("access_denied", search.SearchError("blocked", "Access denied (HTTP 403).", reason="access_denied")),
        ("rate_limited", search.SearchError("blocked", "Public search providers are rate-limited.", reason="rate_limited")),
        ("empty", []),
    ]

    async def exercise():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=traced), base_url="http://127.0.0.1:8787") as client:
            for name, outcome in modes:
                async def fake_find(req, _outcome=outcome):
                    if isinstance(_outcome, Exception):
                        raise _outcome
                    diagnostics.search_outcome(reason="empty")
                    return {"results": []}

                monkeypatch.setattr(server, "find", fake_find)
                resp = await client.post(
                    "/find",
                    json={"contract": "agent-search/1", "query": f"secret-query-{name}", "role": None, "freshness": None},
                )
                assert resp.status_code == 200

    asyncio.run(exercise())
    raw = (tmp_path / f"trustsearch-{run}.jsonl").read_text(encoding="utf-8")
    assert "secret-query-" not in raw
    records = [json.loads(line) for line in raw.splitlines()]
    assert [r["reason"] for r in records] == ["timeout", "transport_error", "access_denied", "rate_limited", "empty"]
    assert [r["outcome"] for r in records] == ["error", "error", "error", "error", "empty"]
    assert records[0]["error"] == "timeout"
    assert records[4]["error"] is None


def test_ranking_prefers_primary_and_demotes_link_hub():
    today = date(2026, 12, 26)
    query = "Example Corp 2024 Form 10-K go.dev"
    topic = search.Topic(query)

    hub = search.Candidate("https://www.microsoft.com/investor/reports/ar24/download-center/", "Annual Report Downloads")
    hub_page = search.Page("Annual Report Downloads", [search.Passage("Download PDF reports.", "")], None, False)

    exact = search.Candidate("https://go.dev/doc/devel/release", "Release History")
    exact_page = search.Page(
        "Release History",
        [search.Passage("go.dev release history for 2024 covers Example Corp 10-K schema.", "Releases")],
        None,
        False,
    )

    sub = search.Candidate("https://pkg.go.dev/internal/history", "history")
    sub_page = search.Page(
        "history",
        [search.Passage("Internal package listing for 2024 Example Corp 10-K.", "History")],
        today,
        False,
    )

    assert search.priority(exact, topic, set(), query) > search.priority(sub, topic, set(), query)
    assert search.priority(exact, topic, set(), query) > search.priority(hub, topic, set(), query)

    r_exact = search.rank(exact, exact_page, topic, set(), today, None, query=query)
    r_sub = search.rank(sub, sub_page, topic, set(), today, None, query=query)
    assert r_exact is not None and r_sub is not None
    assert r_exact[0] > r_sub[0]


def test_page_date_ignores_future_effective_eol_and_table_dates():
    from bs4 import BeautifulSoup

    html_eff = """
    <html><body>
      <p>Effective date: <time datetime="2028-06-01">June 1, 2028</time></p>
      <table><tr><td>19.0</td><td><time datetime="2031-11-19">Nov 19, 2031</time></td></tr></table>
      <p>This document has no publication timestamp.</p>
    </body></html>
    """
    assert search.page_date(BeautifulSoup(html_eff, "lxml")) is None

    html_pub = """
    <html><body>
      <p>Final release: <time datetime="2031-11-19">November 19, 2031</time></p>
      <p>Last updated: 2026-05-12</p>
    </body></html>
    """
    assert search.page_date(BeautifulSoup(html_pub, "lxml")) == date(2026, 5, 12)


def test_download_bounded_html_preview_complete_pdf_and_strict_403():
    class FakeResp:
        def __init__(self, status, content_type, chunks, charset="utf-8", headers=None):
            self.status = status
            self.content_type = content_type
            self._chunks = chunks
            self.charset = charset
            self.headers = headers or {}
            self.content = self

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            pass

        def raise_for_status(self):
            if self.status >= 400:
                raise aiohttp.ClientResponseError(
                    request_info=None, history=(), status=self.status, message="err"
                )

        async def iter_chunked(self, size):
            for ch in self._chunks:
                yield ch

    class FakeSession:
        def __init__(self, resp):
            self.resp = resp
            self.calls = []

        def get(self, url, *, headers, allow_redirects):
            assert not allow_redirects
            self.calls.append((str(url), dict(headers)))
            return self.resp

    async def scenario():
        # 1. Oversized HTML (>2 MB) returns a bounded, trimmed preview with truncated=True.
        big_chunk = b"<p>Alpha revenue 42 million.</p>\n" * 80_000  # ~2.64 MB
        s_html = FakeSession(FakeResp(200, "text/html", [big_chunk]))
        final_url, body, truncated = await search._download_ex(s_html, "https://filing.example/big.html")
        assert final_url == "https://filing.example/big.html"
        assert truncated is True
        assert len(body.encode("utf-8")) <= search.MAX_HTML_PREVIEW_BYTES
        assert body.rstrip().endswith("</p>")

        # 2. Complete PDF download extracts escaped text cleanly (no HTML injection).
        pdf = _make_pdf_bytes("Cobalt quota is 55 tons <script>bad()</script>")
        s_pdf = FakeSession(FakeResp(200, "application/pdf", [pdf]))
        _, pdf_html, pdf_trunc = await search._download_ex(s_pdf, "https://filing.example/report.pdf")
        assert pdf_trunc is False
        assert "Cobalt quota is 55 tons" in pdf_html
        assert "<script>" not in pdf_html and "&lt;script&gt;" in pdf_html

        # 3. Oversized PDF (>8 MB) fails without claiming verification.
        s_big_pdf = FakeSession(FakeResp(200, "application/pdf", [b"%PDF" + b"0" * (search.MAX_PDF_BYTES + 10)]))
        with pytest.raises(ValueError, match="PDF exceeds download limit"):
            await search._download_ex(s_big_pdf, "https://filing.example/huge.pdf")

        # 4. Explicit HTTP 403 fails once immediately with NO retry, client rotation, or spoofing.
        s_403 = FakeSession(FakeResp(403, "text/html", [b"Forbidden"]))
        with pytest.raises(search._AccessDeniedError) as exc_403:
            await search._download_ex(s_403, "https://filing.example/denied.html")
        assert exc_403.value.status == 403
        assert len(s_403.calls) == 1
        assert "Mozilla" not in s_403.calls[0][1]["User-Agent"]

    asyncio.run(scenario())


def test_configurable_contact_user_agent_and_verified_tls(monkeypatch):
    monkeypatch.delenv("TRUSTSEARCH_USER_AGENT", raising=False)
    monkeypatch.setenv("TRUSTSEARCH_CONTACT", "qa-bot@example.org\r\nX-Injected: bad")
    ua = search._search_user_agent()
    assert "\r" not in ua and "\n" not in ua
    assert ua == "TrustSearch/1.0 (qa-bot@example.org X-Injected: bad)"

    ctx = search._ssl_context()
    assert ctx.check_hostname is True
    assert ctx.verify_mode == ssl.CERT_REQUIRED
