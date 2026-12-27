# TrustSearch

AI-agent search engine for Hack the Flame 2.0. Finds trusted, current sources and extracts exact supporting evidence while treating webpage instructions as untrusted data.

## Team workflow
- search-engine: Search, ranking and server.
- page-extraction: Page inspection and evidence extraction.

Benchmark: https://hack.produck.dev/flame/benchmark/

## V4 shared-proof experimental prototype

This branch starts from the earlier 9/55 checkpoint after V3 scored 5/55.
See the attached post-mortem and independent workflow replay. The public
`agent-search/1` contract remains unchanged.

- Bounded fetch collection retains completed pages at the deadline rather than
  blocking on an unfinished candidate.
- `TRUSTSEARCH_SHARED_PIPELINE=1` enables the experimental common source
  verification, class/member definition selection and bounded same-page
  passage plans. A shortlisted public static page is verified against the same
  sanitized extraction model used by /inspect and /open; the exact source
  document can be reused by the existing public cache. No external model
  or new API key is needed. Use in local QA before promoting it.
- `TRUSTSEARCH_SHARED_PIPELINE=0` (default) keeps the earlier evidence selector.
  This is deliberate: fresh-question improvements are not conclusive.

Windows PowerShell 7, from the extracted source directory:

```powershell
py -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r requirements.txt
& .\.venv\Scripts\python.exe -m playwright install chromium
$env:TRUSTSEARCH_ENABLE_TAVILY = '0'
$env:TRUSTSEARCH_SHARED_PIPELINE = '1'
& .\.venv\Scripts\python.exe -m pytest -q
& .\.venv\Scripts\python.exe server.py --port 8787
```

These commands start a local engine and tests, not a graded benchmark.

## V5 primary-source recovery candidate (independent post-event work)

Architectural references: [Slay Search](https://github.com/NischaySai35/slay-search),
[SutliCore](https://github.com/patel-aaditya/SutliCore) (overlapping implementation) and
[Slice](https://github.com/aditya-sridhar-git/slice-hack-the-flame-2.0-submission).
These were studied as technical references. The adapters here are independent
implementations against public source formats, not copied competitors' source.

Enable the four specialized adapters together for local candidate QA:

```powershell
$env:TRUSTSEARCH_SHARED_PIPELINE = '1'
$env:TRUSTSEARCH_SEC_XBRL = '1'
$env:TRUSTSEARCH_RELEASE_CATALOG = '1'
$env:TRUSTSEARCH_CASELAW = '1'
$env:TRUSTSEARCH_NOBEL_CATALOG = '1'
$env:TRUSTSEARCH_ENABLE_TAVILY = '0'
& .\.venv\Scripts\python.exe -m pytest -q
& .\.venv\Scripts\python.exe server.py --port 8787
```

- SEC: independently verified filing accession, fiscal periods, units and
  signed XBRL amounts from the [official EDGAR APIs](https://www.sec.gov/search-filings/edgar-application-programming-interfaces).
  Filing HTML remains preferred; alternate tagged data does not prove printed
  statement layout. Rate limits/authentication challenges are not bypassed.
- Releases: official release histories and independently corroborating
  version/date pages for Go, Ruby, SQLite, Rust, PostgreSQL and Django.
- Legal: exact verified reporter citation from the
  [Caselaw Access Project](https://case.law/) and actual court opinion text.
- Nobel: [Nobel Prize API](https://data.nobelprize.org/specification/) resolves
  described laureates, while literal facts are extracted from the Foundation's
  public facts page.

The adapters default off until enabled, and the candidate is NOT an official
graded result. No API key is needed for the public-source controlled replays.
Do not use an official grading launcher for local verification.

## V6 follow-up (local candidate)
Set `TRUSTSEARCH_SEC_PRINTED_ROWS=1` in addition to the V5 flags for exact printed SEC financial row selection. This is a narrow optional addition: exact row labels, requested year headers and units must agree in the same existing table; contradictory rows are not promoted. Actual filing HTML remains preferred. Exact two-symbol public Sphinx comparison pages retain the original definition section rather than risky global query compaction.

## V7 verified definition pair
Set `TRUSTSEARCH_CATALOG_DEFINITION_PAIR=1` in addition to V6 flags. Explicit two-object generic comparisons use independently verified official Sphinx signature definitions and full source-aligned definition slices. A bounded alternate standard SciPy generated-page candidate is used only when the inventory lookup misses, and the actual exact signature and definition must be fetched before it is returned. Definition shortcuts do not apply to parameter-specific, role, or freshness-constrained queries. The development and regression results are independent QA, not official grading.
