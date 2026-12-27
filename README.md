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
