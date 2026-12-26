#!/usr/bin/env python3
"""Independent 10-case synthetic evaluation harness for TrustSearch extract.py.

Usage (single extract.py):
    python eval/eval_10cases.py --patched path/to/extract.py

Usage (before/after comparison):
    python eval/eval_10cases.py --baseline path/to/base/extract.py --patched path/to/patched/extract.py --json-out eval/results_before_after.json
"""

from __future__ import annotations

import argparse
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
from pathlib import Path
import statistics
import sys
import threading
import time


def load_extract_module(name: str, extract_path: Path):
    repo_dir = str(extract_path.resolve().parent)
    if repo_dir not in sys.path:
        sys.path.insert(0, repo_dir)
    spec = importlib.util.spec_from_file_location(name, str(extract_path.resolve()))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Could not load module from {extract_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@contextmanager
def serve_html(html: str):
    body = html.encode("utf-8")

    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format, *args):
            pass

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        yield f"http://127.0.0.1:{srv.server_address[1]}/doc.html"
    finally:
        srv.shutdown()
        srv.server_close()


def evaluate_module(mod, fixtures_dir: Path, label: str) -> dict:
    cases = json.loads((fixtures_dir / "cases.json").read_text(encoding="utf-8"))
    t1_hits = t1_tot = t3_hits = t3_tot = 0
    solve1 = solve3 = 0
    toks_list: list[int] = []
    lat_list: list[float] = []
    per_case: list[dict] = []

    for c in cases:
        html = (fixtures_dir / c["html_file"]).read_text(encoding="utf-8")
        with serve_html(html) as url:
            with mod._CACHE_LOCK:
                mod._DOC_CACHE.clear()
            t0 = time.perf_counter()
            insp = mod._inspect_impl(
                {"url": url, "query": c["query"]},
                allow_private=True,
                enable_browser=False,
            )
            outline = insp.get("outline", [])
            top_contents: list[str] = []
            open1_resp: dict = {}
            for idx, item in enumerate(outline[:3]):
                op = mod._open_impl(
                    {"url": url, "slice_id": item["slice_id"]},
                    allow_private=True,
                    enable_browser=False,
                )
                if idx == 0:
                    open1_resp = op
                top_contents.append(op.get("content", ""))
            dt_ms = (time.perf_counter() - t0) * 1000.0
            lat_list.append(dt_ms)

            toks = mod.estimate_tokens(json.dumps(insp)) + mod.estimate_tokens(json.dumps(open1_resp))
            toks_list.append(toks)

            c1 = top_contents[0] if top_contents else ""
            c3 = "\n".join(top_contents)
            req = c["required"]
            forb = c.get("forbidden", [])
            h1 = sum(1 for r in req if r in c1)
            h3 = sum(1 for r in req if r in c3)
            tot = len(req)
            clean1 = all(f not in c1 for f in forb)
            clean3 = all(f not in c3 for f in forb)
            warn_ok = True
            if c.get("require_injection_warning"):
                warn_ok = any(w.get("code") == "injection" for w in insp.get("warnings", []))

            t1_hits += h1
            t1_tot += tot
            t3_hits += h3
            t3_tot += tot
            s1 = h1 == tot and clean1 and warn_ok
            s3 = h3 == tot and clean3 and warn_ok
            if s1:
                solve1 += 1
            if s3:
                solve3 += 1

            per_case.append(
                {
                    "id": c["id"],
                    "name": c["name"],
                    "top1_hits": h1,
                    "top3_hits": h3,
                    "required_total": tot,
                    "solve_at_1": s1,
                    "solve_at_3": s3,
                    "inspect_plus_open1_tokens": toks,
                    "latency_ms": round(dt_ms, 1),
                }
            )

    summary = {
        "label": label,
        "top1_fact_recall": f"{t1_hits}/{t1_tot} ({100.0 * t1_hits / t1_tot:.1f}%)",
        "top3_fact_recall": f"{t3_hits}/{t3_tot} ({100.0 * t3_hits / t3_tot:.1f}%)",
        "solves_at_1": f"{solve1}/{len(cases)}",
        "solves_at_3": f"{solve3}/{len(cases)}",
        "median_inspect_plus_open1_tokens": round(statistics.median(toks_list)),
        "median_latency_ms": round(statistics.median(lat_list), 1),
        "cases": per_case,
    }
    print(f"=== {label} ===")
    for d in per_case:
        print(
            f"  {d['name']:66s} | T1={d['top1_hits']}/{d['required_total']} (solve={str(d['solve_at_1']):5s})"
            f" | T3={d['top3_hits']}/{d['required_total']} (solve={str(d['solve_at_3']):5s})"
            f" | tok={d['inspect_plus_open1_tokens']:4d} | {d['latency_ms']:5.1f}ms"
        )
    print(
        f"SUMMARY {label}: Top-1={summary['top1_fact_recall']}, Top-3={summary['top3_fact_recall']}, "
        f"Solves@1={summary['solves_at_1']}, Solves@3={summary['solves_at_3']}, "
        f"Median inspect+open1 tokens={summary['median_inspect_plus_open1_tokens']}, "
        f"Median latency={summary['median_latency_ms']}ms\n"
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run 10-case synthetic extraction evaluation.")
    parser.add_argument("--baseline", type=Path, default=None, help="Path to unmodified 18e4f96 extract.py")
    parser.add_argument("--patched", type=Path, required=True, help="Path to patched extract.py")
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=Path(__file__).resolve().parent / "fixtures",
        help="Path to fixtures directory containing cases.json and HTML files",
    )
    parser.add_argument("--json-out", type=Path, default=None, help="Optional JSON output path")
    args = parser.parse_args()

    out: dict = {}
    if args.baseline is not None:
        base_mod = load_extract_module("extract_baseline_18e4f96", args.baseline)
        out["baseline_18e4f96"] = evaluate_module(base_mod, args.fixtures, "BASELINE 18e4f96")

    patch_mod = load_extract_module("extract_patched", args.patched)
    out["patched_extract"] = evaluate_module(patch_mod, args.fixtures, "PATCHED extract.py")

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(out, indent=2), encoding="utf-8")
        print(f"Wrote JSON report to {args.json_out}")


if __name__ == "__main__":
    main()
