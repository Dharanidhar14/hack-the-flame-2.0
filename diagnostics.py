"""Opt-in, process-local correlation for TrustSearch. Only allowlisted fields leave memory."""

import hashlib
import json
import os
from contextvars import ContextVar
from pathlib import Path
import re
import secrets
import tempfile
import time

from fastapi.routing import APIRoute


_salt = secrets.token_bytes(32)
_current = ContextVar("request_metrics", default=None)


def _tag(value):
    if isinstance(value, str) and value:
        return hashlib.blake2s(value.encode("utf-8", "replace"), key=_salt, digest_size=10).hexdigest()
    return None


def selection(ranked, outline):
    metrics = _current.get()
    if metrics is None:
        return
    selected_ids = {item["slice_id"] for item in outline}
    metrics.update(
        extracted=len(ranked),
        matched=sum(bool(e.hits) for e in ranked),
        ranked=[_tag(e.item.slice_id) for e in ranked],
        selected=[_tag(e["slice_id"]) for e in outline],
        body_matches=[_tag(e.item.slice_id) for e in ranked if e.focus],
        selected_matches=sum(bool(e.hits) for e in ranked if e.item.slice_id in selected_ids),
    )


def retrieval(candidates, attempted, fetched):
    metrics = _current.get()
    if metrics is not None:
        metrics.update(candidates=candidates, attempted=attempted, fetched=fetched)


def _write(path, metrics, payload, body):
    from extract import estimate_tokens

    result = json.loads(body)
    error = result.get("error", {})
    code = error.get("code")
    if code not in {"unsupported", "blocked", "not_found", "internal", None}:
        code = "other"
    if "timed out" in error.get("message", "").lower():
        code = "timeout"
    hits = result.get("results", [])
    metrics.update(
        url=_tag(payload.get("url") or (payload.get("source") or {}).get("search_url")),
        query=_tag(payload.get("query")),
        opened=_tag(payload.get("slice_id")),
        results=[_tag(hit["url"]) for hit in hits],
        count=len(hits or result.get("outline", [])) or int(bool(result.get("content"))),
        tokens=estimate_tokens(body.decode()),
        bytes=len(body),
        error=code,
        warnings=[w["code"] for w in result.get("warnings", [])
                  if w["code"] in {"partial", "injection", "outdated", "login_required", "not_found"}],
    )
    metrics["outcome"] = "error" if code else "ok" if metrics["count"] else "empty"
    with path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps(metrics, separators=(",", ":")) + "\n")


class TraceRoute(APIRoute):
    def get_route_handler(self):
        handler = super().get_route_handler()
        run = os.environ.get("TRUSTSEARCH_TRACE", "")
        if not re.fullmatch("[a-f0-9]{32}", run):
            return handler
        path = Path(tempfile.gettempdir()) / f"trustsearch-{run}.jsonl"

        async def traced(request):
            started = time.perf_counter()
            metrics = {"endpoint": self.path}
            token = _current.set(metrics)
            response = None
            try:
                response = await handler(request)
                return response
            finally:
                _current.reset(token)
                metrics["ms"] = round((time.perf_counter() - started) * 1000, 2)
                try:
                    if response is None:
                        _write(path, metrics, {}, b'{"error":{"code":"internal"}}')
                    else:
                        _write(path, metrics, await request.json(), response.body)
                except (OSError, ValueError, TypeError, AttributeError, KeyError):
                    # A diagnostic failure must not alter the response or expose data.
                    pass

        return traced
