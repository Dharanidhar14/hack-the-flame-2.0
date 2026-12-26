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


_ALLOWED_REASONS = frozenset({
    "ok",
    "empty",
    "timeout",
    "transport_error",
    "access_denied",
    "rate_limited",
    "quota_exceeded",
    "privacy_skip",
    "disabled",
    "overloaded",
    "blocked",
    "not_found",
    "unsupported",
    "internal",
    "other",
})


def retrieval(candidates, attempted, fetched):
    metrics = _current.get()
    if metrics is not None:
        metrics.update(candidates=candidates, attempted=attempted, fetched=fetched)


def search_outcome(
    *,
    reason: str,
    providers_attempted: int = 0,
    providers_succeeded: int = 0,
    providers_failed: int = 0,
    cooldown_skips: int = 0,
    partial: bool = False,
    fallback_used: bool = False,
    active_workers: int = 0,
    queued_workers: int = 0,
    official_hits: int = 0,
    official_sources: int = 0,
    tavily_attempted: int = 0,
    tavily_credits: int = 0,
    tavily_reason: str | None = None,
    rrf_used: bool = False,
    aspects_total: int = 0,
    aspects_uncovered: int = 0,
    followups_used: int = 0,
    diversified: bool = False,
):
    """Record strictly allowlisted search execution telemetry without raw queries or URLs."""
    metrics = _current.get()
    if metrics is None:
        return
    safe_reason = reason if reason in _ALLOWED_REASONS else "other"
    safe_tavily = tavily_reason if (tavily_reason in _ALLOWED_REASONS) else None
    metrics.update(
        reason=safe_reason,
        providers_attempted=int(max(0, providers_attempted)),
        providers_succeeded=int(max(0, providers_succeeded)),
        providers_failed=int(max(0, providers_failed)),
        cooldown_skips=int(max(0, cooldown_skips)),
        partial=bool(partial),
        fallback_used=bool(fallback_used),
        active_workers=int(max(0, active_workers)),
        queued_workers=int(max(0, queued_workers)),
        official_hits=int(max(0, official_hits)),
        official_sources=int(max(0, official_sources)),
        tavily_attempted=int(max(0, tavily_attempted)),
        tavily_credits=int(max(0, tavily_credits)),
        tavily_reason=safe_tavily,
        rrf_used=bool(rrf_used),
        aspects_total=int(max(0, aspects_total)),
        aspects_uncovered=int(max(0, aspects_uncovered)),
        followups_used=int(max(0, followups_used)),
        diversified=bool(diversified),
    )


def _infer_reason(code, message: str, count: int) -> str:
    lowered = message.lower()
    if "timed out" in lowered or code == "timeout":
        return "timeout"
    if "quota" in lowered:
        return "quota_exceeded"
    if "rate-limited" in lowered or "rate limit" in lowered:
        return "rate_limited"
    if "access denied" in lowered or "access to the requested page was denied" in lowered:
        return "access_denied"
    if "capacity" in lowered:
        return "overloaded"
    if "transport failure" in lowered or "could not fetch" in lowered:
        return "transport_error"
    if code in _ALLOWED_REASONS:
        return code
    return "ok" if count else "empty"


def _write(path, metrics, payload, body):
    from extract import estimate_tokens

    result = json.loads(body)
    error = result.get("error", {})
    code = error.get("code")
    message = error.get("message", "")
    if code not in {"unsupported", "blocked", "not_found", "internal", None}:
        code = "other"
    if "timed out" in message.lower():
        code = "timeout"
    hits = result.get("results", [])
    count = len(hits or result.get("outline", [])) or int(bool(result.get("content")))
    reason = metrics.get("reason")
    if reason not in _ALLOWED_REASONS or (code is not None and reason in {"ok", "empty"}):
        reason = _infer_reason(code, message, count)
    metrics.update(
        url=_tag(payload.get("url") or (payload.get("source") or {}).get("search_url")),
        query=_tag(payload.get("query")),
        opened=_tag(payload.get("slice_id")),
        results=[_tag(hit["url"]) for hit in hits],
        count=count,
        tokens=estimate_tokens(body.decode()),
        bytes=len(body),
        error=code,
        reason=reason,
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
