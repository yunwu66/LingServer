"""Lightweight, credential-free diagnostics and latency telemetry for LingBili v2."""
from __future__ import annotations

import math
import threading
import time
from collections import deque
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Any


@dataclass
class CallMetrics:
    tool: str
    started_at: float = field(default_factory=time.perf_counter)
    ts: int = field(default_factory=lambda: int(time.time()))
    api_requests: int = 0
    cache_hits: int = 0
    cache_misses: int = 0
    retries: int = 0
    timed_out: bool = False
    cancelled: bool = False
    response_bytes: int = 0
    image_count: int = 0
    image_bytes: int = 0
    concurrency_at_start: int = 0
    ok: bool = True
    error_type: str = ""
    error_brief: str = ""

    def note_api(self, count: int = 1) -> None:
        self.api_requests += max(0, int(count))

    def note_cache_hit(self) -> None:
        self.cache_hits += 1

    def note_cache_miss(self) -> None:
        self.cache_misses += 1

    def note_retry(self) -> None:
        self.retries += 1

    def note_timeout(self) -> None:
        self.timed_out = True

    def note_images(self, images: list[bytes]) -> None:
        self.image_count += len(images)
        self.image_bytes += sum(len(b) for b in images)


_CURRENT_METRICS: ContextVar[CallMetrics | None] = ContextVar("lingbili_call_metrics", default=None)


def current_metrics() -> CallMetrics | None:
    return _CURRENT_METRICS.get()


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 1)
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(sorted_vals[int(k)], 1)
    val = sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f)
    return round(val, 1)


def _sanitize_brief(text: str, max_len: int = 140) -> str:
    # Strip anything resembling cookies/tokens/bearer strings before storing
    clean = " ".join(str(text or "").split())
    lower = clean.lower()
    for secret_word in ("sessdata", "bili_jct", "bearer ", "cookie", "ac_time_value", "access_token", "refresh_token"):
        if secret_word in lower:
            return "[redacted_sensitive_error]"
    return clean[:max_len]


class BiliDiagnostics:
    """In-memory ring buffer (last 50 calls) + per-tool P50/P95 and auth/cancel counters."""

    def __init__(self, max_recent: int = 50, max_samples_per_tool: int = 200):
        self.started_at = time.time()
        self._lock = threading.Lock()
        self._recent: deque[dict[str, Any]] = deque(maxlen=max(10, int(max_recent)))
        self._tool_latencies: dict[str, deque[float]] = {}
        self._tool_stats: dict[str, dict[str, Any]] = {}
        self._max_samples = max(50, int(max_samples_per_tool))

        self._in_flight = 0
        self._peak_concurrency = 0
        self._total_calls = 0
        self._total_errors = 0
        self._total_timeouts = 0
        self._total_cancellations = 0
        self._total_cache_hits = 0
        self._total_cache_misses = 0
        self._total_api_requests = 0

        self._oauth_failures_total = 0
        self._oauth_failures: deque[dict[str, Any]] = deque(maxlen=20)
        self._scope_mismatches_total = 0
        self._scope_mismatches: deque[dict[str, Any]] = deque(maxlen=20)
        self._http_cancellations_total = 0

    def start_call(self, tool: str) -> tuple[CallMetrics, Any]:
        with self._lock:
            self._in_flight += 1
            if self._in_flight > self._peak_concurrency:
                self._peak_concurrency = self._in_flight
            in_flight_now = self._in_flight
        m = CallMetrics(tool=tool, concurrency_at_start=in_flight_now)
        token = _CURRENT_METRICS.set(m)
        return m, token

    def finish_call(
        self,
        m: CallMetrics,
        token: Any,
        *,
        response_bytes: int = 0,
        ok: bool = True,
        error: BaseException | None = None,
        cancelled: bool = False,
    ) -> None:
        try:
            _CURRENT_METRICS.reset(token)
        except Exception:
            pass
        duration_ms = round((time.perf_counter() - m.started_at) * 1000.0, 1)
        m.response_bytes = max(0, int(response_bytes))
        m.ok = bool(ok) and not cancelled and error is None
        m.cancelled = bool(cancelled)
        if error is not None:
            m.error_type = type(error).__name__
            m.error_brief = _sanitize_brief(str(error))
            if isinstance(error, TimeoutError) or "timeout" in m.error_type.lower():
                m.timed_out = True

        cache_total = m.cache_hits + m.cache_misses
        rec = {
            "ts": m.ts,
            "tool": m.tool,
            "ok": m.ok,
            "duration_ms": duration_ms,
            "api_requests": m.api_requests,
            "cache_hits": m.cache_hits,
            "cache_misses": m.cache_misses,
            "cache_hit_rate": round(m.cache_hits / cache_total, 3) if cache_total else None,
            "response_bytes": m.response_bytes,
            "image_count": m.image_count,
            "image_bytes": m.image_bytes,
            "concurrency": m.concurrency_at_start,
            "retries": m.retries,
            "timed_out": m.timed_out,
            "cancelled": m.cancelled,
        }
        if m.error_type:
            rec["error_type"] = m.error_type
            rec["error"] = m.error_brief

        with self._lock:
            self._in_flight = max(0, self._in_flight - 1)
            self._total_calls += 1
            if not m.ok:
                self._total_errors += 1
            if m.timed_out:
                self._total_timeouts += 1
            if m.cancelled:
                self._total_cancellations += 1
            self._total_cache_hits += m.cache_hits
            self._total_cache_misses += m.cache_misses
            self._total_api_requests += m.api_requests
            self._recent.append(rec)

            lat_q = self._tool_latencies.setdefault(m.tool, deque(maxlen=self._max_samples))
            lat_q.append(duration_ms)

            st = self._tool_stats.setdefault(
                m.tool,
                {
                    "calls": 0,
                    "errors": 0,
                    "timeouts": 0,
                    "cancellations": 0,
                    "api_requests": 0,
                    "cache_hits": 0,
                    "cache_misses": 0,
                    "response_bytes_total": 0,
                    "image_bytes_total": 0,
                    "image_count_total": 0,
                },
            )
            st["calls"] += 1
            if not m.ok:
                st["errors"] += 1
            if m.timed_out:
                st["timeouts"] += 1
            if m.cancelled:
                st["cancellations"] += 1
            st["api_requests"] += m.api_requests
            st["cache_hits"] += m.cache_hits
            st["cache_misses"] += m.cache_misses
            st["response_bytes_total"] += m.response_bytes
            st["image_bytes_total"] += m.image_bytes
            st["image_count_total"] += m.image_count

    def record_oauth_failure(self, *, path: str, status: int, reason: str = "") -> None:
        with self._lock:
            self._oauth_failures_total += 1
            self._oauth_failures.append({
                "ts": int(time.time()),
                "path": str(path or "")[:80],
                "status": int(status),
                "reason": _sanitize_brief(reason, 80),
            })

    def record_scope_mismatch(self, *, tool: str, required_scope: str, client_id: str = "") -> None:
        # Store only truncated client_id prefix for non-sensitive debugging
        cid_hint = str(client_id or "")[:8]
        with self._lock:
            self._scope_mismatches_total += 1
            self._scope_mismatches.append({
                "ts": int(time.time()),
                "tool": str(tool or "")[:64],
                "required_scope": str(required_scope or "")[:40],
                "client_prefix": cid_hint,
            })

    def record_http_cancellation(self) -> None:
        with self._lock:
            self._http_cancellations_total += 1

    def snapshot(self, *, recent_limit: int = 20, tool_filter: str = "") -> dict[str, Any]:
        lim = max(1, min(int(recent_limit or 20), 50))
        flt = str(tool_filter or "").strip()
        with self._lock:
            total_cache = self._total_cache_hits + self._total_cache_misses
            by_tool: dict[str, Any] = {}
            for name, st in sorted(self._tool_stats.items()):
                if flt and name != flt:
                    continue
                samples = sorted(self._tool_latencies.get(name, ()))
                calls = max(1, st["calls"])
                ct = st["cache_hits"] + st["cache_misses"]
                by_tool[name] = {
                    "calls": st["calls"],
                    "errors": st["errors"],
                    "timeouts": st["timeouts"],
                    "cancellations": st["cancellations"],
                    "p50_ms": _percentile(samples, 50),
                    "p95_ms": _percentile(samples, 95),
                    "avg_ms": round(sum(samples) / len(samples), 1) if samples else 0.0,
                    "max_ms": round(samples[-1], 1) if samples else 0.0,
                    "avg_response_bytes": int(st["response_bytes_total"] / calls),
                    "total_image_count": st["image_count_total"],
                    "total_image_bytes": st["image_bytes_total"],
                    "api_requests": st["api_requests"],
                    "cache_hit_rate": round(st["cache_hits"] / ct, 3) if ct else None,
                }

            recent_list = list(self._recent)
            if flt:
                recent_list = [r for r in recent_list if r["tool"] == flt]
            recent_list = recent_list[-lim:]
            recent_list.reverse()  # newest first

            return {
                "uptime_sec": int(time.time() - self.started_at),
                "summary": {
                    "total_calls": self._total_calls,
                    "total_errors": self._total_errors,
                    "total_api_requests": self._total_api_requests,
                    "in_flight": self._in_flight,
                    "peak_concurrency": self._peak_concurrency,
                    "cache_hits": self._total_cache_hits,
                    "cache_misses": self._total_cache_misses,
                    "cache_hit_rate": round(self._total_cache_hits / total_cache, 3) if total_cache else None,
                    "timeouts": self._total_timeouts,
                    "client_cancellations": self._total_cancellations + self._http_cancellations_total,
                    "oauth_failures_total": self._oauth_failures_total,
                    "scope_mismatches_total": self._scope_mismatches_total,
                },
                "by_tool": by_tool,
                "recent_calls_count": len(recent_list),
                "recent_calls": recent_list,
                "recent_oauth_failures": list(self._oauth_failures)[-10:],
                "recent_scope_mismatches": list(self._scope_mismatches)[-10:],
            }
