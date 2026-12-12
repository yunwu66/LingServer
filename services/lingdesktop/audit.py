"""SQLite audit log, call diagnostics, and real-time resource monitoring for LingDesktop."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil

from config import (
    BASE_DIR,
    MAX_CGROUP_MEM_RATIO,
    MAX_DESKTOP_PROCS,
    MAX_DESKTOP_RSS_MB,
    MIN_FREE_DISK_MB,
)
from security import redact_obj, redact_text


@dataclass
class CallMetric:
    tool: str
    client_id: str
    started_at: float
    duration_ms: float = 0.0
    ok: bool = True
    cancelled: bool = False
    error: str = ""
    response_bytes: int = 0


class DesktopAuditDiagnostics:
    def __init__(self, db_path: Path, max_recent: int = 50):
        self._db_path = db_path
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._recent: deque[CallMetric] = deque(maxlen=max_recent)
        self._oauth_failures: deque[dict[str, Any]] = deque(maxlen=30)
        self._total_calls = 0
        self._total_errors = 0
        self._total_cancelled = 0
        self._started_at = time.time()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=5.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    duration_ms REAL NOT NULL DEFAULT 0,
                    summary TEXT NOT NULL DEFAULT ''
                );
                CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts DESC);
                CREATE TABLE IF NOT EXISTS kv_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at REAL NOT NULL
                );
                """
            )
        try:
            os.chmod(self._db_path, 0o600)
        except OSError:
            pass

    def get_state(self, key: str, default: Any = None) -> Any:
        try:
            with self._connect() as conn:
                row = conn.execute("SELECT value FROM kv_state WHERE key = ?", (key,)).fetchone()
                return json.loads(row["value"]) if row else default
        except Exception:
            return default

    def set_state(self, key: str, value: Any) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO kv_state (key, value, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                (key, json.dumps(value, ensure_ascii=False), time.time()),
            )

    def record_audit(self, actor: str, action: str, ok: bool, summary: Any = "", duration_ms: float = 0.0) -> None:
        if isinstance(summary, (dict, list)):
            text = json.dumps(redact_obj(summary, max_str=300), ensure_ascii=False, separators=(",", ":"))
        else:
            text = redact_text(str(summary), max_chars=500)
        try:
            with self._lock, self._connect() as conn:
                conn.execute(
                    "INSERT INTO audit_events (ts, actor, action, ok, duration_ms, summary) VALUES (?, ?, ?, ?, ?, ?)",
                    (time.time(), actor[:80], action[:80], 1 if ok else 0, round(duration_ms, 2), text),
                )
                # Keep last 2000 events to bound disk usage
                conn.execute(
                    "DELETE FROM audit_events WHERE id NOT IN (SELECT id FROM audit_events ORDER BY id DESC LIMIT 2000)"
                )
        except Exception:
            pass

    def recent_audit(self, limit: int = 20) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 100))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, ts, actor, action, ok, duration_ms, summary FROM audit_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": r["id"],
                "ts": round(r["ts"], 3),
                "actor": r["actor"],
                "action": r["action"],
                "ok": bool(r["ok"]),
                "duration_ms": r["duration_ms"],
                "summary": r["summary"],
            }
            for r in rows
        ]

    def record_oauth_failure(self, *, path: str, status: int, reason: str, client_id: str = "") -> None:
        with self._lock:
            self._oauth_failures.append(
                {
                    "ts": round(time.time(), 3),
                    "path": path,
                    "status": status,
                    "reason": redact_text(reason, max_chars=160),
                    "client_id": client_id[:64],
                }
            )
        self.record_audit(client_id or "anonymous", f"oauth_reject:{status}", False, f"{path} {reason}")

    def start_call(self, tool: str, client_id: str = "") -> CallMetric:
        return CallMetric(tool=tool, client_id=client_id, started_at=time.monotonic())

    def finish_call(
        self,
        metric: CallMetric,
        *,
        ok: bool,
        response_bytes: int = 0,
        error: Exception | str | None = None,
        cancelled: bool = False,
        audit_summary: Any = "",
    ) -> None:
        metric.duration_ms = round((time.monotonic() - metric.started_at) * 1000.0, 2)
        metric.ok = ok
        metric.cancelled = cancelled
        metric.response_bytes = response_bytes
        if error is not None:
            metric.error = redact_text(f"{type(error).__name__}: {error}" if isinstance(error, Exception) else str(error), max_chars=240)
        with self._lock:
            self._recent.append(metric)
            self._total_calls += 1
            if not ok:
                self._total_errors += 1
            if cancelled:
                self._total_cancelled += 1
        self.record_audit(
            metric.client_id or "mcp",
            metric.tool,
            ok,
            metric.error or audit_summary or f"bytes={response_bytes}",
            metric.duration_ms,
        )

    def collect_resources(self, desktop_pids: list[int] | None = None) -> dict[str, Any]:
        # Cgroup v2 memory & CPU
        cg_mem_max = self._read_int("/sys/fs/cgroup/memory.max")
        cg_mem_cur = self._read_int("/sys/fs/cgroup/memory.current")
        cg_mem_ratio = round(cg_mem_cur / cg_mem_max, 4) if (cg_mem_max and cg_mem_cur) else None

        # Current service process RSS
        me = psutil.Process(os.getpid())
        service_rss_mb = round(me.memory_info().rss / (1024 * 1024), 2)

        # Desktop process tree RSS + count
        pid_set = set(desktop_pids or [])
        desktop_rss_bytes = 0
        desktop_proc_count = 0
        desktop_cpu = 0.0
        for proc in psutil.process_iter(["pid", "ppid", "name", "cmdline", "memory_info", "cpu_percent"]):
            try:
                pid = proc.info["pid"]
                cmd = " ".join(proc.info["cmdline"] or [])
                is_desktop = (
                    pid in pid_set
                    or proc.info["ppid"] in pid_set
                    or "/opt/lingdesktop/home" in cmd
                    or "/opt/lingdesktop/runtime" in cmd
                    or "/opt/lingdesktop/browsers" in cmd
                    or "Xvnc :10" in cmd
                )
                if is_desktop and pid != os.getpid():
                    desktop_proc_count += 1
                    mi = proc.info["memory_info"]
                    if mi:
                        desktop_rss_bytes += mi.rss
                    desktop_cpu += float(proc.info["cpu_percent"] or 0.0)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        desktop_rss_mb = round(desktop_rss_bytes / (1024 * 1024), 2)
        disk = psutil.disk_usage(str(BASE_DIR if BASE_DIR.exists() else "/"))
        net = psutil.net_io_counters()

        warnings: list[str] = []
        if cg_mem_ratio is not None and cg_mem_ratio >= MAX_CGROUP_MEM_RATIO:
            warnings.append(f"cgroup_memory_high:{cg_mem_ratio:.1%}")
        if desktop_rss_mb >= MAX_DESKTOP_RSS_MB:
            warnings.append(f"desktop_rss_high:{desktop_rss_mb}MB")
        if desktop_proc_count >= MAX_DESKTOP_PROCS:
            warnings.append(f"desktop_procs_high:{desktop_proc_count}")
        free_disk_mb = round(disk.free / (1024 * 1024), 1)
        if free_disk_mb < MIN_FREE_DISK_MB:
            warnings.append(f"disk_free_low:{free_disk_mb}MB")

        return {
            "service_rss_mb": service_rss_mb,
            "desktop_rss_mb": desktop_rss_mb,
            "desktop_proc_count": desktop_proc_count,
            "desktop_cpu_percent": round(desktop_cpu, 1),
            "cgroup_memory_current_mb": round(cg_mem_cur / (1024 * 1024), 1) if cg_mem_cur else None,
            "cgroup_memory_max_mb": round(cg_mem_max / (1024 * 1024), 1) if cg_mem_max else None,
            "cgroup_memory_ratio": cg_mem_ratio,
            "disk_free_mb": free_disk_mb,
            "net_bytes_sent": net.bytes_sent if net else 0,
            "net_bytes_recv": net.bytes_recv if net else 0,
            "thresholds": {
                "max_cgroup_mem_ratio": MAX_CGROUP_MEM_RATIO,
                "max_desktop_rss_mb": MAX_DESKTOP_RSS_MB,
                "max_desktop_procs": MAX_DESKTOP_PROCS,
                "min_free_disk_mb": MIN_FREE_DISK_MB,
            },
            "protection_warnings": warnings,
            "over_threshold": bool(warnings),
        }

    @staticmethod
    def _read_int(path: str) -> int | None:
        try:
            raw = Path(path).read_text(encoding="utf-8").strip()
            return int(raw) if raw.isdigit() else None
        except OSError:
            return None

    def summary(self, desktop_pids: list[int] | None = None, audit_limit: int = 15) -> dict[str, Any]:
        with self._lock:
            recent = list(self._recent)
            oauth_errs = list(self._oauth_failures)
            totals = {
                "total_calls": self._total_calls,
                "total_errors": self._total_errors,
                "total_cancelled": self._total_cancelled,
                "uptime_sec": round(time.time() - self._started_at, 1),
            }

        by_tool: dict[str, list[float]] = {}
        for m in recent:
            by_tool.setdefault(m.tool, []).append(m.duration_ms)

        tool_stats: dict[str, dict[str, Any]] = {}
        for tool, durs in sorted(by_tool.items()):
            sd = sorted(durs)
            n = len(sd)
            tool_stats[tool] = {
                "count": n,
                "p50_ms": sd[n // 2],
                "p95_ms": sd[min(n - 1, int(n * 0.95))],
                "max_ms": sd[-1],
            }

        return {
            "totals": totals,
            "tool_latency_stats": tool_stats,
            "recent_calls": [
                {
                    "tool": m.tool,
                    "ok": m.ok,
                    "cancelled": m.cancelled,
                    "duration_ms": m.duration_ms,
                    "response_bytes": m.response_bytes,
                    "error": m.error,
                }
                for m in recent[-15:]
            ],
            "oauth_failures": oauth_errs[-10:],
            "resources": self.collect_resources(desktop_pids),
            "recent_audit": self.recent_audit(audit_limit),
        }
