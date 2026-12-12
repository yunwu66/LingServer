"""Lightweight structured audit logging (with secret redaction & auto-rotation) and rate limiting."""
from __future__ import annotations

import json
import os
import re
import time
from collections import OrderedDict, deque
from pathlib import Path
from typing import Any

_SECRET_PATTERNS = (
    re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE),
    re.compile(r'("(?:access_token|refresh_token|hub_token|client_secret|password|cookie|token)"\s*:\s*")([^"]+)(")', re.IGNORECASE),
    re.compile(r"(SESSDATA=)[^;\s]+", re.IGNORECASE),
)
MAX_AUDIT_LOG_BYTES = 2 * 1024 * 1024


def redact_text(text: str, max_chars: int = 400) -> str:
    out = str(text or "")
    for pat in _SECRET_PATTERNS:
        if pat.groups == 3:
            out = pat.sub(r"\1[REDACTED]\3", out)
        else:
            out = pat.sub(r"\1[REDACTED]", out)
    if len(out) > max_chars:
        out = out[: max_chars - 3] + "..."
    return out


class SlidingWindowRateLimiter:
    def __init__(self, *, window_sec: float = 60.0, max_calls: int = 120):
        self.window_sec = max(1.0, float(window_sec))
        self.max_calls = max(1, int(max_calls))
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    def reconfigure(self, *, window_sec: float, max_calls: int) -> None:
        self.window_sec = max(1.0, float(window_sec))
        self.max_calls = max(1, int(max_calls))

    def check_and_record(self, client_id: str) -> tuple[bool, int]:
        now = time.monotonic()
        cutoff = now - self.window_sec
        # Ordered by the last *accepted* request. Blocked retries do not extend a bucket.
        while self._buckets and next(iter(self._buckets.values()))[-1] <= cutoff:
            self._buckets.popitem(last=False)
        q = self._buckets.get(client_id)
        if q is None:
            q = self._buckets[client_id] = deque()
        while q and q[0] <= cutoff:
            q.popleft()
        if len(q) >= self.max_calls:
            return False, 0
        q.append(now)
        self._buckets.move_to_end(client_id)
        return True, max(0, self.max_calls - len(q))


class HubAuditLogger:
    """Appends structured JSONL audit records to a mode-0600 file with automatic size rotation."""

    def __init__(self, log_path: Path | None = None, *, max_recent: int = 100):
        self.log_path = log_path or Path(os.environ.get("LING_HUB_AUDIT_LOG", "/opt/linghub/state/audit.jsonl"))
        self._recent: deque[dict[str, Any]] = deque(maxlen=max_recent)
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            if not self.log_path.exists():
                self.log_path.touch(mode=0o600)
            else:
                os.chmod(self.log_path, 0o600)
        except OSError:
            pass

    def _rotate_if_needed(self) -> None:
        try:
            if self.log_path.exists() and self.log_path.stat().st_size >= MAX_AUDIT_LOG_BYTES:
                prev = self.log_path.with_suffix(".jsonl.1")
                os.replace(self.log_path, prev)
                self.log_path.touch(mode=0o600)
        except OSError:
            pass

    def record(
        self,
        *,
        event: str,
        client_id: str,
        session_id: str,
        module: str = "",
        tool: str = "",
        ok: bool = True,
        duration_ms: float | None = None,
        response_bytes: int | None = None,
        error: str = "",
        detail: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "ts": int(time.time()),
            "event": event,
            "client_id": client_id,
            "session_id": session_id[:32],
            "module": module,
            "tool": tool,
            "ok": bool(ok),
        }
        if duration_ms is not None:
            entry["duration_ms"] = round(float(duration_ms), 2)
        if response_bytes is not None:
            entry["response_bytes"] = int(response_bytes)
        if error:
            entry["error"] = redact_text(error)
        if detail:
            entry["detail"] = detail

        self._recent.append(entry)
        self._rotate_if_needed()
        try:
            with self.log_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")
        except OSError:
            pass
        return entry

    def recent(self, limit: int = 20) -> list[dict[str, Any]]:
        n = max(1, min(int(limit), len(self._recent) or 1))
        return list(self._recent)[-n:]
