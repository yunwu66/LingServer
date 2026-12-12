"""SQLite persistence, TTL cache, 1536 MB disk cache LRU, segmented traffic accounting, and owner DM rate limits for LingBili."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA = """
CREATE TABLE IF NOT EXISTS watch_state (
    bvid TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'seen',
    progress_sec REAL NOT NULL DEFAULT 0,
    title TEXT NOT NULL DEFAULT '',
    note TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_watch_updated ON watch_state(updated_at DESC);

CREATE TABLE IF NOT EXISTS kv_cache (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_kv_expires ON kv_cache(expires_at);

CREATE TABLE IF NOT EXISTS traffic_monthly (
    month TEXT PRIMARY KEY,
    bytes_in INTEGER NOT NULL DEFAULT 0,
    bytes_out INTEGER NOT NULL DEFAULT 0,
    requests INTEGER NOT NULL DEFAULT 0,
    storyboard_bytes INTEGER NOT NULL DEFAULT 0,
    video_decode_bytes INTEGER NOT NULL DEFAULT 0,
    client_image_bytes INTEGER NOT NULL DEFAULT 0,
    api_bytes INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS dm_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    day TEXT NOT NULL,
    msg_hash TEXT NOT NULL,
    bvid TEXT NOT NULL DEFAULT '',
    sent_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dm_day ON dm_log(day, sent_at DESC);
"""

_TRAFFIC_EXTRA_COLS = ("storyboard_bytes", "video_decode_bytes", "client_image_bytes", "api_bytes")


def _utc_month() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def _utc_day() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


class BiliStore:
    def __init__(
        self,
        db_path: Path,
        cache_dir: Path,
        *,
        max_cache_bytes: int = 1536 * 1024 * 1024,
        monthly_budget_bytes: int = 40 * 1024 * 1024 * 1024,
    ):
        self.db_path = Path(db_path)
        self.cache_dir = Path(cache_dir)
        self.max_cache_bytes = max_cache_bytes
        self.monthly_budget_bytes = monthly_budget_bytes
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _tx(self, *, write: bool = False):
        conn = sqlite3.connect(self.db_path, timeout=5)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            yield conn
            conn.commit()
        except BaseException:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_db(self):
        with self._tx(write=True) as db:
            db.executescript(SCHEMA)
            # Safe online schema migration for existing LingBili databases
            cols = {r[1] for r in db.execute("PRAGMA table_info(traffic_monthly)")}
            for col in _TRAFFIC_EXTRA_COLS:
                if col not in cols:
                    db.execute(f"ALTER TABLE traffic_monthly ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0")
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    # ---------- Watch state & dedup ----------

    def mark_watch(
        self,
        bvid: str,
        *,
        status: str = "seen",
        progress_sec: float = 0.0,
        title: str = "",
        note: str = "",
    ) -> dict[str, Any]:
        now = int(time.time())
        status = status if status in {"seen", "watching", "later", "skipped"} else "seen"
        progress_sec = max(0.0, float(progress_sec or 0.0))
        with self._tx(write=True) as db:
            existing = db.execute("SELECT title, note FROM watch_state WHERE bvid = ?", (bvid,)).fetchone()
            final_title = title.strip() or (existing["title"] if existing else "")
            final_note = note.strip() if note else (existing["note"] if existing else "")
            db.execute(
                """
                INSERT INTO watch_state (bvid, status, progress_sec, title, note, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(bvid) DO UPDATE SET
                    status=excluded.status,
                    progress_sec=excluded.progress_sec,
                    title=excluded.title,
                    note=excluded.note,
                    updated_at=excluded.updated_at
                """,
                (bvid, status, progress_sec, final_title[:200], final_note[:400], now),
            )
        return {
            "bvid": bvid,
            "status": status,
            "progress_sec": round(progress_sec, 1),
            "title": final_title[:200],
            "note": final_note[:400],
            "updated_at": now,
        }

    def get_watch(self, bvid: str) -> dict[str, Any] | None:
        with self._tx() as db:
            row = db.execute("SELECT * FROM watch_state WHERE bvid = ?", (bvid,)).fetchone()
            return dict(row) if row else None

    def list_watch(self, *, status: str = "", limit: int = 30) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 100))
        with self._tx() as db:
            if status:
                rows = db.execute(
                    "SELECT * FROM watch_state WHERE status = ? ORDER BY updated_at DESC LIMIT ?",
                    (status, limit),
                ).fetchall()
            else:
                rows = db.execute(
                    "SELECT * FROM watch_state ORDER BY updated_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def delete_watch(self, bvid: str) -> bool:
        with self._tx(write=True) as db:
            cur = db.execute("DELETE FROM watch_state WHERE bvid = ?", (bvid,))
            return cur.rowcount > 0

    def seen_bvids(self) -> set[str]:
        with self._tx() as db:
            rows = db.execute("SELECT bvid FROM watch_state WHERE status IN ('seen', 'skipped')").fetchall()
            return {r["bvid"] for r in rows}

    # ---------- KV TTL cache ----------

    def cache_get(self, key: str) -> Any | None:
        now = int(time.time())
        with self._tx() as db:
            row = db.execute(
                "SELECT value FROM kv_cache WHERE key = ? AND expires_at > ?",
                (key, now),
            ).fetchone()
            if not row:
                return None
            try:
                return json.loads(row["value"])
            except Exception:
                return None

    def cache_set(self, key: str, value: Any, ttl_sec: int = 600) -> None:
        now = int(time.time())
        payload = json.dumps(value, ensure_ascii=False)
        with self._tx(write=True) as db:
            db.execute("DELETE FROM kv_cache WHERE expires_at <= ?", (now,))
            db.execute(
                """
                INSERT INTO kv_cache (key, value, expires_at, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    value=excluded.value,
                    expires_at=excluded.expires_at,
                    updated_at=excluded.updated_at
                """,
                (key, payload, now + max(10, int(ttl_sec)), now),
            )

    # ---------- Disk binary cache (LRU, default 1536 MB) ----------

    def _disk_path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()
        return self.cache_dir / f"{digest}.bin"

    def disk_get(self, key: str, max_age_sec: int = 7 * 86400, *, max_bytes: int | None = None) -> bytes | None:
        p = self._disk_path(key)
        if not p.exists():
            return None
        try:
            st = p.stat()
            if time.time() - st.st_mtime > max_age_sec:
                p.unlink(missing_ok=True)
                return None
            if max_bytes is not None and st.st_size > max_bytes:
                raise RuntimeError("缓存媒体超过本次读取上限")
            os.utime(p, None)
            with p.open("rb") as stream:
                data = stream.read(-1 if max_bytes is None else max_bytes + 1)
            if max_bytes is not None and len(data) > max_bytes:
                raise RuntimeError("缓存媒体超过本次读取上限")
            return data
        except OSError:
            return None

    def disk_put(self, key: str, data: bytes) -> None:
        single_cap = max(16 * 1024 * 1024, self.max_cache_bytes // 10)
        if not data or len(data) > single_cap:
            return
        p = self._disk_path(key)
        tmp = p.with_name(f"{p.stem}.{os.getpid()}.{time.time_ns()}.tmp")
        try:
            tmp.write_bytes(data)
            os.replace(tmp, p)
        except OSError:
            tmp.unlink(missing_ok=True)
        self.prune_disk_cache()

    def disk_cache_usage(self) -> tuple[int, int]:
        total = 0
        count = 0
        try:
            for entry in self.cache_dir.iterdir():
                if entry.is_file() and entry.suffix == ".bin":
                    total += entry.stat().st_size
                    count += 1
        except OSError:
            pass
        return total, count

    def prune_disk_cache(self) -> None:
        files: list[tuple[float, int, Path]] = []
        total = 0
        try:
            for entry in self.cache_dir.iterdir():
                if entry.is_file() and entry.suffix == ".bin":
                    st = entry.stat()
                    total += st.st_size
                    files.append((st.st_mtime, st.st_size, entry))
        except OSError:
            return
        if total <= self.max_cache_bytes:
            return
        target = int(self.max_cache_bytes * 0.85)
        files.sort(key=lambda x: x[0])
        for _mtime, size, path in files:
            if total <= target:
                break
            try:
                path.unlink(missing_ok=True)
                total -= size
            except OSError:
                pass

    # ---------- Monthly segmented traffic accounting ----------

    def record_traffic(
        self,
        bytes_in: int = 0,
        bytes_out: int = 0,
        requests: int = 1,
        *,
        category: str = "api",
    ) -> None:
        month = _utc_month()
        now = int(time.time())
        bi = max(0, int(bytes_in))
        bo = max(0, int(bytes_out))
        rq = max(0, int(requests))
        sb = bi if category == "storyboard" else 0
        vd = bi if category == "video_decode" else 0
        ci = bo if category == "client_image" else 0
        ap = bi if category == "api" else 0
        with self._tx(write=True) as db:
            db.execute(
                """
                INSERT INTO traffic_monthly (
                    month, bytes_in, bytes_out, requests,
                    storyboard_bytes, video_decode_bytes, client_image_bytes, api_bytes, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(month) DO UPDATE SET
                    bytes_in=bytes_in + excluded.bytes_in,
                    bytes_out=bytes_out + excluded.bytes_out,
                    requests=requests + excluded.requests,
                    storyboard_bytes=storyboard_bytes + excluded.storyboard_bytes,
                    video_decode_bytes=video_decode_bytes + excluded.video_decode_bytes,
                    client_image_bytes=client_image_bytes + excluded.client_image_bytes,
                    api_bytes=api_bytes + excluded.api_bytes,
                    updated_at=excluded.updated_at
                """,
                (month, bi, bo, rq, sb, vd, ci, ap, now),
            )

    def traffic_summary(self) -> dict[str, Any]:
        month = _utc_month()
        with self._tx() as db:
            row = db.execute("SELECT * FROM traffic_monthly WHERE month = ?", (month,)).fetchone()
        b_in = int(row["bytes_in"]) if row else 0
        b_out = int(row["bytes_out"]) if row else 0
        reqs = int(row["requests"]) if row else 0
        sb = int(row["storyboard_bytes"]) if row else 0
        vd = int(row["video_decode_bytes"]) if row else 0
        ci = int(row["client_image_bytes"]) if row else 0
        ap = int(row["api_bytes"]) if row else 0
        mb = 1024 * 1024
        total_mb = round((b_in + b_out) / mb, 2)
        budget_gb = round(self.monthly_budget_bytes / (1024 * 1024 * 1024), 2)
        return {
            "month": month,
            "requests": reqs,
            "bytes_in_mb": round(b_in / mb, 2),
            "bytes_out_mb": round(b_out / mb, 2),
            "total_mb": total_mb,
            "breakdown_mb": {
                "api_mb": round(ap / mb, 2),
                "storyboard_download_mb": round(sb / mb, 2),
                "video_decode_download_mb": round(vd / mb, 2),
                "client_image_return_mb": round(ci / mb, 2),
            },
            "soft_budget_gb": budget_gb,
            "over_soft_budget": (b_in + b_out) >= self.monthly_budget_bytes,
        }

    # ---------- Owner DM rate limit & dedup ----------

    def check_dm_limit(
        self,
        message: str,
        bvid: str = "",
        *,
        daily_limit: int = 20,
        cooldown_sec: int = 60,
    ) -> str | None:
        day = _utc_day()
        now = int(time.time())
        msg_hash = hashlib.sha256(f"{bvid.strip()}|{message.strip()}".encode("utf-8")).hexdigest()
        with self._tx() as db:
            cnt = db.execute("SELECT count(*) FROM dm_log WHERE day = ?", (day,)).fetchone()[0]
            if cnt >= daily_limit:
                return f"今日给大号发私信已达上限（{daily_limit} 条），请明天再试。"
            recent = db.execute(
                "SELECT sent_at FROM dm_log WHERE msg_hash = ? AND sent_at > ? ORDER BY sent_at DESC LIMIT 1",
                (msg_hash, now - cooldown_sec),
            ).fetchone()
            if recent:
                wait = max(1, cooldown_sec - (now - int(recent["sent_at"])))
                return f"相同内容刚刚发过，请 {wait} 秒后再试。"
        return None

    def record_dm(self, message: str, bvid: str = "") -> None:
        day = _utc_day()
        now = int(time.time())
        msg_hash = hashlib.sha256(f"{bvid.strip()}|{message.strip()}".encode("utf-8")).hexdigest()
        with self._tx(write=True) as db:
            db.execute(
                "INSERT INTO dm_log (day, msg_hash, bvid, sent_at) VALUES (?, ?, ?, ?)",
                (day, msg_hash, bvid.strip(), now),
            )

    def dm_today_count(self) -> int:
        with self._tx() as db:
            return int(db.execute("SELECT count(*) FROM dm_log WHERE day = ?", (_utc_day(),)).fetchone()[0])
