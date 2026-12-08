"""SQLite-backed audit log for LingServer v2 L2/L3 operations."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path
from typing import Any


class AuditStore:
    """Stores L2/L3 audit events in SQLite."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ops_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    at REAL NOT NULL,
                    actor_id TEXT NOT NULL,
                    role TEXT NOT NULL,
                    layer TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    detail TEXT NOT NULL
                )
                """
            )

    def record_audit(
        self,
        *,
        actor_id: str,
        role: str,
        layer: str,
        action: str,
        target: str,
        outcome: str,
        detail: dict[str, Any] | None = None,
    ) -> int:
        payload = json.dumps(detail or {}, ensure_ascii=False, sort_keys=True)
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO ops_audit (at, actor_id, role, layer, action, target, outcome, detail)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (time.time(), actor_id, role, layer, action, target, outcome, payload),
            )
            return int(cur.lastrowid)

    def recent_audit(self, limit: int = 50) -> list[dict[str, Any]]:
        capped = max(1, min(limit, 200))
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, at, actor_id, role, layer, action, target, outcome, detail "
                "FROM ops_audit ORDER BY id DESC LIMIT ?",
                (capped,),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "at": row["at"],
                "actor_id": row["actor_id"],
                "role": row["role"],
                "layer": row["layer"],
                "action": row["action"],
                "target": row["target"],
                "outcome": row["outcome"],
                "detail": json.loads(row["detail"]),
            }
            for row in rows
        ]
