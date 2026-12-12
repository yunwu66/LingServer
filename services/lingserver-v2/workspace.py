"""Lightweight SQLite development workspace without redundant independent version-history duplication.

Uses optimistic revisions for concurrent-edit safety, delegates lightweight change backups
and rollbacks to BackupManager, and keeps a bounded lightweight audit log.
"""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any


SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    content TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    path TEXT NOT NULL,
    version INTEGER NOT NULL
);
"""
MAX_AUDIT_ROWS = 500


@contextmanager
def transaction(database: Path, *, write: bool = False):
    db = sqlite3.connect(database, timeout=5)
    db.row_factory = sqlite3.Row
    try:
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()


def checked_path(path: str) -> str:
    segments = path.split("/")
    if (
        len(path.encode()) > 512
        or len(segments) > 24
        or any(part in {"", ".", ".."} for part in segments)
        or "\\" in path
        or not path.isprintable()
    ):
        raise ValueError("Use a relative workspace path without empty or dot segments.")
    return path


def checked_content(content: str) -> str:
    if len(content.encode()) > 512 * 1024:
        raise ValueError("File exceeds the 512 KiB limit.")
    return content


def _backup_target_for_path(path: str) -> str:
    return "ws_" + path.replace("/", "__")


class Workspace:
    def __init__(self, database: Path):
        self.database = database
        self._backups: Any = None
        with transaction(database, write=True) as db:
            db.executescript(SCHEMA)

    def attach_backups(self, backups: Any) -> None:
        self._backups = backups

    def _get_backups(self):
        if self._backups is None:
            from backup_manager import BackupManager
            self._backups = BackupManager(self.database)
        return self._backups

    def list(self, directory: str) -> list[dict]:
        prefix = checked_path(directory) + "/" if directory else ""
        with transaction(self.database) as db:
            rows = db.execute(
                "SELECT path, version FROM files WHERE substr(path, 1, ?) = ? ORDER BY path",
                (len(prefix), prefix),
            )
            entries = {}
            for path, version in rows:
                name, separator, _ = path[len(prefix):].partition("/")
                entries[name] = {"name": name, "type": "directory"} if separator else {
                    "name": name, "type": "file", "revision": version,
                }
                if len(entries) > 500:
                    raise ValueError("Directory exceeds 500 entries. List a narrower directory.")
        return list(entries.values())

    def read(self, path: str) -> dict:
        path = checked_path(path)
        with transaction(self.database) as db:
            current = self._current(db, path)
            return {"path": path, "revision": current["version"], "content": current["content"]}

    def all_files(self, directory: str = "") -> dict[str, str]:
        prefix = checked_path(directory) + "/" if directory else ""
        with transaction(self.database) as db:
            rows = db.execute(
                "SELECT path, content FROM files WHERE substr(path, 1, ?) = ? ORDER BY path",
                (len(prefix), prefix),
            ).fetchall()
            return {row["path"]: row["content"] for row in rows}

    def versions(self, path: str) -> list[dict]:
        """List lightweight local/Git backups available for a workspace file (independent version DB removed)."""
        path = checked_path(path)
        backups = self._get_backups().list_backups(target=_backup_target_for_path(path))
        return [
            {
                "index": idx + 1,
                "backup_id": b["backup_id"],
                "tier": b["tier"],
                "created": b.get("created", 0),
                "bytes": b.get("bytes", 0),
            }
            for idx, b in enumerate(backups)
        ]

    def create(self, actor: str, path: str, content: str) -> dict:
        path, content = checked_path(path), checked_content(content)
        with transaction(self.database, write=True) as db:
            self._check_free_path(db, path)
            return self._save(db, actor, "create", path, content)

    def write(self, actor: str, path: str, content: str, expected_revision: int) -> dict:
        path, content = checked_path(path), checked_content(content)
        with transaction(self.database) as db:
            prev = self._current(db, path, expected_revision)
            prev_content = prev["content"]
        # Save lightweight local pre-change backup before overwriting
        self._get_backups().create_backup(
            actor=actor,
            target=_backup_target_for_path(path),
            files={path: prev_content},
            changed_files=[path],
            changed_bytes=len(prev_content.encode("utf-8")),
            note=f"pre-write rev {expected_revision}",
            tier="local",
        )
        with transaction(self.database, write=True) as db:
            self._current(db, path, expected_revision)
            return self._save(db, actor, "write", path, content)

    def replace(self, actor: str, path: str, old: str, new: str, expected_revision: int) -> dict:
        path = checked_path(path)
        with transaction(self.database) as db:
            current = self._current(db, path, expected_revision)["content"]
            if not old or current.count(old) != 1:
                raise ValueError("The original text must occur exactly once.")
        updated = checked_content(current.replace(old, new, 1))
        return self.write(actor, path, updated, expected_revision)

    def move(self, actor: str, path: str, destination: str, expected_revision: int) -> dict:
        path, destination = checked_path(path), checked_path(destination)
        with transaction(self.database, write=True) as db:
            current = self._current(db, path, expected_revision)
            self._check_free_path(db, destination)
            result = self._save(db, actor, "move_to", destination, current["content"])
            db.execute("DELETE FROM files WHERE path = ?", (path,))
            db.execute(
                "INSERT INTO audit(actor, action, path, version) VALUES (?, 'move_from', ?, ?)",
                (actor, path, expected_revision),
            )
            return result

    def rollback(self, actor: str, path: str, revision: int, expected_revision: int, backup_id: str = "") -> dict:
        """Restore a workspace file from its lightweight local backup (by backup_id or 1-based index)."""
        path = checked_path(path)
        bm = self._get_backups()
        chosen_id = (backup_id or "").strip()
        if not chosen_id:
            available = bm.list_backups(target=_backup_target_for_path(path))
            idx = max(1, int(revision or 1)) - 1
            if idx >= len(available):
                raise ValueError("No local backup found for that revision index.")
            chosen_id = available[idx]["backup_id"]
        loaded = bm.load_backup(chosen_id)
        if path not in loaded["files"]:
            raise ValueError(f"Backup {chosen_id} does not contain {path}.")
        restored_content = loaded["files"][path]
        with transaction(self.database, write=True) as db:
            self._current(db, path, expected_revision)
            res = self._save(db, actor, "rollback", path, restored_content)
            res["restored_from"] = chosen_id
            return res

    def audit(self) -> list[dict]:
        with transaction(self.database) as db:
            return [dict(row) for row in db.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 50")]

    def _current(self, db, path: str, expected_revision: int | None = None):
        row = db.execute("SELECT version, content FROM files WHERE path = ?", (path,)).fetchone()
        if row is None:
            raise ValueError("File not found.")
        if expected_revision is not None and row["version"] != expected_revision:
            raise ValueError(f"Revision conflict. Current revision is {row['version']}.")
        return row

    def _check_free_path(self, db, path: str):
        prefixes = [path[:index] for index, char in enumerate(path) if char == "/"]
        for name in [*prefixes, path]:
            if db.execute("SELECT 1 FROM files WHERE path = ?", (name,)).fetchone():
                raise ValueError("A file occupies the requested path or one of its parent paths.")
        if db.execute("SELECT 1 FROM files WHERE substr(path, 1, ?) = ? LIMIT 1", (len(path) + 1, path + "/")).fetchone():
            raise ValueError("A directory occupies the requested path.")

    def _save(self, db, actor: str, action: str, path: str, content: str) -> dict:
        row = db.execute("SELECT version FROM files WHERE path = ?", (path,)).fetchone()
        version = (int(row["version"]) + 1) if row is not None else 1
        db.execute(
            "INSERT INTO files VALUES (?, ?, ?) ON CONFLICT(path) DO UPDATE SET version = excluded.version, content = excluded.content",
            (path, version, content),
        )
        db.execute("INSERT INTO audit(actor, action, path, version) VALUES (?, ?, ?, ?)", (actor, action, path, version))
        # Keep lightweight audit log bounded
        db.execute(
            "DELETE FROM audit WHERE id NOT IN (SELECT id FROM audit ORDER BY id DESC LIMIT ?)",
            (MAX_AUDIT_ROWS,),
        )
        return {"path": path, "revision": version}
