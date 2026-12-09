from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path


SCHEMA = """
CREATE TABLE IF NOT EXISTS files (
    path TEXT PRIMARY KEY,
    version INTEGER NOT NULL,
    content TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS history (
    path TEXT NOT NULL,
    version INTEGER NOT NULL,
    content TEXT NOT NULL,
    PRIMARY KEY(path, version)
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
    if len(content.encode()) > 128 * 1024:
        raise ValueError("File exceeds the 128 KiB limit.")
    return content


class Workspace:
    def __init__(self, database: Path):
        self.database = database
        with transaction(database, write=True) as db:
            db.executescript(SCHEMA)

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

    def versions(self, path: str) -> list[int]:
        with transaction(self.database) as db:
            rows = db.execute(
                "SELECT version FROM history WHERE path = ? ORDER BY version DESC LIMIT 100",
                (checked_path(path),),
            )
            return [row[0] for row in rows]

    def create(self, actor: str, path: str, content: str) -> dict:
        path, content = checked_path(path), checked_content(content)
        with transaction(self.database, write=True) as db:
            self._check_free_path(db, path)
            return self._save(db, actor, "create", path, content)

    def write(self, actor: str, path: str, content: str, expected_revision: int) -> dict:
        path, content = checked_path(path), checked_content(content)
        with transaction(self.database, write=True) as db:
            self._current(db, path, expected_revision)
            return self._save(db, actor, "write", path, content)

    def replace(self, actor: str, path: str, old: str, new: str, expected_revision: int) -> dict:
        path = checked_path(path)
        with transaction(self.database, write=True) as db:
            current = self._current(db, path, expected_revision)["content"]
            if not old or current.count(old) != 1:
                raise ValueError("The original text must occur exactly once.")
            return self._save(db, actor, "patch", path, checked_content(current.replace(old, new, 1)))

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

    def rollback(self, actor: str, path: str, revision: int, expected_revision: int) -> dict:
        path = checked_path(path)
        with transaction(self.database, write=True) as db:
            self._current(db, path, expected_revision)
            saved = db.execute("SELECT content FROM history WHERE path = ? AND version = ?", (path, revision)).fetchone()
            if saved is None:
                raise ValueError("Revision not found.")
            return self._save(db, actor, "rollback", path, saved[0])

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
        version = db.execute("SELECT COALESCE(MAX(version), 0) + 1 FROM history WHERE path = ?", (path,)).fetchone()[0]
        db.execute("INSERT INTO history(path, version, content) VALUES (?, ?, ?)", (path, version, content))
        db.execute(
            "INSERT INTO files VALUES (?, ?, ?) ON CONFLICT(path) DO UPDATE SET version = excluded.version, content = excluded.content",
            (path, version, content),
        )
        db.execute("INSERT INTO audit(actor, action, path, version) VALUES (?, ?, ?, ?)", (actor, action, path, version))
        return {"path": path, "revision": version}
