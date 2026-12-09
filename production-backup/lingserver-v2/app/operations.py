"""L3 operations over immutable extension builds and local workspace backups."""

import ast
import hashlib
import json
import os
import re
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path

from control import audit_event, encoded, hash_bytes, save_snapshot, workspace_state
from workspace import checked_path, transaction


SCHEMA = """
CREATE TABLE IF NOT EXISTS ops_releases (
    id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL UNIQUE, manifest TEXT NOT NULL,
    source_path TEXT NOT NULL, revision INTEGER NOT NULL, created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ops_active_release (
    id INTEGER PRIMARY KEY CHECK (id = 1), current INTEGER,
    previous INTEGER, generation INTEGER NOT NULL
);
"""
APPROVED_TARGETS = frozenset(("v2_health", "workspace_list", "workspace_read", "workspace_versions",
                              "v2_executor_status", "v2_snapshot_list"))
BACKUP_PATTERN = re.compile(r"workspace-[0-9a-f]{64}\.sqlite3")
MAX_BACKUP_BYTES = 32 * 1024 * 1024
MAX_BACKUPS = 8


def readonly_database(path):
    return sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5)


def verify_database(path):
    with closing(readonly_database(path)) as db:
        if db.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise ValueError("Backup integrity check failed.")
        return db.execute("SELECT COUNT(*) FROM files").fetchone()[0]


def backup_to(source, destination):
    if destination.exists():
        raise ValueError("Backup destination already exists.")
    fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.close(fd)
    try:
        with closing(readonly_database(source)) as live, closing(sqlite3.connect(destination)) as copy:
            size, pages = (live.execute(f"PRAGMA {item}").fetchone()[0] for item in ("page_size", "page_count"))
            if size * pages > MAX_BACKUP_BYTES:
                raise ValueError("Workspace database exceeds the 32 MiB backup limit.")
            live.backup(copy, pages=64)
        return verify_database(destination)
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def file_sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def checked_manifest(text):
    def unique_pairs(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("Manifest keys must be unique.")
        return result

    manifest = json.loads(text, object_pairs_hook=unique_pairs)
    if not isinstance(manifest, dict) or set(manifest) != {"tools"}:
        raise ValueError("Expected a manifest with exactly one tools object.")
    tools = manifest["tools"]
    if not isinstance(tools, dict) or len(tools) > 20:
        raise ValueError("The tools object must declare at most 20 aliases.")
    for alias, target in tools.items():
        if not re.fullmatch(r"ext_[a-z][a-z0-9_]{0,27}", alias) or not isinstance(target, str) or target not in APPROVED_TARGETS:
            raise ValueError("An alias or its target is outside the allowed extension contract.")
    return encoded({"tools": dict(sorted(tools.items()))})


class Operations:
    def __init__(self, database):
        self.database = database
        self.backups = database.parent / "workspace-backups"
        with transaction(database, write=True) as db:
            db.executescript(SCHEMA)

    def project_check(self, directory):
        prefix = checked_path(directory) + "/" if directory else ""
        with transaction(self.database) as db:
            rows = db.execute("""SELECT path, content FROM files WHERE substr(path, 1, ?) = ?
                                AND (path LIKE '%.py' OR path LIKE '%.json') ORDER BY path LIMIT 65""",
                              (len(prefix), prefix)).fetchall()
        if len(rows) > 64 or sum(len(row["content"].encode()) for row in rows) > 512 * 1024:
            raise ValueError("Choose a smaller directory for static checks.")
        errors = []
        for row in rows:
            try:
                if row["path"].endswith(".py"):
                    ast.parse(row["content"], filename=row["path"])
                else:
                    json.loads(row["content"])
            except (SyntaxError, ValueError, RecursionError) as error:
                errors.append({"path": row["path"], "line": getattr(error, "lineno", None),
                               "error": getattr(error, "msg", type(error).__name__)})
        return {"ok": bool(rows) and not errors, "files_checked": len(rows), "errors": errors, "checks": "syntax"}

    def build(self, actor, path, revision):
        path = checked_path(path)
        with transaction(self.database, write=True) as db:
            row = db.execute("SELECT content, version FROM files WHERE path = ?", (path,)).fetchone()
            if row is None or row["version"] != revision:
                raise ValueError("Manifest revision changed. Read it again before building.")
            manifest = checked_manifest(row["content"])
            digest = hash_bytes(manifest)
            db.execute("INSERT INTO ops_releases(sha256, manifest, source_path, revision, created) VALUES (?, ?, ?, ?, ?) "
                       "ON CONFLICT(sha256) DO NOTHING", (digest, manifest.decode(), path, revision, int(time.time())))
            release_id = db.execute("SELECT id FROM ops_releases WHERE sha256 = ?", (digest,)).fetchone()[0]
            audit_event(db, actor, "release.build", release_id)
            return {"release_id": release_id, "sha256": digest, "tools": json.loads(manifest)["tools"]}

    def _state(self, db):
        state = db.execute("SELECT current, previous, generation FROM ops_active_release WHERE id = 1").fetchone()
        return dict(state) if state else {"current": None, "previous": None, "generation": 0}

    def _release(self, db, release_id):
        row = db.execute("SELECT * FROM ops_releases WHERE id = ?", (release_id,)).fetchone()
        if row is None or hash_bytes(checked_manifest(row["manifest"])) != row["sha256"]:
            raise ValueError("Release is missing or failed validation.")
        return dict(row)

    def _activate(self, db, release_id, previous, generation):
        db.execute("INSERT INTO ops_active_release VALUES (1, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                   "current=excluded.current, previous=excluded.previous, generation=excluded.generation",
                   (release_id, previous, generation))

    def release_status(self):
        with transaction(self.database) as db:
            state = self._state(db)
            active = self._release(db, state["current"]) if state["current"] is not None else None
            latest = [dict(row) for row in db.execute("SELECT id, sha256, revision, created FROM ops_releases ORDER BY id DESC LIMIT 20")]
        return {**state, "tools": json.loads(active["manifest"])["tools"] if active else {}, "recent": latest}

    def deploy(self, actor, release_id, expected_sha256, expected_generation):
        with transaction(self.database, write=True) as db:
            state = self._state(db)
            release = self._release(db, release_id)
            if state["generation"] != expected_generation or release["sha256"] != expected_sha256:
                raise ValueError("Release checksum or deployment generation changed.")
            if state["current"] == release_id:
                return state
            generation = state["generation"] + 1
            self._activate(db, release_id, state["current"], generation)
            audit_event(db, actor, "release.deploy", release_id)
            return self._state(db)

    def rollback(self, actor, expected_generation):
        with transaction(self.database, write=True) as db:
            state = self._state(db)
            if state["generation"] != expected_generation or state["current"] is None:
                raise ValueError("Deployment changed or has no active release.")
            previous = state["previous"]
            if previous is not None:
                self._release(db, previous)
            self._activate(db, previous, state["current"], expected_generation + 1)
            audit_event(db, actor, "release.rollback", previous)
            return self._state(db)

    def target(self, alias):
        with transaction(self.database) as db:
            state = self._state(db)
            if state["current"] is None:
                raise ValueError("No extension release is active.")
            target = json.loads(self._release(db, state["current"])["manifest"])["tools"].get(alias)
            if target not in APPROVED_TARGETS:
                raise ValueError("No such active extension tool.")
            return target

    def list_backups(self):
        return [{"id": p.name, "bytes": p.stat().st_size, "created": int(p.stat().st_mtime)}
                for p in sorted(self.backups.glob("workspace-*.sqlite3"), key=lambda f: f.stat().st_mtime, reverse=True)
                if p.is_file() and not p.is_symlink() and BACKUP_PATTERN.fullmatch(p.name)]

    def backup(self, actor):
        import fcntl

        self.backups.mkdir(mode=0o700, exist_ok=True)
        with (self.backups / ".backup.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if len(self.list_backups()) >= MAX_BACKUPS:
                raise ValueError("All eight backup slots are occupied. Archive an old copy first.")
            with tempfile.TemporaryDirectory(prefix="backup-", dir=self.backups) as temp:
                path = Path(temp) / "workspace.sqlite3"
                files = backup_to(self.database, path)
                digest = file_sha256(path)
                name = f"workspace-{digest}.sqlite3"
                os.replace(path, self.backups / name)
            with transaction(self.database, write=True) as db:
                audit_event(db, actor, "backup.create", name)
        return {"id": name, "sha256": digest, "files": files}

    def _checked_backup(self, backup_id):
        if not BACKUP_PATTERN.fullmatch(backup_id):
            raise ValueError("Invalid backup ID.")
        path = self.backups / backup_id
        if path.is_symlink() or not path.is_file() or file_sha256(path) != backup_id[10:-8]:
            raise ValueError("Backup is missing or its checksum failed.")
        return path

    def verify_backup(self, backup_id):
        path = self._checked_backup(backup_id)
        return {"id": backup_id, "ok": True, "files": verify_database(path)}

    def prepare_restore(self, actor, backup_id):
        path = self._checked_backup(backup_id)
        with closing(readonly_database(path)) as backup:
            payload = workspace_state(backup)
        with transaction(self.database, write=True) as db:
            snapshot_id = save_snapshot(db, payload)
            audit_event(db, actor, "backup.prepare_restore", backup_id)
        return {"backup_id": backup_id, "snapshot_id": snapshot_id, "sha256": hash_bytes(payload)}
