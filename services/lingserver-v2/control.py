"""Bounded executor loop, lightweight checksummed audit trail, and automatic maintenance."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import subprocess
import time
from pathlib import Path
from typing import Any

from workspace import Workspace, transaction


SCHEMA = """
CREATE TABLE IF NOT EXISTS control_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, operation TEXT NOT NULL,
    state TEXT NOT NULL, result TEXT, created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS control_events (
    id INTEGER PRIMARY KEY, body TEXT NOT NULL, digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS control_executor (
    id INTEGER PRIMARY KEY CHECK (id = 1), heartbeat INTEGER NOT NULL
);
"""
ZERO_HASH = "0" * 64
MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024
MAX_QUEUE = 16
MAX_AUDIT_EVENTS = 2000


def encoded(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode()


def hash_bytes(value):
    return hashlib.sha256(value).hexdigest()


def audit_event(db, actor, action, reference):
    previous = db.execute("SELECT id, digest FROM control_events ORDER BY id DESC LIMIT 1").fetchone()
    event_id = previous["id"] + 1 if previous else 1
    prior_hash = previous["digest"] if previous else ZERO_HASH
    body = encoded([event_id, int(time.time()), actor, action, reference, prior_hash])
    db.execute("INSERT INTO control_events VALUES (?, ?, ?)", (event_id, body.decode(), hash_bytes(body)))
    if event_id % 100 == 0:
        db.execute(
            "DELETE FROM control_events WHERE id NOT IN (SELECT id FROM control_events ORDER BY id DESC LIMIT ?)",
            (MAX_AUDIT_EVENTS,),
        )


def workspace_state(db):
    rows = db.execute("SELECT path, version, content FROM files ORDER BY path")
    payload = bytearray(b"[")
    for row in rows:
        item = encoded(list(row))
        if len(payload) + len(item) + 1 + (len(payload) > 1) > MAX_SNAPSHOT_BYTES:
            raise ValueError("Workspace exceeds the 4 MiB serialization limit.")
        if len(payload) > 1:
            payload.extend(b",")
        payload.extend(item)
    payload.extend(b"]")
    return bytes(payload)


def _workspace_snapshot(database: Path):
    with transaction(database) as db:
        payload = workspace_state(db)
    return {path: content for path, _, content in json.loads(payload)}, hash_bytes(payload)


class Control:
    def __init__(self, workspace: Workspace, *, backups: Any = None):
        self.workspace = workspace
        self.database = workspace.database
        self._backups = backups
        with transaction(self.database, write=True) as db:
            db.executescript(SCHEMA)

    def _get_backups(self):
        if self._backups is None:
            from backup_manager import BackupManager
            self._backups = BackupManager(self.database)
        return self._backups

    def status(self):
        with transaction(self.database) as db:
            row = db.execute("SELECT heartbeat FROM control_executor WHERE id = 1").fetchone()
            queued = db.execute("SELECT COUNT(*) FROM control_jobs WHERE state = 'queued'").fetchone()[0]
            return {"executor_online": bool(row and row[0] >= time.time() - 15), "queued": queued}

    def submit(self, actor, operation):
        if operation not in ("workspace_check", "snapshot_create", "cleanup"):
            raise ValueError("Unknown workspace operation. Use workspace_check, snapshot_create, or cleanup.")
        return self._submit(actor, operation)

    def restart_executor(self, actor):
        return self._submit(actor, "executor_restart")

    def _submit(self, actor, operation):
        now = int(time.time())
        with transaction(self.database, write=True) as db:
            db.execute("DELETE FROM control_jobs WHERE state NOT IN ('queued','running') AND created < ?", (now - 86400,))
            if db.execute("SELECT COUNT(*) FROM control_jobs").fetchone()[0] >= 256:
                db.execute(
                    "DELETE FROM control_jobs WHERE state NOT IN ('queued','running') AND id NOT IN "
                    "(SELECT id FROM control_jobs ORDER BY id DESC LIMIT 128)"
                )
            if db.execute("SELECT COUNT(*) FROM control_jobs WHERE state = 'queued'").fetchone()[0] >= MAX_QUEUE:
                raise ValueError("Job queue is full.")
            cursor = db.execute(
                "INSERT INTO control_jobs(actor, operation, state, created) VALUES (?, ?, 'queued', ?)",
                (actor, operation, now),
            )
            audit_event(db, actor, "job.submit", cursor.lastrowid)
            return {"id": cursor.lastrowid, "state": "queued"}

    def job(self, actor, job_id):
        with transaction(self.database) as db:
            row = db.execute(
                "SELECT id, operation, state, result, created FROM control_jobs WHERE id = ? AND actor = ?",
                (job_id, actor),
            ).fetchone()
            if row is None:
                raise ValueError("Job not found.")
            return {**dict(row), "result": json.loads(row["result"]) if row["result"] else None}

    def cancel(self, actor, job_id):
        with transaction(self.database, write=True) as db:
            changed = db.execute(
                "UPDATE control_jobs SET state = 'cancelled' WHERE id = ? AND actor = ? AND state = 'queued'",
                (job_id, actor),
            ).rowcount
            if changed != 1:
                raise ValueError("Queued job not found.")
            audit_event(db, actor, "job.cancel", job_id)
            return {"id": job_id, "state": "cancelled"}

    def recover(self):
        """Called only after acquiring the exclusive executor lock."""
        with transaction(self.database, write=True) as db:
            rows = db.execute("SELECT id, actor FROM control_jobs WHERE state = 'running'").fetchall()
            for row in rows:
                db.execute("UPDATE control_jobs SET state = 'interrupted' WHERE id = ?", (row["id"],))
                audit_event(db, row["actor"], "job.interrupted", row["id"])

    def execute_next(self):
        with transaction(self.database, write=True) as db:
            db.execute(
                "INSERT INTO control_executor VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET heartbeat=excluded.heartbeat",
                (int(time.time()),),
            )
            job = db.execute("SELECT * FROM control_jobs WHERE state = 'queued' ORDER BY id LIMIT 1").fetchone()
            if job is None:
                return False
            db.execute("UPDATE control_jobs SET state = 'running' WHERE id = ?", (job["id"],))
            audit_event(db, job["actor"], "job.running", job["id"])
            job_dict = dict(job)

        try:
            op = job_dict["operation"]
            if op == "executor_restart":
                result = {"service": "ling-executor", "restart_requested": True}
            elif op == "snapshot_create":
                files = self.workspace.all_files()
                result = self._get_backups().create_backup(
                    actor=job_dict["actor"],
                    target="workspace",
                    files=files,
                    note="executor workspace backup",
                    tier="auto",
                )
            elif op == "cleanup":
                result = self._get_backups().cleanup_local()
            elif op == "workspace_check":
                with transaction(self.database) as db:
                    payload = workspace_state(db)
                result = {"files": len(json.loads(payload)), "bytes": len(payload), "sha256": hash_bytes(payload)}
            else:
                raise ValueError("Unknown workspace operation.")
            state = "done"
        except ValueError as error:
            state, result = "failed", {"error": str(error)}
        except (OSError, subprocess.SubprocessError) as error:
            state, result = "failed", {"error": type(error).__name__}

        with transaction(self.database, write=True) as db:
            db.execute(
                "UPDATE control_jobs SET state = ?, result = ? WHERE id = ?",
                (state, json.dumps(result, ensure_ascii=False), job_dict["id"]),
            )
            audit_event(db, job_dict["actor"], f"job.{state}", job_dict["id"])
        if state == "done" and job_dict["operation"] == "executor_restart":
            return "restart"
        return True

    def snapshots(self):
        """List unified workspace backups (independent control_snapshots DB table removed)."""
        return self._get_backups().list_backups(target="workspace")

    def preview_restore(self, backup_id: str):
        loaded = self._get_backups().load_backup(str(backup_id), target_override="workspace")
        source = loaded["files"]
        current, ws_sha = _workspace_snapshot(self.database)
        return {
            "backup_id": loaded["backup_id"],
            "tier": loaded["tier"],
            "workspace_sha256": ws_sha,
            "remove": len(current.keys() - source.keys()),
            "write": sum(current.get(p) != content for p, content in source.items()),
        }

    def restore(self, actor: str, backup_id: str, workspace_sha256: str):
        loaded = self._get_backups().load_backup(str(backup_id), target_override="workspace")
        target = loaded["files"]
        current, before_sha = _workspace_snapshot(self.database)
        if before_sha != workspace_sha256:
            raise ValueError("Workspace changed. Preview the restore again.")
        undo = self._get_backups().create_backup(
            actor=actor,
            target="workspace",
            files=current,
            note=f"pre-restore undo before {loaded['backup_id']}",
            tier="local",
        )
        with transaction(self.database, write=True) as db:
            # Backup creation runs outside this write transaction. Do not
            # overwrite a collaborator's changes made while it was running.
            if hash_bytes(workspace_state(db)) != before_sha:
                raise ValueError("Workspace changed. Preview the restore again.")
            for path in current.keys() - target.keys():
                row = db.execute("SELECT version FROM files WHERE path = ?", (path,)).fetchone()
                db.execute("DELETE FROM files WHERE path = ?", (path,))
                db.execute(
                    "INSERT INTO audit(actor, action, path, version) VALUES (?, 'restore_remove', ?, ?)",
                    (actor, path, row["version"] if row else 0),
                )
            for path, content in target.items():
                if current.get(path) != content:
                    self.workspace._save(db, actor, "restore_write", path, content)
            audit_event(db, actor, "backup.restore", loaded["backup_id"])
        return {
            "ok": True,
            "restored_from": loaded["backup_id"],
            "tier": loaded["tier"],
            "undo_backup_id": undo["backup_id"],
        }

    def export_audit(self, after: int, limit: int):
        if after < 0 or not 1 <= limit <= 100:
            raise ValueError("Use a nonnegative cursor and a limit of 1 to 100.")
        with transaction(self.database) as db:
            rows = db.execute(
                "SELECT body, digest FROM control_events WHERE id > ? ORDER BY id LIMIT ?",
                (after, limit),
            ).fetchall()
        keys = ("id", "time", "actor", "action", "reference", "previous_sha256")
        return {"events": [{**dict(zip(keys, json.loads(row["body"]))), "sha256": row["digest"]} for row in rows]}


def run_executor():
    import fcntl
    import os
    import resource
    import signal
    import threading

    from backup_manager import BackupManager
    from shell_ops import ShellQueue
    from trust_policy import TrustPolicy

    database = Path(os.environ.get("LING_WORKSPACE_DB", "state/workspace.sqlite3"))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    workspace = Workspace(database)
    backups = BackupManager(database)
    trust = TrustPolicy(database)
    workspace.attach_backups(backups)
    control = Control(workspace, backups=backups)

    stopped = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    signal.signal(signal.SIGINT, lambda *_: stopped.set())
    old_umask = os.umask(0o077)
    try:
        lock = database.with_suffix(database.suffix + ".executor.lock").open("a")
    finally:
        os.umask(old_umask)
    with lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        control.recover()
        worker = threading.Thread(target=ShellQueue(control, trust=trust).work, args=(stopped,), name="shell-worker")
        worker.start()
        last_cleanup = 0.0
        try:
            while not stopped.is_set():
                if not worker.is_alive():
                    raise RuntimeError("Shell worker stopped.")
                now_mono = time.monotonic()
                if now_mono - last_cleanup >= 3600:
                    try:
                        backups.cleanup_local()
                    except Exception:
                        pass
                    last_cleanup = now_mono
                try:
                    active = control.execute_next()
                except sqlite3.OperationalError as error:
                    if error.sqlite_errorcode not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                        raise
                    control.recover()
                    active = False
                if active == "restart":
                    return
                stopped.wait(0.15 if active else 2)
        finally:
            stopped.set()
            worker.join()


if __name__ == "__main__":
    run_executor()
