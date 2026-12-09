"""Bounded workspace operations shared by the MCP API and the local executor."""

import hashlib
import json
import sqlite3
import time
from pathlib import Path

from workspace import Workspace, transaction


SCHEMA = """
CREATE TABLE IF NOT EXISTS control_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, operation TEXT NOT NULL,
    state TEXT NOT NULL, result TEXT, created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS control_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT, digest TEXT NOT NULL UNIQUE,
    payload BLOB NOT NULL, created INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS control_events (
    id INTEGER PRIMARY KEY, body TEXT NOT NULL, digest TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS control_executor (
    id INTEGER PRIMARY KEY CHECK (id = 1), heartbeat INTEGER NOT NULL
);
"""
ZERO_HASH = "0" * 64
MAX_SNAPSHOT_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOTS = 12
MAX_QUEUE = 16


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


def workspace_state(db):
    size = db.execute("""SELECT COALESCE(SUM(length(CAST(path AS BLOB)) +
                         length(CAST(content AS BLOB)) + 24), 0) FROM files""").fetchone()[0]
    if size > MAX_SNAPSHOT_BYTES:
        raise ValueError("Workspace exceeds the snapshot size limit.")
    rows = db.execute("SELECT path, version, content FROM files ORDER BY path")
    payload = encoded([list(row) for row in rows])
    if len(payload) > MAX_SNAPSHOT_BYTES:
        raise ValueError("Workspace exceeds the snapshot size limit.")
    return payload


def save_snapshot(db, payload):
    digest = hash_bytes(payload)
    previous = db.execute("SELECT id FROM control_snapshots WHERE digest = ?", (digest,)).fetchone()
    if previous:
        return previous["id"]
    if db.execute("SELECT COUNT(*) FROM control_snapshots").fetchone()[0] >= MAX_SNAPSHOTS:
        raise ValueError("Snapshot limit reached. The owner can prune a snapshot from the terminal.")
    cursor = db.execute("INSERT INTO control_snapshots(digest, payload, created) VALUES (?, ?, ?)",
                        (digest, payload, int(time.time())))
    return cursor.lastrowid


def load_snapshot(db, snapshot_id):
    row = db.execute("SELECT digest, payload FROM control_snapshots WHERE id = ?", (snapshot_id,)).fetchone()
    if row is None or hash_bytes(row["payload"]) != row["digest"]:
        raise ValueError("Snapshot is missing or its checksum failed.")
    return row["payload"]


class Control:
    def __init__(self, workspace: Workspace):
        self.workspace = workspace
        self.database = workspace.database
        with transaction(self.database, write=True) as db:
            db.executescript(SCHEMA)

    def status(self):
        with transaction(self.database) as db:
            row = db.execute("SELECT heartbeat FROM control_executor WHERE id = 1").fetchone()
            queued = db.execute("SELECT COUNT(*) FROM control_jobs WHERE state = 'queued'").fetchone()[0]
            return {"executor_online": bool(row and row[0] >= time.time() - 15), "queued": queued}

    def submit(self, actor, operation):
        if operation not in ("workspace_check", "snapshot_create"):
            raise ValueError("Unknown workspace operation.")
        return self._submit(actor, operation)

    def restart_executor(self, actor):
        return self._submit(actor, "executor_restart")

    def _submit(self, actor, operation):
        now = int(time.time())
        with transaction(self.database, write=True) as db:
            db.execute("DELETE FROM control_jobs WHERE state != 'queued' AND created < ?", (now - 86400,))
            if db.execute("SELECT COUNT(*) FROM control_jobs").fetchone()[0] >= 256:
                raise ValueError("Job history is full. Finished jobs are retained for a day.")
            if db.execute("SELECT COUNT(*) FROM control_jobs WHERE state = 'queued'").fetchone()[0] >= MAX_QUEUE:
                raise ValueError("Job queue is full.")
            cursor = db.execute("INSERT INTO control_jobs(actor, operation, state, created) VALUES (?, ?, 'queued', ?)",
                                (actor, operation, now))
            audit_event(db, actor, "job.submit", cursor.lastrowid)
            return {"id": cursor.lastrowid, "state": "queued"}

    def job(self, actor, job_id):
        with transaction(self.database) as db:
            row = db.execute("SELECT id, operation, state, result, created FROM control_jobs WHERE id = ? AND actor = ?",
                             (job_id, actor)).fetchone()
            if row is None:
                raise ValueError("Job not found.")
            return {**dict(row), "result": json.loads(row["result"]) if row["result"] else None}

    def cancel(self, actor, job_id):
        with transaction(self.database, write=True) as db:
            changed = db.execute("UPDATE control_jobs SET state = 'cancelled' WHERE id = ? AND actor = ? AND state = 'queued'",
                                 (job_id, actor)).rowcount
            if changed != 1:
                raise ValueError("Queued job not found.")
            audit_event(db, actor, "job.cancel", job_id)
            return {"id": job_id, "state": "cancelled"}

    def execute_next(self):
        with transaction(self.database, write=True) as db:
            db.execute("INSERT INTO control_executor VALUES (1, ?) ON CONFLICT(id) DO UPDATE SET heartbeat=excluded.heartbeat",
                       (int(time.time()),))
            job = db.execute("SELECT * FROM control_jobs WHERE state = 'queued' ORDER BY id LIMIT 1").fetchone()
            if job is None:
                return False
            try:
                if job["operation"] == "executor_restart":
                    result = {"service": "ling-executor", "restart_requested": True}
                elif job["operation"] == "snapshot_create":
                    payload = workspace_state(db)
                    result = {"snapshot_id": save_snapshot(db, payload), "sha256": hash_bytes(payload)}
                elif job["operation"] == "workspace_check":
                    payload = workspace_state(db)
                    result = {"files": len(json.loads(payload)), "bytes": len(payload), "sha256": hash_bytes(payload)}
                else:
                    raise ValueError("Unknown workspace operation.")
                state = "done"
            except ValueError as error:
                state, result = "failed", {"error": str(error)}
            db.execute("UPDATE control_jobs SET state = ?, result = ? WHERE id = ?",
                       (state, json.dumps(result), job["id"]))
            audit_event(db, job["actor"], f"job.{state}", job["id"])
            if state == "done" and job["operation"] == "executor_restart":
                return "restart"
            return True

    def snapshots(self):
        with transaction(self.database) as db:
            return [dict(row) for row in db.execute(
                "SELECT id, digest, created, length(payload) AS bytes FROM control_snapshots ORDER BY id DESC")]

    def preview_restore(self, snapshot_id):
        with transaction(self.database) as db:
            source = {path: content for path, _, content in json.loads(load_snapshot(db, snapshot_id))}
            payload = workspace_state(db)
            current = {path: content for path, _, content in json.loads(payload)}
            return {"snapshot_id": snapshot_id, "workspace_sha256": hash_bytes(payload),
                    "remove": len(current.keys() - source.keys()),
                    "write": sum(current.get(path) != content for path, content in source.items())}

    def restore(self, actor, snapshot_id, workspace_sha256):
        with transaction(self.database, write=True) as db:
            target = {path: content for path, _, content in json.loads(load_snapshot(db, snapshot_id))}
            before = workspace_state(db)
            if hash_bytes(before) != workspace_sha256:
                raise ValueError("Workspace changed. Preview the restore again.")
            safety = save_snapshot(db, before)
            current = {path: (version, content) for path, version, content in json.loads(before)}
            for path in current.keys() - target.keys():
                db.execute("DELETE FROM files WHERE path = ?", (path,))
                db.execute("INSERT INTO audit(actor, action, path, version) VALUES (?, 'restore_remove', ?, ?)",
                           (actor, path, current[path][0]))
            for path, content in target.items():
                if path not in current or current[path][1] != content:
                    self.workspace._save(db, actor, "restore_write", path, content)
            audit_event(db, actor, "snapshot.restore", snapshot_id)
            return {"snapshot_id": snapshot_id, "undo_snapshot_id": safety}

    def export_audit(self, after, limit):
        if after < 0 or not 1 <= limit <= 100:
            raise ValueError("Use a nonnegative cursor and a limit of 1 to 100.")
        with transaction(self.database) as db:
            rows = db.execute("SELECT body, digest FROM control_events WHERE id > ? ORDER BY id LIMIT ?",
                              (after, limit)).fetchall()
        keys = ("id", "time", "actor", "action", "reference", "previous_sha256")
        return {"events": [{**dict(zip(keys, json.loads(row["body"]))), "sha256": row["digest"]} for row in rows]}

    def prune_snapshot(self, snapshot_id, expected_sha256):
        with transaction(self.database, write=True) as db:
            count = db.execute("DELETE FROM control_snapshots WHERE id = ? AND digest = ?",
                               (snapshot_id, expected_sha256)).rowcount
            if count != 1:
                raise ValueError("Snapshot ID and checksum did not match.")
            audit_event(db, "local-owner", "snapshot.prune", snapshot_id)


def run_executor():
    import argparse
    import fcntl
    import os
    import resource
    import signal
    import threading

    from shell_ops import ShellQueue

    parser = argparse.ArgumentParser(description="LingServer executor and local snapshot maintenance")
    parser.add_argument("--prune", nargs=2, metavar=("ID", "SHA256"))
    args = parser.parse_args()
    database = Path(os.environ.get("LING_WORKSPACE_DB", "state/workspace.sqlite3"))
    if args.prune:
        Control(Workspace(database)).prune_snapshot(int(args.prune[0]), args.prune[1])
        return
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024,) * 2)
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    control = Control(Workspace(database))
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
        worker = threading.Thread(target=ShellQueue(control).work, args=(stopped,), name="shell-worker")
        worker.start()
        try:
            while not stopped.is_set():
                if not worker.is_alive():
                    raise RuntimeError("Shell worker stopped.")
                try:
                    active = control.execute_next()
                except sqlite3.OperationalError as error:
                    if error.sqlite_errorcode not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                        raise
                    active = False
                if active == "restart":
                    return
                stopped.wait(0.15 if active else 2)
        finally:
            stopped.set()
            worker.join()


if __name__ == "__main__":
    run_executor()
