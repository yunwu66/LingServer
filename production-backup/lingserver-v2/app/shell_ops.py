"""Queued diagnostics, kernel-isolated project jobs, and general commands for LingServer."""

import base64
import json
import os
import re
import selectors
import signal
import sqlite3
import subprocess
import tempfile
import time
from pathlib import Path

from control import audit_event
from shell_sandbox import (
    export_project,
    landlock_abi,
    probe_info,
    profile_file,
    profiles,
    sandbox_command,
)
import trusted_project
from workspace import checked_path, transaction

DIAGNOSTICS = {"pwd", "ls -la", "df -h", "free -m", "ps aux"}
OUTPUT_LIMIT = 16 * 1024
TERMINAL = ("done", "failed", "cancelled", "timed_out", "interrupted")
SCHEMA = """
CREATE TABLE IF NOT EXISTS shell_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT, actor TEXT NOT NULL, command TEXT NOT NULL,
    directory TEXT NOT NULL, profile TEXT NOT NULL, timeout INTEGER NOT NULL,
    state TEXT NOT NULL, output TEXT NOT NULL DEFAULT '', truncated INTEGER NOT NULL DEFAULT 0,
    exit_code INTEGER, created INTEGER NOT NULL, ended INTEGER,
    payload TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS shell_jobs_state ON shell_jobs(state, id);
CREATE TABLE IF NOT EXISTS shell_artifacts (
    job_id INTEGER NOT NULL, path TEXT NOT NULL, data BLOB NOT NULL, sha256 TEXT NOT NULL,
    PRIMARY KEY(job_id, path)
);
CREATE TRIGGER IF NOT EXISTS shell_artifact_cleanup AFTER DELETE ON shell_jobs
BEGIN
    DELETE FROM shell_artifacts WHERE job_id = OLD.id;
END;
CREATE TABLE IF NOT EXISTS shell_policy (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    sandbox_enabled INTEGER NOT NULL, max_seconds INTEGER NOT NULL, generation INTEGER NOT NULL,
    network_enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS shell_worker (
    id INTEGER PRIMARY KEY CHECK (id = 1), sandbox_ready INTEGER NOT NULL, heartbeat INTEGER NOT NULL,
    sandbox_info TEXT NOT NULL DEFAULT '{}'
);
"""
SENSITIVE = re.compile(
    r"""(?i)(Bearer[ \t]+|(?:access[_-]?token|refresh[_-]?token|api[_-]?key|secret|password)"""
    r"""[ \t]*[=:][ \t]*["']?)[^\s"',;]+"""
)


def _ensure_column(db, table: str, column: str, definition: str) -> None:
    cols = {row["name"] for row in db.execute(f"PRAGMA table_info({table})")}
    if column not in cols:
        db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


class ShellQueue:
    def __init__(self, control):
        self.control = control
        self.workspace = control.workspace
        self.database = control.database
        with transaction(self.database, write=True) as db:
            db.executescript(SCHEMA)
            _ensure_column(db, "shell_jobs", "payload", "TEXT NOT NULL DEFAULT ''")
            _ensure_column(db, "shell_policy", "network_enabled", "INTEGER NOT NULL DEFAULT 1")
            _ensure_column(db, "shell_worker", "sandbox_info", "TEXT NOT NULL DEFAULT '{}'")
            db.execute(
                "INSERT OR IGNORE INTO shell_policy(id, sandbox_enabled, max_seconds, generation, network_enabled) "
                "VALUES (1, 0, 45, 0, 1)"
            )

    @staticmethod
    def _policy(db):
        row = db.execute(
            "SELECT sandbox_enabled, max_seconds, generation, network_enabled FROM shell_policy WHERE id = 1"
        ).fetchone()
        worker = db.execute(
            "SELECT sandbox_ready, heartbeat, sandbox_info FROM shell_worker WHERE id = 1"
        ).fetchone()
        ready = bool(worker and worker["sandbox_ready"] and worker["heartbeat"] >= time.time() - 130)
        isolation = {}
        if worker and worker["sandbox_info"]:
            try:
                isolation = json.loads(worker["sandbox_info"])
            except ValueError:
                isolation = {}
        return {
            "sandbox_enabled": bool(row["sandbox_enabled"]),
            "sandbox_ready": ready,
            "network_enabled": bool(row["network_enabled"]),
            "max_seconds": row["max_seconds"],
            "generation": row["generation"],
            "isolation": isolation,
        }

    def policy(self):
        with transaction(self.database) as db:
            return self._policy(db)

    def set_policy(self, actor, enabled, max_seconds, expected_generation, network_enabled=None):
        if not 5 <= max_seconds <= 120:
            raise ValueError("Use a sandbox timeout between 5 and 120 seconds.")
        with transaction(self.database, write=True) as db:
            current = self._policy(db)
            if enabled and not current["sandbox_ready"]:
                raise ValueError("The executor has not verified an isolated project environment.")
            net_value = current["network_enabled"] if network_enabled is None else bool(network_enabled)
            changed = db.execute(
                "UPDATE shell_policy SET sandbox_enabled = ?, max_seconds = ?, network_enabled = ?, "
                "generation = generation + 1 WHERE id = 1 AND generation = ?",
                (int(bool(enabled)), max_seconds, int(net_value), expected_generation),
            ).rowcount
            if changed != 1:
                raise ValueError("Execution policy changed. Read the current generation.")
            if not enabled:
                for row in db.execute(
                    "SELECT id, actor, state FROM shell_jobs "
                    "WHERE (command IN ('project.test','package.install') "
                    "OR command LIKE 'shell.run%' OR command LIKE 'project.run%') "
                    "AND state IN ('queued','running')"
                ).fetchall():
                    self._cancel(db, row, actor)
            result = self._policy(db)
            audit_event(db, actor, "shell.policy", result["generation"])
            return result

    def _enqueue(self, db, *, actor, command, directory, profile, timeout, payload, action_label):
        now = int(time.time())
        heartbeat = db.execute("SELECT heartbeat FROM control_executor WHERE id = 1").fetchone()
        if not heartbeat or heartbeat[0] < now - 15:
            raise ValueError("Executor is offline.")
        db.execute("DELETE FROM shell_jobs WHERE ended < ?", (now - 86400,))
        if db.execute("SELECT count(*) FROM shell_jobs").fetchone()[0] >= 128:
            raise ValueError("Shell job history is full.")
        if db.execute(
            "SELECT count(*) FROM shell_jobs WHERE state IN ('queued','running','cancelling')"
        ).fetchone()[0] >= 8:
            raise ValueError("Shell queue is full.")
        job_id = db.execute(
            "INSERT INTO shell_jobs(actor,command,directory,profile,timeout,state,created,payload) "
            "VALUES (?,?,?,?,?,'queued',?,?)",
            (actor, command, directory, profile, timeout, now, payload),
        ).lastrowid
        audit_event(db, actor, f"shell.submit:{action_label}", job_id)
        return {"id": job_id, "state": "queued"}

    def submit_run(
        self,
        actor,
        command,
        *,
        args=None,
        runtime="bash",
        directory="",
        workdir="",
        network=True,
        timeout=0,
    ):
        if not trusted_project.authorized(actor):
            raise ValueError("This OAuth client is not approved for isolated shell execution.")
        with transaction(self.database, write=True) as db:
            policy = self._policy(db)
            if not policy["sandbox_enabled"]:
                raise ValueError("Isolated execution is disabled by execution policy.")
            if not policy["sandbox_ready"]:
                raise ValueError("The executor cannot verify kernel isolation.")
            spec = trusted_project.validate_run_spec(
                command,
                args=args,
                runtime=runtime,
                directory=directory,
                workdir=workdir,
                network=network,
                timeout=timeout,
                max_seconds=policy["max_seconds"],
            )
            return self._enqueue(
                db,
                actor=actor,
                command=f"shell.run:{spec['runtime']}",
                directory=spec["directory"],
                profile="",
                timeout=spec["timeout"],
                payload=json.dumps(spec, ensure_ascii=False),
                action_label=f"shell.run:{spec['runtime']}",
            )

    def submit(self, actor, command, directory="", profile=""):
        command = command.strip()
        if directory:
            checked_path(directory)
        is_trusted = trusted_project.is_project_operation(command)
        is_general = trusted_project.is_general_run(command)
        if is_trusted:
            if not trusted_project.authorized(actor):
                raise ValueError("This OAuth client is not approved for project or general shell execution.")
            mode, _, _, _ = trusted_project.parse(command)
            if not is_general and not directory:
                raise ValueError("Provide a workspace project directory.")
            if bool(profile) != (mode == "project.deps"):
                raise ValueError("An offline profile is required only for project.deps.")
        else:
            if command not in DIAGNOSTICS | {"project.test", "package.install"}:
                raise ValueError("Choose a listed diagnostic or project operation.")
            if command not in {"project.test", "ls -la"} and directory:
                raise ValueError("This operation does not take a workspace directory.")
            if (profile and command in DIAGNOSTICS) or (command == "package.install" and not profile):
                raise ValueError("A profile is allowed for project.test and required for package.install.")
        if profile:
            (trusted_project.project_profile if is_trusted else profile_file)(profile)
        with transaction(self.database, write=True) as db:
            policy = self._policy(db)
            if (not is_trusted and command not in DIAGNOSTICS) or is_general:
                if not policy["sandbox_enabled"]:
                    raise ValueError("Isolated project and shell jobs are disabled by execution policy.")
                if not policy["sandbox_ready"]:
                    raise ValueError("The executor cannot verify kernel isolation.")
            timeout = 4 if command in DIAGNOSTICS else policy["max_seconds"]
            action = command.split(maxsplit=1)[0] if is_trusted else command
            return self._enqueue(
                db,
                actor=actor,
                command=command,
                directory=directory,
                profile=profile,
                timeout=timeout,
                payload="",
                action_label=action,
            )

    @staticmethod
    def _owned(db, actor, job_id):
        row = db.execute("SELECT * FROM shell_jobs WHERE id = ? AND actor = ?", (job_id, actor)).fetchone()
        if row is None:
            raise ValueError("Shell job not found.")
        return row

    def status(self, actor, job_id):
        with transaction(self.database) as db:
            row = self._owned(db, actor, job_id)
            fields = ("id", "command", "state", "exit_code", "created", "ended")
            return {field: row[field] for field in fields}

    def output(self, actor, job_id, offset=0):
        with transaction(self.database) as db:
            row = self._owned(db, actor, job_id)
            if not 0 <= offset <= len(row["output"]):
                raise ValueError("Use a valid output offset.")
            result = {
                "id": job_id, "state": row["state"], "output": row["output"][offset:],
                "next_offset": len(row["output"]), "truncated": bool(row["truncated"]),
                "exit_code": row["exit_code"],
            }
            if trusted_project.is_project_operation(row["command"]):
                result["artifacts"] = [dict(item) for item in db.execute(
                    "SELECT path, length(data) AS size, sha256 FROM shell_artifacts WHERE job_id = ? ORDER BY path",
                    (job_id,),
                )]
            return result

    def artifact(self, actor, job_id, path, offset=0):
        path = checked_path(path)
        if not 0 <= offset <= trusted_project.ARTIFACT_BYTES:
            raise ValueError("Use a valid artifact byte offset.")
        with transaction(self.database) as db:
            self._owned(db, actor, job_id)
            item = db.execute(
                "SELECT length(data) AS size, sha256, substr(data, ?, ?) AS page FROM shell_artifacts "
                "WHERE job_id = ? AND path = ?",
                (offset + 1, trusted_project.ARTIFACT_PAGE, job_id, path),
            ).fetchone()
            if item is None or not 0 <= offset <= item["size"]:
                raise ValueError("Artifact or byte offset not found.")
            end = offset + len(item["page"])
            return {
                "id": job_id, "path": path, "size": item["size"], "sha256": item["sha256"],
                "data_base64": base64.b64encode(item["page"]).decode("ascii"),
                "next_offset": end, "complete": end == item["size"],
            }

    @staticmethod
    def _cancel(db, row, actor):
        if row["state"] == "queued":
            state, ended = "cancelled", int(time.time())
        elif row["state"] == "running":
            state, ended = "cancelling", None
        else:
            return {"id": row["id"], "state": row["state"]}
        db.execute("UPDATE shell_jobs SET state = ?, ended = ? WHERE id = ?", (state, ended, row["id"]))
        audit_event(db, actor, f"shell.{state}", row["id"])
        return {"id": row["id"], "state": state}

    def cancel(self, actor, job_id):
        with transaction(self.database, write=True) as db:
            return self._cancel(db, self._owned(db, actor, job_id), actor)

    def process_list(self, actor):
        with transaction(self.database) as db:
            return [dict(row) for row in db.execute(
                "SELECT id, command, state, created FROM shell_jobs WHERE actor = ? "
                "AND state IN ('queued','running','cancelling') ORDER BY id", (actor,)
            )]

    def service_status(self):
        status = self.control.status()
        policy = self.policy()
        return {
            "services": {
                "ling-mcp": "responding",
                "ling-executor": "online" if status["executor_online"] else "offline",
            },
            "workspace_jobs_queued": status["queued"],
            "sandbox_enabled": policy["sandbox_enabled"],
            "sandbox_ready": policy["sandbox_ready"],
            "network_enabled": policy["network_enabled"],
            "isolation_backend": policy["isolation"].get("backend", "none"),
        }

    def package_profiles(self):
        policy = self.policy()
        return {
            "profiles": profiles(),
            "project_profiles": trusted_project.available_profiles(),
            "sandbox_enabled": policy["sandbox_enabled"],
            "sandbox_ready": policy["sandbox_ready"],
            "network_enabled": policy["network_enabled"],
        }

    def recover(self):
        with transaction(self.database, write=True) as db:
            for row in db.execute("SELECT id, actor, state FROM shell_jobs WHERE state IN ('running','cancelling')"):
                state = "cancelled" if row["state"] == "cancelling" else "interrupted"
                db.execute("UPDATE shell_jobs SET state = ?, ended = ? WHERE id = ?", (state, int(time.time()), row["id"]))
                audit_event(db, row["actor"], f"shell.{state}", row["id"])

    def _claim(self):
        with transaction(self.database) as db:
            row = db.execute("SELECT * FROM shell_jobs WHERE state = 'queued' ORDER BY id LIMIT 1").fetchone()
        if row is None:
            return None
        with transaction(self.database, write=True) as db:
            changed = db.execute(
                "UPDATE shell_jobs SET state = 'running' WHERE id = ? AND state = 'queued'", (row["id"],)
            ).rowcount
            if changed != 1:
                return None
            audit_event(db, row["actor"], "shell.running", row["id"])
        return row

    def _state(self, job_id):
        with transaction(self.database) as db:
            return db.execute("SELECT state FROM shell_jobs WHERE id = ?", (job_id,)).fetchone()[0]

    def _save_output(self, job_id, output, truncated):
        with transaction(self.database, write=True) as db:
            db.execute("UPDATE shell_jobs SET output = ?, truncated = ? WHERE id = ?", (output, truncated, job_id))

    def _finish(self, job, state, code, output, truncated, artifacts=()):
        with transaction(self.database, write=True) as db:
            current = self._owned(db, job["actor"], job["id"])["state"]
            if current == "cancelling":
                state = "cancelled"
            db.execute(
                "UPDATE shell_jobs SET state = ?, exit_code = ?, output = ?, truncated = ?, ended = ? WHERE id = ?",
                (state, code, output, truncated, int(time.time()), job["id"]),
            )
            if state == "done" and artifacts:
                db.executemany(
                    "INSERT INTO shell_artifacts(job_id, path, data, sha256) VALUES (?, ?, ?, ?)",
                    ((job["id"], path, data, sha256) for path, data, sha256 in artifacts),
                )
            audit_event(db, job["actor"], f"shell.{state}", job["id"])

    def _run(self, argv, job, stopping, *, cwd=None, env=None, preexec_fn=None):
        output = bytearray()
        truncated = False
        published = "", False
        cutoff = time.monotonic() + job["timeout"]
        state, code = "failed", None

        def output_text(*, final=False):
            data = bytes(output)
            if truncated or not final:
                data = data[:data.rfind(b"\n") + 1]
            return SENSITIVE.sub(r"\1[REDACTED]", data.decode("utf-8", "replace"))

        if os.geteuid() == 0:
            raise ValueError("OS commands require a non-root LingServer executor.")
        with subprocess.Popen(
            argv,
            cwd=cwd if cwd is not None else self.database.resolve().parent,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            preexec_fn=preexec_fn,
            env=env if env is not None else {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
        ) as process, selectors.DefaultSelector() as poller:
            poller.register(process.stdout, selectors.EVENT_READ)
            try:
                while True:
                    if stopping.is_set() or self._state(job["id"]) == "cancelling":
                        state = "interrupted"
                        break
                    if time.monotonic() >= cutoff:
                        state = "timed_out"
                        break
                    if not poller.select(0.25):
                        continue
                    chunk = os.read(process.stdout.fileno(), 4096)
                    if not chunk:
                        poller.unregister(process.stdout)
                        while process.poll() is None and time.monotonic() < cutoff:
                            if stopping.wait(0.1) or self._state(job["id"]) == "cancelling":
                                state = "interrupted"
                                break
                        else:
                            code = process.poll()
                            state = "timed_out" if code is None else "done" if code == 0 else "failed"
                        break
                    remaining = OUTPUT_LIMIT - len(output)
                    output.extend(chunk[:remaining])
                    truncated |= len(chunk) > remaining
                    public = output_text()
                    if (public, truncated) != published:
                        self._save_output(job["id"], public, truncated)
                        published = public, truncated
            finally:
                if process.returncode is None or cwd is not None:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait()
        return state, code, output_text(final=True), truncated

    def execute_next(self, stopping):
        job = self._claim()
        if job is None:
            return False
        command = job["command"]
        artifacts = ()
        try:
            if stopping.is_set() or self._state(job["id"]) == "cancelling":
                result = ("interrupted", None, "", False)
            elif command in {"pwd", "ls -la", "ps aux"}:
                if command == "pwd":
                    output = "/workspace/development\n"
                elif command == "ls -la":
                    output = json.dumps(self.workspace.list(job["directory"]), ensure_ascii=False) + "\n"
                else:
                    output = json.dumps(self.process_list(job["actor"]), ensure_ascii=False) + "\n"
                data = output.encode("utf-8")
                result = ("done", 0, data[:OUTPUT_LIMIT].decode("utf-8", "ignore"), len(data) > OUTPUT_LIMIT)
            elif command == "df -h":
                result = self._run(["/usr/bin/df", "-h", "--", "."], job, stopping)
            elif command == "free -m":
                result = self._run(["/usr/bin/free", "-m"], job, stopping)
            elif trusted_project.is_project_operation(command):
                if not trusted_project.authorized(job["actor"]):
                    raise ValueError("This OAuth client is no longer approved for project or shell execution.")
                policy = self.policy()
                is_general = trusted_project.is_general_run(command)
                if is_general and (not policy["sandbox_enabled"] or not policy["sandbox_ready"]):
                    raise ValueError("Isolated shell execution requires an enabled, verified kernel sandbox.")
                use_kernel_sandbox = bool(policy["sandbox_ready"] or (os.geteuid() != 0 and landlock_abi() >= 4))
                if is_general and not use_kernel_sandbox:
                    raise ValueError("Kernel isolation is unavailable for general shell commands.")
                with tempfile.TemporaryDirectory(prefix="ling-isolated-job-") as staging_str:
                    staging = Path(staging_str)
                    project = staging / "project"
                    project.mkdir(mode=0o700)
                    if command.startswith("project.exec"):
                        export_project(self.database, job["directory"], project)
                    elif is_general and job["directory"]:
                        export_project(self.database, job["directory"], project, allow_empty=True)
                    output_directory = project / "artifacts"
                    output_directory.mkdir(mode=0o700, exist_ok=True)
                    argv, env, run_cwd, preexec_fn = trusted_project.launch(
                        self.database,
                        job,
                        project,
                        staging,
                        policy_network_enabled=policy["network_enabled"],
                        use_kernel_sandbox=use_kernel_sandbox,
                    )
                    result = self._run(argv, job, stopping, cwd=run_cwd, env=env, preexec_fn=preexec_fn)
                    if result[0] == "done":
                        artifacts, incomplete = trusted_project.collect_artifacts(output_directory)
                        if incomplete:
                            notice = "\n[Artifact export reached its file or byte limit.]\n"
                            state, code, output, truncated = result
                            result = (state, code, output[:OUTPUT_LIMIT - len(notice)] + notice, True)
            else:
                policy = self.policy()
                if not policy["sandbox_ready"]:
                    raise ValueError("The executor cannot verify project isolation.")
                backend = policy["isolation"].get("backend", "none")
                with tempfile.TemporaryDirectory(prefix="ling-project-") as staging_str:
                    staging = Path(staging_str)
                    project = staging / "project"
                    project.mkdir(mode=0o755)
                    if command == "project.test":
                        export_project(self.database, job["directory"], project)
                    else:
                        project.chmod(0o755)
                    mode = "test" if command == "project.test" else "packages"
                    argv, env, run_cwd, preexec_fn = sandbox_command(
                        project,
                        mode,
                        job["profile"],
                        job["timeout"],
                        staging=staging,
                        backend="bwrap" if backend == "bwrap" else "landlock",
                    )
                    result = self._run(argv, job, stopping, cwd=run_cwd, env=env, preexec_fn=preexec_fn)
        except (OSError, ValueError) as error:
            message = str(error) if isinstance(error, ValueError) else f"Unable to start the operation: {error}"
            result = ("failed", None, message + "\n", False)
        self._finish(job, *result, artifacts=artifacts)
        return True

    def work(self, stopping):
        self.recover()
        info = probe_info()
        sandbox_ready = int(bool(info.get("ready")))
        info_json = json.dumps(info, ensure_ascii=False, separators=(",", ":"))
        heartbeat = 0
        while not stopping.is_set():
            try:
                now = int(time.time())
                if now - heartbeat >= 5:
                    with transaction(self.database, write=True) as db:
                        db.execute(
                            "INSERT INTO shell_worker(id, sandbox_ready, heartbeat, sandbox_info) "
                            "VALUES (1, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                            "sandbox_ready = excluded.sandbox_ready, "
                            "heartbeat = excluded.heartbeat, "
                            "sandbox_info = excluded.sandbox_info",
                            (sandbox_ready, now, info_json),
                        )
                    heartbeat = now
                active = self.execute_next(stopping)
            except sqlite3.OperationalError as error:
                if error.sqlite_errorcode not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                    raise
                self.recover()
                active = False
            stopping.wait(0.05 if active else 0.25)
