from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from workspace import transaction


DEFAULT_SERVICES = ("ling-mcp", "ling-oauth", "ling-caddy", "ling-tunnel")
VALID_STREAMS = ("stdout", "stderr")
L3_ACTIONS = ("restart_service", "reload_caddy", "reread_supervisor")
APPROVAL_WINDOW = 600
MAX_PENDING_PER_CLIENT = 5
MAX_LOG_LINES = 200
MAX_LOG_READ_BYTES = 64 * 1024
MAX_LOG_OUTPUT_CHARS = 32 * 1024
COMMAND_TIMEOUT = 15

SCHEMA = """
CREATE TABLE IF NOT EXISTS l3_requests (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    reason TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    approval_digest TEXT,
    approved_at INTEGER,
    executed_at INTEGER,
    result_json TEXT
);
CREATE INDEX IF NOT EXISTS l3_requests_client_status ON l3_requests(client_id, status);
CREATE TABLE IF NOT EXISTS ops_audit (
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    actor TEXT NOT NULL,
    level TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    request_id TEXT NOT NULL DEFAULT '',
    outcome TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
"""

REDACT_PATTERNS = (
    (re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(Authorization\s*[:=]\s*(?:Basic|Bearer)?\s*)[^\s,;\"']+"), r"\1[REDACTED]"),
    (
        re.compile(
            r"(?i)((?:access_token|refresh_token|client_secret|approval_token|password|secret)\s*[:=]\s*[\"']?)[^\s\"',;&}]+"
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"(?i)([?&](?:code|token|access_token|refresh_token)=)[^&\s\"']+"), r"\1[REDACTED]"),
)

STATUS_LINE_RE = re.compile(r"^([A-Za-z0-9_.:-]+)\s+([A-Z]+)\s*(.*)$")


@dataclass(frozen=True)
class CommandOutput:
    returncode: int
    stdout: str
    stderr: str


Runner = Callable[[list[str], int], CommandOutput]


def default_runner(argv: list[str], timeout: int = COMMAND_TIMEOUT) -> CommandOutput:
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            shell=False,
            check=False,
        )
        return CommandOutput(completed.returncode, completed.stdout, completed.stderr)
    except FileNotFoundError as exc:
        return CommandOutput(127, "", f"Command not found: {exc.filename or argv[0]}")
    except subprocess.TimeoutExpired:
        return CommandOutput(124, "", f"Command timed out after {timeout}s.")


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def redact_text(text: str) -> str:
    cleaned = text
    for pattern, replacement in REDACT_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    return cleaned


def parse_allowed_services() -> tuple[str, ...]:
    raw = os.environ.get("LING_OPS_SERVICES", "").strip()
    if not raw:
        return DEFAULT_SERVICES
    services = tuple(item.strip() for item in raw.split(",") if item.strip())
    return services or DEFAULT_SERVICES


def parse_log_map() -> dict[str, str]:
    raw = os.environ.get("LING_LOG_MAP", "").strip()
    if not raw:
        return {}
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("LING_LOG_MAP must be a JSON object.")
    return {str(k): str(v) for k, v in data.items()}


def parse_supervisor_status(output: str, allowed: set[str]) -> list[dict]:
    entries = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = STATUS_LINE_RE.match(line)
        if not match:
            continue
        name, state, detail = match.groups()
        if name in allowed:
            entries.append({"service": name, "state": state, "detail": detail.strip()})
    return entries


class OpsManager:
    def __init__(
        self,
        database: Path | None = None,
        *,
        log_dir: Path | None = None,
        allowed_services: tuple[str, ...] | None = None,
        supervisor_conf: str | None = None,
        caddyfile: str | None = None,
        log_map: dict[str, str] | None = None,
        runner: Runner | None = None,
    ):
        self.database = database or Path(os.environ.get("LING_OPS_DB", "state/ops.sqlite3"))
        self.log_dir = log_dir or Path(os.environ.get("LING_LOG_DIR", "/var/log/supervisor"))
        self.allowed_services = allowed_services or parse_allowed_services()
        self.supervisor_conf = supervisor_conf if supervisor_conf is not None else os.environ.get("LING_SUPERVISOR_CONF", "").strip()
        self.caddyfile = caddyfile if caddyfile is not None else os.environ.get("LING_CADDYFILE", "").strip()
        self.log_map = log_map if log_map is not None else parse_log_map()
        self.runner = runner or default_runner
        self.database.parent.mkdir(parents=True, exist_ok=True)
        with transaction(self.database, write=True) as db:
            db.executescript(SCHEMA)

    def _supervisorctl(self, *args: str) -> list[str]:
        cmd = ["supervisorctl"]
        if self.supervisor_conf:
            cmd.extend(["-c", self.supervisor_conf])
        cmd.extend(args)
        return cmd

    def _audit(
        self,
        db,
        *,
        actor: str,
        level: str,
        action: str,
        target: str,
        outcome: str,
        request_id: str = "",
        detail: str = "",
    ):
        db.execute(
            "INSERT INTO ops_audit(actor, level, action, target, request_id, outcome, detail) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (actor, level, action, target, request_id, outcome, detail[:1000]),
        )

    def _check_service(self, service: str) -> str:
        if service not in self.allowed_services:
            raise ValueError(f"Service '{service}' is not in the allowed list: {', '.join(self.allowed_services)}")
        return service

    def status(self, actor: str, service: str = "") -> dict:
        targets = [self._check_service(service)] if service else list(self.allowed_services)
        result = self.runner(self._supervisorctl("status", *targets), COMMAND_TIMEOUT)
        parsed = parse_supervisor_status(result.stdout, set(targets))
        # supervisorctl status returns exit code 3 when any service is not RUNNING;
        # treat parsed output as valid unless stdout is empty and returncode is non-zero.
        if result.returncode != 0 and not parsed:
            err = redact_text((result.stderr or result.stdout or f"supervisorctl exited with {result.returncode}").strip())
            with transaction(self.database, write=True) as db:
                self._audit(
                    db, actor=actor, level="L2", action="ops_status",
                    target=service or "*", outcome="error", detail=err,
                )
            raise RuntimeError(f"Failed to read service status: {err}")
        with transaction(self.database, write=True) as db:
            self._audit(
                db, actor=actor, level="L2", action="ops_status",
                target=service or "*", outcome="ok", detail=f"returned {len(parsed)} service(s)",
            )
        return {
            "ok": True,
            "checked_at": int(time.time()),
            "allowed_services": list(self.allowed_services),
            "services": parsed,
        }

    def _resolve_log_file(self, service: str, stream: str) -> Path:
        key = f"{service}:{stream}"
        if key in self.log_map:
            pinned = Path(self.log_map[key]).resolve()
            if not pinned.is_file():
                raise ValueError(f"Configured log file for {key} does not exist.")
            return pinned

        base = self.log_dir.resolve()
        if not base.is_dir():
            raise ValueError("Configured log directory does not exist.")
        suffixes = ("err.log", "stderr.log") if stream == "stderr" else ("out.log", "stdout.log")
        candidates = [
            base / f"{service}.{suffix}" for suffix in suffixes
        ] + [
            base / f"{service}-{suffix}" for suffix in suffixes
        ] + [
            base / f"{service}_{suffix}" for suffix in suffixes
        ]
        for candidate in candidates:
            if not candidate.exists():
                continue
            resolved = candidate.resolve()
            if not resolved.is_relative_to(base):
                raise ValueError("Log path escapes the allowed log directory.")
            if resolved.is_file():
                return resolved
        raise ValueError(f"No {stream} log file found for service '{service}'.")

    def read_logs(self, actor: str, service: str, stream: str = "stderr", lines: int = 80) -> dict:
        self._check_service(service)
        if stream not in VALID_STREAMS:
            raise ValueError(f"Stream must be one of: {', '.join(VALID_STREAMS)}")
        if not isinstance(lines, int) or lines < 1 or lines > MAX_LOG_LINES:
            raise ValueError(f"lines must be an integer between 1 and {MAX_LOG_LINES}.")

        log_path = self._resolve_log_file(service, stream)
        size = log_path.stat().st_size
        with log_path.open("rb") as handle:
            if size > MAX_LOG_READ_BYTES:
                handle.seek(size - MAX_LOG_READ_BYTES)
                raw = handle.read()
                _, _, raw = raw.partition(b"\n")
            else:
                raw = handle.read()

        text = raw.decode("utf-8", errors="replace")
        selected = text.splitlines()[-lines:]
        joined = redact_text("\n".join(selected))
        truncated = False
        if len(joined) > MAX_LOG_OUTPUT_CHARS:
            joined = joined[-MAX_LOG_OUTPUT_CHARS:]
            truncated = True

        with transaction(self.database, write=True) as db:
            self._audit(
                db, actor=actor, level="L2", action="ops_logs",
                target=f"{service}:{stream}", outcome="ok", detail=f"lines={len(selected)}",
            )
        return {
            "service": service,
            "stream": stream,
            "file": log_path.name,
            "lines_returned": len(selected),
            "truncated": truncated,
            "content": joined,
        }

    def audit_entries(self, actor: str, limit: int = 50) -> dict:
        if not isinstance(limit, int) or limit < 1 or limit > 100:
            raise ValueError("limit must be an integer between 1 and 100.")
        with transaction(self.database) as db:
            rows = [dict(row) for row in db.execute("SELECT * FROM ops_audit ORDER BY id DESC LIMIT ?", (limit,))]
        return {"count": len(rows), "entries": rows}

    def _validate_l3(self, action: str, target: str) -> tuple[str, str]:
        if action not in L3_ACTIONS:
            raise ValueError(f"Unsupported L3 action '{action}'. Allowed: {', '.join(L3_ACTIONS)}")
        if action == "restart_service":
            self._check_service(target)
            return action, target
        if action == "reload_caddy":
            if target not in ("", "ling-caddy"):
                raise ValueError("reload_caddy target must be empty or 'ling-caddy'.")
            return action, "ling-caddy"
        if target not in ("", "supervisor"):
            raise ValueError("reread_supervisor target must be empty or 'supervisor'.")
        return action, "supervisor"

    def request_l3(self, actor: str, action: str, target: str = "", reason: str = "") -> dict:
        action, target = self._validate_l3(action, target)
        clean_reason = reason.strip()[:300]
        if not clean_reason:
            raise ValueError("A non-empty reason is required for L3 operations.")
        now = int(time.time())
        request_id = secrets.token_hex(8)
        expires_at = now + APPROVAL_WINDOW
        with transaction(self.database, write=True) as db:
            db.execute(
                "UPDATE l3_requests SET status = 'expired' WHERE status IN ('pending', 'approved') AND expires_at <= ?",
                (now,),
            )
            pending = db.execute(
                "SELECT count(*) FROM l3_requests WHERE client_id = ? AND status IN ('pending', 'approved')",
                (actor,),
            ).fetchone()[0]
            if pending >= MAX_PENDING_PER_CLIENT:
                raise ValueError("Too many pending L3 requests for this client.")
            db.execute(
                """
                INSERT INTO l3_requests(id, client_id, action, target, reason, status, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, 'pending', ?, ?)
                """,
                (request_id, actor, action, target, clean_reason, now, expires_at),
            )
            self._audit(
                db, actor=actor, level="L3", action=f"request:{action}",
                target=target, request_id=request_id, outcome="pending", detail=clean_reason,
            )
        return {
            "request_id": request_id,
            "status": "pending",
            "action": action,
            "target": target,
            "reason": clean_reason,
            "expires_at": expires_at,
            "next_step": f"Owner must approve this request via: python ops.py approve {request_id}",
        }

    def request_status(self, actor: str, request_id: str) -> dict:
        now = int(time.time())
        with transaction(self.database, write=True) as db:
            db.execute(
                "UPDATE l3_requests SET status = 'expired' WHERE id = ? AND status IN ('pending', 'approved') AND expires_at <= ?",
                (request_id, now),
            )
            row = db.execute(
                "SELECT id, action, target, reason, status, created_at, expires_at, approved_at, executed_at, result_json "
                "FROM l3_requests WHERE id = ? AND client_id = ?",
                (request_id, actor),
            ).fetchone()
            if row is None:
                raise ValueError("L3 request not found.")
        return {
            "request_id": row["id"],
            "action": row["action"],
            "target": row["target"],
            "reason": row["reason"],
            "status": row["status"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "approved_at": row["approved_at"],
            "executed_at": row["executed_at"],
            "result": json.loads(row["result_json"]) if row["result_json"] else None,
        }

    def approve_request(self, request_id: str) -> dict:
        now = int(time.time())
        token = secrets.token_urlsafe(24)
        with transaction(self.database, write=True) as db:
            db.execute(
                "UPDATE l3_requests SET status = 'expired' WHERE id = ? AND status = 'pending' AND expires_at <= ?",
                (request_id, now),
            )
            row = db.execute(
                "SELECT id, client_id, action, target, status, expires_at FROM l3_requests WHERE id = ?",
                (request_id,),
            ).fetchone()
            if row is None or row["status"] != "pending":
                raise ValueError("Request missing, expired, or no longer pending.")
            db.execute(
                "UPDATE l3_requests SET status = 'approved', approval_digest = ?, approved_at = ? WHERE id = ?",
                (digest(token), now, request_id),
            )
            self._audit(
                db, actor="owner", level="L3", action=f"approve:{row['action']}",
                target=row["target"], request_id=request_id, outcome="approved",
                detail=f"client={row['client_id']}",
            )
        return {
            "request_id": request_id,
            "action": row["action"],
            "target": row["target"],
            "approval_token": token,
            "expires_at": row["expires_at"],
        }

    def deny_request(self, request_id: str) -> dict:
        now = int(time.time())
        with transaction(self.database, write=True) as db:
            row = db.execute(
                "SELECT id, client_id, action, target, status FROM l3_requests WHERE id = ?",
                (request_id,),
            ).fetchone()
            if row is None or row["status"] not in ("pending", "approved"):
                raise ValueError("Request missing or already finalized.")
            db.execute(
                "UPDATE l3_requests SET status = 'denied', approval_digest = NULL, executed_at = ? WHERE id = ?",
                (now, request_id),
            )
            self._audit(
                db, actor="owner", level="L3", action=f"deny:{row['action']}",
                target=row["target"], request_id=request_id, outcome="denied",
                detail=f"client={row['client_id']}",
            )
        return {"request_id": request_id, "status": "denied"}

    def list_pending(self) -> list[dict]:
        now = int(time.time())
        with transaction(self.database, write=True) as db:
            db.execute(
                "UPDATE l3_requests SET status = 'expired' WHERE status IN ('pending', 'approved') AND expires_at <= ?",
                (now,),
            )
            rows = db.execute(
                "SELECT id, client_id, action, target, reason, status, expires_at "
                "FROM l3_requests WHERE status IN ('pending', 'approved') ORDER BY expires_at"
            )
            return [
                {
                    "request_id": row["id"],
                    "client_id": row["client_id"],
                    "action": row["action"],
                    "target": row["target"],
                    "reason": row["reason"],
                    "status": row["status"],
                    "remaining_seconds": max(0, row["expires_at"] - now),
                }
                for row in rows
            ]

    def _run_l3_action(self, action: str, target: str) -> dict:
        if action == "restart_service":
            out = self.runner(self._supervisorctl("restart", target), COMMAND_TIMEOUT)
            return {
                "ok": out.returncode == 0,
                "returncode": out.returncode,
                "stdout": redact_text(out.stdout.strip())[:2000],
                "stderr": redact_text(out.stderr.strip())[:2000],
            }
        if action == "reload_caddy":
            if self.caddyfile:
                validate = self.runner(["caddy", "validate", "--config", self.caddyfile], COMMAND_TIMEOUT)
                if validate.returncode != 0:
                    return {
                        "ok": False,
                        "stage": "validate",
                        "returncode": validate.returncode,
                        "stdout": redact_text(validate.stdout.strip())[:2000],
                        "stderr": redact_text(validate.stderr.strip())[:2000],
                    }
                reload_out = self.runner(["caddy", "reload", "--config", self.caddyfile], COMMAND_TIMEOUT)
                return {
                    "ok": reload_out.returncode == 0,
                    "stage": "reload",
                    "returncode": reload_out.returncode,
                    "stdout": redact_text(reload_out.stdout.strip())[:2000],
                    "stderr": redact_text(reload_out.stderr.strip())[:2000],
                }
            out = self.runner(self._supervisorctl("restart", "ling-caddy"), COMMAND_TIMEOUT)
            return {
                "ok": out.returncode == 0,
                "stage": "supervisor_restart",
                "returncode": out.returncode,
                "stdout": redact_text(out.stdout.strip())[:2000],
                "stderr": redact_text(out.stderr.strip())[:2000],
            }
        reread = self.runner(self._supervisorctl("reread"), COMMAND_TIMEOUT)
        if reread.returncode != 0:
            return {
                "ok": False,
                "stage": "reread",
                "returncode": reread.returncode,
                "stdout": redact_text(reread.stdout.strip())[:2000],
                "stderr": redact_text(reread.stderr.strip())[:2000],
            }
        update = self.runner(self._supervisorctl("update"), COMMAND_TIMEOUT)
        return {
            "ok": update.returncode == 0,
            "stage": "update",
            "returncode": update.returncode,
            "stdout": redact_text(update.stdout.strip())[:2000],
            "stderr": redact_text(update.stderr.strip())[:2000],
        }

    def execute_l3(self, actor: str, request_id: str, approval_token: str) -> dict:
        if not approval_token:
            raise PermissionError("Approval token is required.")
        now = int(time.time())
        with transaction(self.database, write=True) as db:
            db.execute(
                "UPDATE l3_requests SET status = 'expired' WHERE id = ? AND status IN ('pending', 'approved') AND expires_at <= ?",
                (request_id, now),
            )
            row = db.execute("SELECT * FROM l3_requests WHERE id = ?", (request_id,)).fetchone()
            if row is None or row["client_id"] != actor:
                raise PermissionError("L3 request not found for this client.")
            if row["status"] != "approved" or not row["approval_digest"]:
                raise PermissionError(f"L3 request is not approved (current status: {row['status']}).")
            if not hmac.compare_digest(row["approval_digest"], digest(approval_token)):
                self._audit(
                    db, actor=actor, level="L3", action=f"execute:{row['action']}",
                    target=row["target"], request_id=request_id, outcome="rejected",
                    detail="invalid approval token",
                )
                raise PermissionError("Invalid approval token.")
            # Consume approval atomically before running command to prevent replay/TOCTOU.
            db.execute(
                "UPDATE l3_requests SET status = 'executing', approval_digest = NULL WHERE id = ? AND status = 'approved'",
                (request_id,),
            )
            action, target = row["action"], row["target"]

        result = self._run_l3_action(action, target)
        final_status = "executed" if result["ok"] else "failed"
        finished_at = int(time.time())
        with transaction(self.database, write=True) as db:
            db.execute(
                "UPDATE l3_requests SET status = ?, executed_at = ?, result_json = ? WHERE id = ?",
                (final_status, finished_at, json.dumps(result), request_id),
            )
            self._audit(
                db, actor=actor, level="L3", action=f"execute:{action}",
                target=target, request_id=request_id, outcome=final_status,
                detail=result.get("stderr") or result.get("stdout") or "",
            )
        return {
            "request_id": request_id,
            "action": action,
            "target": target,
            "status": final_status,
            "executed_at": finished_at,
            "result": result,
        }


def main():
    parser = argparse.ArgumentParser(description="Manage local LingServer L3 per-operation approvals")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("pending")
    approve = commands.add_parser("approve")
    approve.add_argument("request_id")
    deny = commands.add_parser("deny")
    deny.add_argument("request_id")
    audit = commands.add_parser("audit")
    audit.add_argument("--limit", type=int, default=20)
    args = parser.parse_args()

    manager = OpsManager()
    if args.command == "pending":
        for item in manager.list_pending():
            print(json.dumps(item, ensure_ascii=False))
    elif args.command == "approve":
        try:
            print(json.dumps(manager.approve_request(args.request_id), ensure_ascii=False))
        except ValueError as exc:
            parser.error(str(exc))
    elif args.command == "deny":
        try:
            print(json.dumps(manager.deny_request(args.request_id), ensure_ascii=False))
        except ValueError as exc:
            parser.error(str(exc))
    else:
        print(json.dumps(manager.audit_entries("owner", limit=args.limit), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
