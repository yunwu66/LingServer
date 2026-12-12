"""Trust evaluation, content-drift detection, and kernel-isolated admission verification.

Policy:
- Verified trusted projects, files, and services are allowed normal development and operations.
- Unknown files, external scripts, untrusted dependencies, and unverified modules enter real
  kernel execution isolation (Landlock ABI v6 + Seccomp-BPF + prlimit + process group).
- Unverified external modifications (SHA-256 drift) automatically demote trust back to
  quarantined until re-verified.
- External content never receives admin privileges or credential access.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from control import audit_event
from shell_sandbox import landlock_abi, make_preexec_fn, offline_stage_command, probe_info
from workspace import checked_path, transaction


TRUST_SCHEMA = """
CREATE TABLE IF NOT EXISTS trust_registry (
    target_key TEXT PRIMARY KEY,
    target_type TEXT NOT NULL,
    status TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    source_origin TEXT NOT NULL DEFAULT 'unknown',
    verified_at INTEGER NOT NULL DEFAULT 0,
    verified_by TEXT NOT NULL DEFAULT '',
    verify_summary TEXT NOT NULL DEFAULT '{}',
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_trust_status ON trust_registry(status, target_type);
"""

# Hard credential/secret boundaries that must never be exposed to untrusted code or leaked
CREDENTIAL_PATH_PREFIXES: tuple[str, ...] = (
    "/opt/lingserver-v2/state",
    "/opt/lingbili/state",
    "/opt/lingdesktop/state",
    "/root/.ssh",
    "/root/.config/altr",
    "/etc/shadow",
    "/etc/gshadow",
)

CREDENTIAL_FILENAME_MARKERS: tuple[str, ...] = (
    ".env",
    ".git-credentials",
    "oauth.sqlite3",
    "bili_credential.json",
    "lingbili.env",
    "lingdesktop.env",
    "translate.env",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
)

SECRET_CONTENT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z0-9 ]+PRIVATE KEY-----"),
    re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    re.compile(r"\b(?:sk-[A-Za-z0-9]{20,}|AIza[0-9A-Za-z\-_]{30,})\b"),
    re.compile(r"(?i)\b(?:SESSDATA|bili_jct|ac_time_value)\s*=\s*['\"]?[A-Za-z0-9%._-]{12,}"),
)


def is_credential_path(path: Path | str) -> bool:
    """Return True if path points to OAuth state, service credentials, or system secrets."""
    raw = str(path)
    if not raw or "\x00" in raw:
        return True
    resolved = os.path.realpath(raw)
    low = resolved.lower()
    base = Path(resolved).name.lower()
    for prefix in CREDENTIAL_PATH_PREFIXES:
        if resolved == prefix or resolved.startswith(prefix + "/"):
            return True
    if base in CREDENTIAL_FILENAME_MARKERS:
        return True
    if any(base.endswith(ext) for ext in (".env", ".pem", ".key", ".p12", ".pfx")):
        return True
    if "/.git/config" in low:
        return True
    return False


def scan_secret_leaks(files: dict[str, str]) -> list[dict[str, str]]:
    """Detect hardcoded credentials or private keys in candidate source files."""
    findings: list[dict[str, str]] = []
    for rel, content in sorted(files.items()):
        low_name = Path(rel).name.lower()
        if low_name in CREDENTIAL_FILENAME_MARKERS or any(low_name.endswith(s) for s in (".env", ".pem", ".key")):
            findings.append({"path": rel, "reason": "credential_filename"})
            continue
        for pat in SECRET_CONTENT_PATTERNS:
            if pat.search(content):
                findings.append({"path": rel, "reason": "embedded_secret_pattern"})
                break
    return findings


def fingerprint_mapping(files: dict[str, str]) -> str:
    """Deterministic SHA-256 over a relative-path -> UTF-8 content mapping."""
    h = hashlib.sha256()
    for rel in sorted(files):
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(files[rel].encode("utf-8"))
        h.update(b"\x00")
    return h.hexdigest()


def fingerprint_directory(root: Path) -> tuple[str, int]:
    """Deterministic SHA-256 over a live filesystem directory (ignoring __pycache__ & .git)."""
    if not root.exists():
        return hashlib.sha256(b"").hexdigest(), 0
    h = hashlib.sha256()
    count = 0
    if root.is_file():
        h.update(root.name.encode("utf-8"))
        h.update(b"\x00")
        h.update(root.read_bytes())
        return h.hexdigest(), 1
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in {"__pycache__", ".git", ".venv", "venv"})
        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo")):
                continue
            full = Path(dirpath) / fname
            if full.is_symlink() or not full.is_file():
                continue
            rel = full.relative_to(root).as_posix()
            try:
                data = full.read_bytes()
            except OSError:
                continue
            h.update(rel.encode("utf-8"))
            h.update(b"\x00")
            h.update(data)
            h.update(b"\x00")
            count += 1
    return h.hexdigest(), count


def fingerprint_workspace_dir(database: Path, directory: str) -> tuple[str, dict[str, str]]:
    prefix = checked_path(directory) + "/" if directory else ""
    files: dict[str, str] = {}
    with transaction(database) as db:
        for row in db.execute(
            "SELECT path, content FROM files WHERE substr(path, 1, ?) = ? ORDER BY path",
            (len(prefix), prefix),
        ):
            rel = row["path"][len(prefix):] if prefix else row["path"]
            files[rel] = row["content"]
    return fingerprint_mapping(files), files


class TrustPolicy:
    """Persistent trust state, drift detection, and isolated admission verifier."""

    def __init__(self, database: Path):
        self.database = database
        with transaction(self.database, write=True) as db:
            db.executescript(TRUST_SCHEMA)

    def get(self, target_key: str) -> dict[str, Any] | None:
        with transaction(self.database) as db:
            row = db.execute("SELECT * FROM trust_registry WHERE target_key = ?", (target_key,)).fetchone()
            if row is None:
                return None
            out = dict(row)
            try:
                out["verify_summary"] = json.loads(out.get("verify_summary") or "{}")
            except ValueError:
                out["verify_summary"] = {}
            return out

    def list_records(self) -> list[dict[str, Any]]:
        with transaction(self.database) as db:
            rows = db.execute("SELECT * FROM trust_registry ORDER BY target_type, target_key").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    d["verify_summary"] = json.loads(d.get("verify_summary") or "{}")
                except ValueError:
                    d["verify_summary"] = {}
                out.append(d)
            return out

    def evaluate(
        self,
        target_key: str,
        current_sha256: str,
        *,
        target_type: str = "workspace",
        actor: str = "system",
    ) -> dict[str, Any]:
        """Evaluate trust state; automatically demote to quarantined if external drift is detected."""
        now = int(time.time())
        with transaction(self.database, write=True) as db:
            row = db.execute("SELECT * FROM trust_registry WHERE target_key = ?", (target_key,)).fetchone()
            if row is None:
                return {
                    "target_key": target_key,
                    "target_type": target_type,
                    "status": "quarantined",
                    "trusted": False,
                    "requires_isolation": True,
                    "reason": "unregistered_or_unknown",
                    "current_sha256": current_sha256,
                }
            status = row["status"]
            recorded_hash = row["content_sha256"]
            if status == "trusted" and recorded_hash != current_sha256:
                summary = {
                    "reason": "external_modification_detected",
                    "previous_sha256": recorded_hash[:16],
                    "detected_sha256": current_sha256[:16],
                    "demoted_at": now,
                }
                db.execute(
                    "UPDATE trust_registry SET status = 'quarantined', verify_summary = ?, updated_at = ? WHERE target_key = ?",
                    (json.dumps(summary, ensure_ascii=False), now, target_key),
                )
                audit_event(db, actor, "trust.demoted_drift", target_key)
                return {
                    "target_key": target_key,
                    "target_type": row["target_type"],
                    "status": "quarantined",
                    "trusted": False,
                    "requires_isolation": True,
                    "reason": "external_modification_detected",
                    "previous_sha256": recorded_hash,
                    "current_sha256": current_sha256,
                }
            is_trusted = status == "trusted"
            return {
                "target_key": target_key,
                "target_type": row["target_type"],
                "status": status,
                "trusted": is_trusted,
                "requires_isolation": not is_trusted,
                "reason": "verified_baseline_match" if is_trusted else f"status_{status}",
                "current_sha256": current_sha256,
                "verified_at": row["verified_at"],
            }

    def mark_quarantined(
        self,
        target_key: str,
        target_type: str,
        content_sha256: str,
        *,
        source_origin: str = "external",
        actor: str = "system",
        reason: str = "pending_verification",
    ) -> dict[str, Any]:
        now = int(time.time())
        summary = {"reason": reason, "marked_at": now}
        with transaction(self.database, write=True) as db:
            db.execute(
                """
                INSERT INTO trust_registry
                (target_key, target_type, status, content_sha256, source_origin, verified_at, verified_by, verify_summary, updated_at)
                VALUES (?, ?, 'quarantined', ?, ?, 0, '', ?, ?)
                ON CONFLICT(target_key) DO UPDATE SET
                    status='quarantined',
                    content_sha256=excluded.content_sha256,
                    source_origin=excluded.source_origin,
                    verify_summary=excluded.verify_summary,
                    updated_at=excluded.updated_at
                """,
                (target_key, target_type, content_sha256, source_origin, json.dumps(summary), now),
            )
            audit_event(db, actor, "trust.quarantined", target_key)
        return {"target_key": target_key, "status": "quarantined", "content_sha256": content_sha256}

    def admit(
        self,
        target_key: str,
        target_type: str,
        content_sha256: str,
        *,
        actor: str,
        source_origin: str = "verified_local",
        summary: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        now = int(time.time())
        with transaction(self.database, write=True) as db:
            db.execute(
                """
                INSERT INTO trust_registry
                (target_key, target_type, status, content_sha256, source_origin, verified_at, verified_by, verify_summary, updated_at)
                VALUES (?, ?, 'trusted', ?, ?, ?, ?, ?, ?)
                ON CONFLICT(target_key) DO UPDATE SET
                    target_type=excluded.target_type,
                    status='trusted',
                    content_sha256=excluded.content_sha256,
                    source_origin=excluded.source_origin,
                    verified_at=excluded.verified_at,
                    verified_by=excluded.verified_by,
                    verify_summary=excluded.verify_summary,
                    updated_at=excluded.updated_at
                """,
                (
                    target_key,
                    target_type,
                    content_sha256,
                    source_origin,
                    now,
                    actor,
                    json.dumps(summary or {"ok": True}, ensure_ascii=False),
                    now,
                ),
            )
            audit_event(db, actor, "trust.admitted", f"{target_key}@{content_sha256[:12]}")
        return {
            "target_key": target_key,
            "target_type": target_type,
            "status": "trusted",
            "content_sha256": content_sha256,
            "verified_at": now,
        }

    def verify_and_admit_files(
        self,
        *,
        target_key: str,
        target_type: str,
        files: dict[str, str],
        actor: str,
        python_bin: str = "/usr/bin/python3",
        test_cmd: list[str] | None = None,
        test_env: dict[str, str] | None = None,
        test_timeout_sec: int = 30,
        allow_network_in_test: bool = False,
        admit_on_pass: bool = True,
    ) -> dict[str, Any]:
        """Verify candidate files inside real Landlock+Seccomp isolation before admitting to trusted state."""
        t0 = time.perf_counter()
        digest = fingerprint_mapping(files)
        if not files:
            return {"ok": False, "status": "quarantined", "error": "No files to verify.", "sha256": digest}

        # 1. Credential / secret leak check
        secret_findings = scan_secret_leaks(files)
        if secret_findings:
            self.mark_quarantined(target_key, target_type, digest, actor=actor, reason="secret_leak_detected")
            return {
                "ok": False,
                "status": "quarantined",
                "stage": "secret_scan",
                "findings": secret_findings,
                "sha256": digest,
            }

        # 2. Static AST / JSON syntax check
        syntax_errors = []
        for rel, content in sorted(files.items()):
            try:
                if rel.endswith(".py"):
                    ast.parse(content, filename=rel)
                elif rel.endswith(".json"):
                    json.loads(content)
            except (SyntaxError, ValueError, RecursionError) as err:
                syntax_errors.append({
                    "path": rel,
                    "line": getattr(err, "lineno", None),
                    "error": f"{type(err).__name__}: {getattr(err, 'msg', str(err))}",
                })
        if syntax_errors:
            self.mark_quarantined(target_key, target_type, digest, actor=actor, reason="syntax_check_failed")
            return {
                "ok": False,
                "status": "quarantined",
                "stage": "syntax",
                "errors": syntax_errors,
                "sha256": digest,
            }

        # 3. Kernel-isolated staging compilation & smoke test
        use_landlock = os.geteuid() != 0 and landlock_abi() >= 4
        if not use_landlock and probe_info().get("backend") != "bwrap":
            return {
                "ok": False, "stage": "isolation", "kernel_isolated": False,
                "error": "No verified kernel isolation backend available.", "sha256": digest,
            }
        kernel_isolated = True
        with tempfile.TemporaryDirectory(prefix="ling-quarantine-") as tmp:
            stage_dir = Path(tmp)
            py_files: list[str] = []
            for rel, content in sorted(files.items()):
                clean = checked_path(rel)
                dst = stage_dir / clean
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(content, encoding="utf-8")
                if clean.endswith(".py"):
                    py_files.append(str(dst))

            preexec = (
                make_preexec_fn(
                    writable_paths=(stage_dir,),
                    allow_network=allow_network_in_test,
                    block_af_unix=True,
                )
                if use_landlock
                else None
            )

            if py_files:
                compile_cmd = [python_bin, "-B", "-m", "py_compile", *py_files]
                if not use_landlock:
                    compile_cmd = offline_stage_command(stage_dir, stage_dir, {}, compile_cmd)
                cp = subprocess.run(
                    compile_cmd,
                    cwd=str(stage_dir),
                    env={"PATH": "/usr/bin:/bin", "HOME": str(stage_dir), "TMPDIR": str(stage_dir), "PYTHONDONTWRITEBYTECODE": "1"},
                    capture_output=True,
                    text=True,
                    timeout=15,
                    preexec_fn=preexec,
                    start_new_session=True,
                    check=False,
                )
                if cp.returncode != 0:
                    self.mark_quarantined(target_key, target_type, digest, actor=actor, reason="compile_failed")
                    return {
                        "ok": False,
                        "status": "quarantined",
                        "stage": "py_compile",
                        "kernel_isolated": kernel_isolated,
                        "stderr": cp.stderr[-1500:],
                        "sha256": digest,
                    }

            smoke_stdout = ""
            smoke_stderr = ""
            if test_cmd:
                cmd = [arg.replace("{stage_dir}", str(stage_dir)) for arg in test_cmd]
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "HOME": str(stage_dir),
                    "TMPDIR": str(stage_dir),
                    "PYTHONDONTWRITEBYTECODE": "1",
                }
                for k, v in (test_env or {}).items():
                    env[k] = v.replace("{stage_dir}", str(stage_dir))
                if not use_landlock:
                    cmd = offline_stage_command(stage_dir, stage_dir, env, cmd)
                try:
                    sp = subprocess.run(
                        cmd,
                        cwd=str(stage_dir),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=test_timeout_sec,
                        preexec_fn=preexec,
                        start_new_session=True,
                        check=False,
                    )
                    smoke_stdout = sp.stdout[-2000:]
                    smoke_stderr = sp.stderr[-2000:]
                    if sp.returncode != 0:
                        self.mark_quarantined(target_key, target_type, digest, actor=actor, reason="smoke_test_failed")
                        return {
                            "ok": False,
                            "status": "quarantined",
                            "stage": "smoke_test",
                            "exit_code": sp.returncode,
                            "kernel_isolated": kernel_isolated,
                            "stdout_tail": smoke_stdout,
                            "stderr_tail": smoke_stderr,
                            "sha256": digest,
                        }
                except subprocess.TimeoutExpired:
                    self.mark_quarantined(target_key, target_type, digest, actor=actor, reason="smoke_test_timeout")
                    return {
                        "ok": False,
                        "status": "quarantined",
                        "stage": "smoke_test",
                        "error": f"Isolated test timed out after {test_timeout_sec}s.",
                        "kernel_isolated": kernel_isolated,
                        "sha256": digest,
                    }

        duration = round(time.perf_counter() - t0, 2)
        summary = {
            "ok": True,
            "files_checked": len(files),
            "kernel_isolated": kernel_isolated,
            "duration_sec": duration,
        }
        if admit_on_pass:
            self.admit(target_key, target_type, digest, actor=actor, summary=summary)
        return {
            "ok": True,
            "status": "trusted" if admit_on_pass else "verified",
            "kernel_isolated": kernel_isolated,
            "files_checked": len(files),
            "duration_sec": duration,
            "stdout_tail": smoke_stdout,
            "stderr_tail": smoke_stderr,
            "sha256": digest,
        }
