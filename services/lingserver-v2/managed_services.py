"""Generic managed business service development, isolated verification, deployment, tiered backup & rollback.

Phase 1 architecture optimization:
- Removed secondary client allowlist (_require_trusted) — unified admin OAuth enforced at MCP boundary.
- Removed file extension whitelist (allowed_extensions) — retains strict credential/secret protection only.
- Removed independent version management (svc_draft_history, svc_releases, svc_active_release,
  releases/builds/*.json) and duplicate per-service backups.
- Integrated TrustPolicy (kernel-isolated verification & drift detection) and BackupManager
  (small changes -> server local deduplicated gzip backup; large changes -> private GitHub repo).
- Preserves atomic file deployment, independent process restart, health check, and auto-rollback.
"""
from __future__ import annotations

import fcntl
import json
import os
import re
import signal
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from backup_manager import BackupManager
from control import audit_event, hash_bytes
from trust_policy import (
    CREDENTIAL_FILENAME_MARKERS,
    TrustPolicy,
    fingerprint_mapping,
    is_credential_path,
)
from workspace import Workspace, checked_path, transaction


DEFAULT_REGISTRY = Path("/opt/lingserver-v2/app/managed-services.json")

# Protect core authentication/credential processes and secret files
FORBIDDEN_SUPERVISOR_NAMES = frozenset({"ling-oauth", "ling-caddy", "ling-tunnel"})
FORBIDDEN_CMDLINE_TOKENS = frozenset({"oauth:build_app", "supervisord"})
FORBIDDEN_CMDLINE_SUBSTRS = ("/usr/bin/caddy", "caddy run", "altr tunnel", "/opt/lingserver-v2/app/oauth.py")

SECRET_REDACT_PATTERNS = (
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(sessdata|bili_jct|ac_time_value|api[_-]?key|access_token|refresh_token|client_secret)(\s*[:=]\s*)['\"]?[^\s,'\"&}]+"), r"\1\2[REDACTED]"),
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS svc_drafts (
    service TEXT NOT NULL,
    path TEXT NOT NULL,
    version INTEGER NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0,
    content TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (service, path)
);
CREATE TABLE IF NOT EXISTS svc_limit_overrides (
    service TEXT PRIMARY KEY,
    overrides TEXT NOT NULL DEFAULT '{}',
    actor TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL DEFAULT 0
);
"""

OPS_LIMIT_BOUNDS: dict[str, tuple[type, float, float]] = {
    "max_file_bytes": (int, 4096, 4 * 1024 * 1024),
    "max_files": (int, 8, 512),
    "test_timeout_sec": (int, 5, 300),
    "restart_wait_sec": (float, 2.0, 60.0),
    "health_timeout_sec": (float, 1.0, 20.0),
}


def _redact_text(text: str) -> str:
    out = text
    for pat, repl in SECRET_REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def _validate_service_name(name: str) -> str:
    clean = str(name or "").strip()
    if not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", clean):
        raise ValueError("Invalid service name.")
    return clean


def _validate_spec(name: str, raw: dict[str, Any]) -> dict[str, Any]:
    _validate_service_name(name)
    sup_name = str(raw.get("supervisor_name") or "").strip()
    if sup_name in FORBIDDEN_SUPERVISOR_NAMES:
        raise ValueError(f"Service {name} targets a protected authentication/ingress supervisor program.")
    src_dir = Path(str(raw.get("source_dir") or "")).resolve()
    rel_dir = Path(str(raw.get("releases_dir") or "")).resolve()
    if is_credential_path(src_dir) or is_credential_path(rel_dir):
        raise ValueError(f"Service {name} touches a protected credential directory.")
    proc_match = [str(x) for x in (raw.get("process_match") or []) if str(x).strip()]
    if not proc_match:
        raise ValueError(f"Service {name} must declare process_match tokens.")
    for tok in proc_match:
        low = tok.lower()
        if low in FORBIDDEN_CMDLINE_TOKENS or any(m in low for m in FORBIDDEN_CMDLINE_SUBSTRS):
            raise ValueError(f"Service {name} process_match overlaps protected authentication/ingress infrastructure.")
    runtime_limits_file_raw = str(raw.get("runtime_limits_file") or "").strip()
    runtime_limits_file: Path | None = None
    if runtime_limits_file_raw:
        rl_path = Path(runtime_limits_file_raw).resolve()
        if is_credential_path(rl_path):
            raise ValueError(f"Service {name} runtime_limits_file touches a protected credential path.")
        runtime_limits_file = rl_path
    return {
        "name": name,
        "display_name": str(raw.get("display_name") or name),
        "description": str(raw.get("description") or ""),
        "supervisor_name": sup_name,
        "source_dir": src_dir,
        "releases_dir": rel_dir,
        "python_bin": str(raw.get("python_bin") or "/usr/bin/python3"),
        "max_file_bytes": max(1024, min(int(raw.get("max_file_bytes") or 524288), 4 * 1024 * 1024)),
        "max_files": max(1, min(int(raw.get("max_files") or 128), 512)),
        "health_url": str(raw.get("health_url") or ""),
        "health_timeout_sec": max(1.0, min(float(raw.get("health_timeout_sec") or 3.0), 20.0)),
        "health_expect": dict(raw.get("health_expect") or {"ok": True}),
        "process_match": proc_match,
        "restart_wait_sec": max(2.0, min(float(raw.get("restart_wait_sec") or 12.0), 60.0)),
        "log_files": {str(k): Path(str(v)) for k, v in (raw.get("log_files") or {}).items()},
        "test_cmd": [str(x) for x in (raw.get("test_cmd") or [])],
        "test_env": {str(k): str(v) for k, v in (raw.get("test_env") or {}).items()},
        "test_timeout_sec": max(5, min(int(raw.get("test_timeout_sec") or 40), 300)),
        "compile_check": bool(raw.get("compile_check", True)),
        "skip_restart_in_test": bool(raw.get("skip_restart_in_test", False)),
        "runtime_limits_file": runtime_limits_file,
        "runtime_limits_schema": dict(raw.get("runtime_limits_schema") or {}),
    }


def _checked_rel_path(spec: dict[str, Any], rel_path: str) -> str:
    """Validate relative path safety and credential protection (extension whitelist removed)."""
    clean = checked_path(rel_path)
    base = Path(clean).name.lower()
    if base in CREDENTIAL_FILENAME_MARKERS or any(base.endswith(ext) for ext in (".env", ".pem", ".key", ".sqlite", ".sqlite3", ".db")):
        raise ValueError(f"Credential or database file is protected: {clean}")
    if "__pycache__" in clean.split("/"):
        raise ValueError(f"Cache path is not editable: {clean}")
    target = (spec["source_dir"] / clean).resolve()
    src_root = spec["source_dir"].resolve()
    if target != src_root and src_root not in target.parents:
        raise ValueError("Path escapes service source directory.")
    if is_credential_path(target):
        raise ValueError(f"Path targets a protected credential location: {clean}")
    return clean


def _read_live_tree(spec: dict[str, Any]) -> dict[str, str]:
    root = spec["source_dir"]
    if not root.is_dir():
        return {}
    files: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in {"__pycache__", ".git"})
        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo")):
                continue
            full = Path(dirpath) / fname
            if full.is_symlink() or not full.is_file():
                continue
            rel = full.relative_to(root).as_posix()
            try:
                clean = _checked_rel_path(spec, rel)
            except ValueError:
                continue
            with full.open("rb") as handle:
                data = handle.read(spec["max_file_bytes"] + 1)
            if len(data) > spec["max_file_bytes"]:
                continue
            try:
                files[clean] = data.decode("utf-8")
            except UnicodeDecodeError:
                continue
            if len(files) >= spec["max_files"]:
                return files
    return files


def _find_service_pids(spec: dict[str, Any]) -> list[int]:
    my_uid = os.geteuid()
    my_pid = os.getpid()
    tokens = spec["process_match"]
    matched: list[int] = []
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return matched
    for entry in proc_root.iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == my_pid:
            continue
        try:
            st = entry.stat()
            if st.st_uid != my_uid:
                continue
            raw = (entry / "cmdline").read_bytes()
        except OSError:
            continue
        if not raw:
            continue
        cmd = raw.replace(b"\x00", b" ").decode("utf-8", errors="replace")
        cmd_low = cmd.lower()
        cmd_parts = set(cmd_low.split())
        if (cmd_parts & FORBIDDEN_CMDLINE_TOKENS) or any(m in cmd_low for m in FORBIDDEN_CMDLINE_SUBSTRS):
            continue
        if all(tok in cmd for tok in tokens):
            matched.append(pid)
    return sorted(matched)


def _check_health(spec: dict[str, Any]) -> dict[str, Any]:
    url = spec.get("health_url") or ""
    if not url:
        return {"ok": True, "skipped": True}
    parsed = urllib.request.urlparse(url)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
        return {"ok": False, "error": "Health URL must target loopback HTTP."}
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=spec["health_timeout_sec"]) as resp:
            status = int(resp.status)
            body_raw = resp.read(16384).decode("utf-8", errors="replace")
            if status != 200:
                return {"ok": False, "status": status, "body": body_raw[:200]}
            body = json.loads(body_raw)
            for k, expected in spec["health_expect"].items():
                if body.get(k) != expected:
                    return {"ok": False, "status": status, "mismatch": {k: body.get(k)}, "body": body}
            return {"ok": True, "status": status, "body": body}
    except Exception as err:
        return {"ok": False, "error": f"{type(err).__name__}: {err}"}


def _write_tree_atomic(spec: dict[str, Any], files: dict[str, str]) -> dict[str, list[str]]:
    root = spec["source_dir"]
    root.mkdir(parents=True, exist_ok=True)
    current_live = _read_live_tree(spec)
    written: list[str] = []
    removed: list[str] = []

    for rel, content in sorted(files.items()):
        clean = _checked_rel_path(spec, rel)
        raw = content.encode("utf-8")
        if len(raw) > spec["max_file_bytes"]:
            raise ValueError(f"File exceeds size limit: {clean}")
        dst = root / clean
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink: {clean}")
        fd, tmp_name = tempfile.mkstemp(prefix=".deploy-", suffix=".tmp", dir=str(dst.parent))
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_name, 0o644)
            os.replace(tmp_name, dst)
            written.append(clean)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise

    for old_rel in sorted(set(current_live) - set(files)):
        clean = _checked_rel_path(spec, old_rel)
        target = root / clean
        if target.is_file() and not target.is_symlink():
            target.unlink(missing_ok=True)
            removed.append(clean)

    return {"written": written, "removed": removed}


class ManagedServices:
    def __init__(
        self,
        workspace: Workspace,
        registry_path: Path | None = None,
        *,
        backups: BackupManager | None = None,
        trust: TrustPolicy | None = None,
    ):
        self.workspace = workspace
        self.database = workspace.database
        self._explicit_registry = registry_path
        self.backups = backups or BackupManager(self.database)
        self.trust = trust or TrustPolicy(self.database)
        with transaction(self.database, write=True) as db:
            db.executescript(SCHEMA)

    def _registry_path(self) -> Path:
        if self._explicit_registry is not None:
            return Path(self._explicit_registry)
        env_p = os.environ.get("LING_MANAGED_SERVICES_CONFIG", "").strip()
        return Path(env_p) if env_p else DEFAULT_REGISTRY

    def _load_registry(self) -> dict[str, dict[str, Any]]:
        path = self._registry_path()
        if not path.is_file():
            return {}
        raw = json.loads(path.read_text(encoding="utf-8"))
        out: dict[str, dict[str, Any]] = {}
        for name, entry in (raw.get("services") or {}).items():
            out[name] = _validate_spec(name, entry)
        return out

    def _spec(self, service: str, *, registry=None) -> dict[str, Any]:
        reg = self._load_registry() if registry is None else registry
        name = _validate_service_name(service)
        if name not in reg:
            raise ValueError(f"Unknown managed service: {name}. Available: {sorted(reg)}")
        spec = dict(reg[name])
        with transaction(self.database) as db:
            row = db.execute("SELECT overrides FROM svc_limit_overrides WHERE service = ?", (name,)).fetchone()
            if row and row["overrides"]:
                try:
                    overrides = json.loads(row["overrides"])
                    for k, v in overrides.items():
                        if k in OPS_LIMIT_BOUNDS:
                            spec[k] = v
                except ValueError:
                    pass
        return spec

    def _draft_rows(self, db, service: str) -> dict[str, dict[str, Any]]:
        rows = db.execute(
            "SELECT path, version, deleted, content, updated_at FROM svc_drafts WHERE service = ? ORDER BY path",
            (service,),
        ).fetchall()
        return {r["path"]: dict(r) for r in rows}

    def _effective_tree(self, spec: dict[str, Any], db, *, target: str = "draft") -> dict[str, str]:
        live = _read_live_tree(spec)
        if target == "live":
            return live
        merged = dict(live)
        for path, row in self._draft_rows(db, spec["name"]).items():
            if row["deleted"]:
                merged.pop(path, None)
            else:
                merged[path] = row["content"]
        return merged

    def list_services(self, actor: str) -> dict[str, Any]:
        reg = self._load_registry()
        items = []
        # Never hold a SQLite reader while probing services, invoking git,
        # or opening another connection to write the trust registry.
        with transaction(self.database) as db:
            counts = dict(db.execute("SELECT service, count(*) FROM svc_drafts GROUP BY service"))
        for name in sorted(reg):
            spec = self._spec(name, registry=reg)
            live = _read_live_tree(spec)
            live_sha = fingerprint_mapping(live)
            trust_state = self.trust.evaluate(f"service:{name}", live_sha, target_type="service", actor=actor)
            items.append({
                "service": name,
                "display_name": spec["display_name"],
                "description": spec["description"],
                "source_dir": str(spec["source_dir"]),
                "pids": _find_service_pids(spec),
                "health": _check_health(spec),
                "draft_count": counts.get(name, 0),
                "trust": trust_state["status"],
                "backups_count": len(self.backups.list_backups(target=f"svc_{name}")),
            })
        return {"ok": True, "services": items}

    def list_files(self, actor: str, service: str, prefix: str = "") -> dict[str, Any]:
        spec = self._spec(service)
        clean_prefix = checked_path(prefix) + "/" if prefix else ""
        live = _read_live_tree(spec)
        with transaction(self.database) as db:
            drafts = self._draft_rows(db, spec["name"])
        all_paths = sorted(set(live) | set(drafts))
        entries = []
        for p in all_paths:
            if clean_prefix and not p.startswith(clean_prefix):
                continue
            dr = drafts.get(p)
            in_live = p in live
            if dr and dr["deleted"]:
                status = "deleted_in_draft"
                ver = dr["version"]
                size = 0
            elif dr:
                status = "modified_in_draft" if in_live else "new_in_draft"
                ver = dr["version"]
                size = len(dr["content"].encode("utf-8"))
            else:
                status = "live"
                ver = 0
                size = len(live[p].encode("utf-8"))
            entries.append({"path": p, "status": status, "version": ver, "bytes": size})
        return {"ok": True, "service": spec["name"], "files": entries}

    def read_file(self, actor: str, service: str, path: str, source: str = "draft") -> dict[str, Any]:
        spec = self._spec(service)
        clean = _checked_rel_path(spec, path)
        live = _read_live_tree(spec)
        if source == "live":
            if clean not in live:
                raise ValueError(f"Live file not found: {clean}")
            content = live[clean]
            return {
                "ok": True,
                "service": spec["name"],
                "path": clean,
                "source": "live",
                "version": 0,
                "bytes": len(content.encode("utf-8")),
                "sha256": hash_bytes(content.encode("utf-8")),
                "content": content,
            }
        with transaction(self.database) as db:
            dr = db.execute(
                "SELECT version, deleted, content FROM svc_drafts WHERE service = ? AND path = ?",
                (spec["name"], clean),
            ).fetchone()
        if dr is not None:
            if dr["deleted"]:
                raise ValueError(f"File is marked deleted in draft: {clean}")
            content = dr["content"]
            return {
                "ok": True,
                "service": spec["name"],
                "path": clean,
                "source": "draft",
                "version": int(dr["version"]),
                "bytes": len(content.encode("utf-8")),
                "sha256": hash_bytes(content.encode("utf-8")),
                "content": content,
            }
        if clean not in live:
            raise ValueError(f"File not found: {clean}")
        content = live[clean]
        return {
            "ok": True,
            "service": spec["name"],
            "path": clean,
            "source": "live",
            "version": 0,
            "bytes": len(content.encode("utf-8")),
            "sha256": hash_bytes(content.encode("utf-8")),
            "content": content,
        }

    def create_file(self, actor: str, service: str, path: str, content: str) -> dict[str, Any]:
        spec = self._spec(service)
        clean = _checked_rel_path(spec, path)
        if len(content.encode("utf-8")) > spec["max_file_bytes"]:
            raise ValueError(f"File exceeds {spec['max_file_bytes']} byte limit.")
        live = _read_live_tree(spec)
        now = int(time.time())
        with transaction(self.database, write=True) as db:
            dr = db.execute("SELECT version, deleted FROM svc_drafts WHERE service = ? AND path = ?", (spec["name"], clean)).fetchone()
            if (dr is not None and not dr["deleted"]) or (dr is None and clean in live):
                raise ValueError(f"File already exists: {clean}")
            new_ver = (int(dr["version"]) + 1) if dr else 1
            db.execute(
                """
                INSERT INTO svc_drafts (service, path, version, deleted, content, updated_at)
                VALUES (?, ?, ?, 0, ?, ?)
                ON CONFLICT(service, path) DO UPDATE SET version=excluded.version, deleted=0, content=excluded.content, updated_at=excluded.updated_at
                """,
                (spec["name"], clean, new_ver, content, now),
            )
            audit_event(db, actor, f"svc.{spec['name']}.create", clean)
        return {"ok": True, "service": spec["name"], "path": clean, "version": new_ver, "sha256": hash_bytes(content.encode("utf-8"))}

    def write_file(self, actor: str, service: str, path: str, content: str, expected_version: int) -> dict[str, Any]:
        spec = self._spec(service)
        clean = _checked_rel_path(spec, path)
        if len(content.encode("utf-8")) > spec["max_file_bytes"]:
            raise ValueError(f"File exceeds {spec['max_file_bytes']} byte limit.")
        live = _read_live_tree(spec)
        now = int(time.time())
        with transaction(self.database, write=True) as db:
            dr = db.execute("SELECT version, deleted FROM svc_drafts WHERE service = ? AND path = ?", (spec["name"], clean)).fetchone()
            cur_ver = int(dr["version"]) if dr else (0 if clean in live else -1)
            if cur_ver < 0 or (dr and dr["deleted"]):
                raise ValueError(f"File not found: {clean}")
            if cur_ver != int(expected_version):
                raise ValueError(f"Version conflict for {clean}: expected {expected_version}, current is {cur_ver}.")
            new_ver = cur_ver + 1
            db.execute(
                """
                INSERT INTO svc_drafts (service, path, version, deleted, content, updated_at)
                VALUES (?, ?, ?, 0, ?, ?)
                ON CONFLICT(service, path) DO UPDATE SET version=excluded.version, deleted=0, content=excluded.content, updated_at=excluded.updated_at
                """,
                (spec["name"], clean, new_ver, content, now),
            )
            audit_event(db, actor, f"svc.{spec['name']}.write", clean)
        return {"ok": True, "service": spec["name"], "path": clean, "version": new_ver, "sha256": hash_bytes(content.encode("utf-8"))}

    def patch_file(self, actor: str, service: str, path: str, old_text: str, new_text: str, expected_version: int) -> dict[str, Any]:
        if not old_text:
            raise ValueError("old_text must not be empty.")
        current = self.read_file(actor, service, path, source="draft")
        if current["version"] != int(expected_version):
            raise ValueError(f"Version conflict for {path}: expected {expected_version}, current is {current['version']}.")
        hits = current["content"].count(old_text)
        if hits != 1:
            raise ValueError(f"old_text matched {hits} times; it must occur exactly once.")
        updated = current["content"].replace(old_text, new_text, 1)
        return self.write_file(actor, service, path, updated, expected_version)

    def import_from_workspace(self, actor: str, service: str, workspace_path: str, target_path: str, expected_version: int = -1) -> dict[str, Any]:
        ws_file = self.workspace.read(workspace_path)
        content = ws_file["content"]
        spec = self._spec(service)
        clean = _checked_rel_path(spec, target_path)
        live = _read_live_tree(spec)
        with transaction(self.database) as db:
            dr = db.execute("SELECT version, deleted FROM svc_drafts WHERE service = ? AND path = ?", (spec["name"], clean)).fetchone()
        exists = (dr is not None and not dr["deleted"]) or (dr is None and clean in live)
        if not exists:
            return self.create_file(actor, service, clean, content)
        ver = int(dr["version"]) if dr else 0
        if expected_version >= 0 and expected_version != ver:
            raise ValueError(f"Version conflict for {clean}: expected {expected_version}, current is {ver}.")
        return self.write_file(actor, service, clean, content, ver)

    def file_versions(self, actor: str, service: str, path: str, version: int = -1) -> dict[str, Any]:
        """List tiered local/GitHub backups for the service (independent per-file version DB removed)."""
        spec = self._spec(service)
        clean = _checked_rel_path(spec, path)
        live = _read_live_tree(spec)
        return {
            "ok": True,
            "service": spec["name"],
            "path": clean,
            "exists_in_live": clean in live,
            "live_sha256": hash_bytes(live[clean].encode("utf-8"))[:12] if clean in live else None,
            "backups": self.backups.list_backups(target=f"svc_{spec['name']}"),
        }

    def revert_file(self, actor: str, service: str, path: str, version: int | None = None) -> dict[str, Any]:
        """Discard staged draft back to live."""
        spec = self._spec(service)
        clean = _checked_rel_path(spec, path)
        with transaction(self.database, write=True) as db:
            if version is not None:
                row = db.execute("SELECT version FROM svc_drafts WHERE service = ? AND path = ?", (spec["name"], clean)).fetchone()
                if not row or row["version"] != version:
                    raise ValueError("Draft version changed. Read the file again.")
            cur = db.execute("DELETE FROM svc_drafts WHERE service = ? AND path = ?", (spec["name"], clean))
            audit_event(db, actor, f"svc.{spec['name']}.discard_draft", clean)
        return {"ok": True, "service": spec["name"], "path": clean, "action": "discarded_to_live", "removed_draft": cur.rowcount > 0}

    def test_service(self, actor: str, service: str, target: str = "draft", run_smoke: bool = True) -> dict[str, Any]:
        spec = self._spec(service)
        t_mode = (target or "draft").strip().lower()
        if t_mode not in {"draft", "live"}:
            raise ValueError("target must be 'draft' or 'live'.")
        with transaction(self.database) as db:
            files = self._effective_tree(spec, db, target=t_mode)
        res = self.trust.verify_and_admit_files(
            target_key=f"service:{spec['name']}",
            target_type="service",
            files=files,
            actor=actor,
            python_bin=spec["python_bin"],
            test_cmd=spec["test_cmd"] if run_smoke else None,
            test_env=spec["test_env"],
            test_timeout_sec=spec["test_timeout_sec"],
            admit_on_pass=(t_mode == "live"),
        )
        return {"service": spec["name"], "target": t_mode, **res}

    def _restart_and_wait_health(self, spec: dict[str, Any]) -> dict[str, Any]:
        if spec.get("skip_restart_in_test"):
            health = _check_health(spec)
            return {"ok": bool(health.get("ok")), "old_pids": [], "new_pids": [], "health": health}
        old_pids = _find_service_pids(spec)
        for pid in old_pids:
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
        deadline = time.monotonic() + spec["restart_wait_sec"]
        new_pids: list[int] = []
        last_health: dict[str, Any] = {"ok": False, "error": "health check not reached"}
        while time.monotonic() < deadline:
            cur_pids = _find_service_pids(spec)
            fresh = [p for p in cur_pids if p not in old_pids] if old_pids else cur_pids
            if fresh:
                new_pids = fresh
                last_health = _check_health(spec)
                if last_health.get("ok"):
                    return {"ok": True, "old_pids": old_pids, "new_pids": new_pids, "health": last_health}
            time.sleep(0.35)
        return {
            "ok": False,
            "old_pids": old_pids,
            "new_pids": new_pids,
            "health": last_health,
            "error": f"Service {spec['name']} failed post-restart health check within {spec['restart_wait_sec']}s.",
        }

    def build_release(self, actor: str, service: str, note: str = "") -> dict[str, Any]:
        """Verify staged changes in kernel isolation and return a deployment summary (independent release DB removed)."""
        spec = self._spec(service)
        live = _read_live_tree(spec)
        with transaction(self.database) as db:
            files = self._effective_tree(spec, db, target="draft")
        test_res = self.trust.verify_and_admit_files(
            target_key=f"service:{spec['name']}",
            target_type="service",
            files=files,
            actor=actor,
            python_bin=spec["python_bin"],
            test_cmd=spec["test_cmd"],
            test_env=spec["test_env"],
            test_timeout_sec=spec["test_timeout_sec"],
            admit_on_pass=False,
        )
        if not test_res["ok"]:
            return {"ok": False, "service": spec["name"], "error": "Isolated verification failed.", "test": test_res}
        changed = sorted(p for p in (set(live) | set(files)) if live.get(p) != files.get(p))
        return {
            "ok": True,
            "service": spec["name"],
            "sha256": test_res["sha256"],
            "files_count": len(files),
            "changed_files": changed,
            "note": note,
            "test": test_res,
        }

    def deploy_release(
        self,
        actor: str,
        service: str,
        release_id: int = 0,
        sha256: str = "",
        expected_generation: int = 0,
        *,
        note: str = "",
        tier: str = "auto",
    ) -> dict[str, Any]:
        """Verify staged changes in kernel isolation, create tiered pre-deploy backup,
        atomically deploy, restart, health-check, admit to TrustPolicy, or auto-rollback on failure."""
        spec = self._spec(service)
        spec["releases_dir"].mkdir(parents=True, exist_ok=True)
        with (spec["releases_dir"] / ".deploy.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            live_before = _read_live_tree(spec)
            with transaction(self.database) as db:
                target_files = self._effective_tree(spec, db, target="draft")
            target_sha = fingerprint_mapping(target_files)
            if sha256 and sha256 != target_sha:
                raise ValueError(f"Draft checksum mismatch: expected {sha256}, current is {target_sha}.")

            # 1. Pre-deploy isolated verification
            pre_test = self.trust.verify_and_admit_files(
                target_key=f"service:{spec['name']}",
                target_type="service",
                files=target_files,
                actor=actor,
                python_bin=spec["python_bin"],
                test_cmd=spec["test_cmd"],
                test_env=spec["test_env"],
                test_timeout_sec=spec["test_timeout_sec"],
                admit_on_pass=False,
            )
            if not pre_test["ok"]:
                return {"ok": False, "service": spec["name"], "deployed": False, "error": "Pre-deploy isolated verification failed.", "test": pre_test}

            # 2. Tiered pre-deploy backup (small -> local gzip, large -> private GitHub repo)
            changed = sorted(p for p in (set(live_before) | set(target_files)) if live_before.get(p) != target_files.get(p))
            changed_bytes = sum(len(target_files.get(p, live_before.get(p, "")).encode("utf-8")) for p in changed)
            backup_info = self.backups.create_backup(
                actor=actor,
                target=f"svc_{spec['name']}",
                files=live_before,
                changed_files=changed,
                changed_bytes=changed_bytes,
                note=note or f"pre-deploy {spec['name']} ({len(changed)} files)",
                tier=tier,
            )

            # 3. Atomic write + independent restart + post-deploy health check
            sync_info = _write_tree_atomic(spec, target_files)
            restart_res = self._restart_and_wait_health(spec)

            # 4. Automatic rollback on failure (fault recovery)
            if not restart_res["ok"]:
                _write_tree_atomic(spec, live_before)
                rb_res = self._restart_and_wait_health(spec)
                with transaction(self.database, write=True) as db:
                    audit_event(db, actor, f"svc.{spec['name']}.deploy_auto_rollback", target_sha[:12])
                return {
                    "ok": False,
                    "service": spec["name"],
                    "deployed": False,
                    "rolled_back": True,
                    "rollback_healthy": rb_res["ok"],
                    "error": restart_res.get("error") or "Post-deploy health check failed.",
                    "backup": backup_info,
                }

            # 5. Admit deployed tree into TrustPolicy and clear matching drafts
            self.trust.admit(
                f"service:{spec['name']}",
                "service",
                target_sha,
                actor=actor,
                summary={"deployed": True, "files_count": len(target_files)},
            )
            with transaction(self.database, write=True) as db:
                for dpath, drow in self._draft_rows(db, spec["name"]).items():
                    if (drow["deleted"] and dpath not in target_files) or (not drow["deleted"] and target_files.get(dpath) == drow["content"]):
                        db.execute("DELETE FROM svc_drafts WHERE service = ? AND path = ?", (spec["name"], dpath))
                audit_event(db, actor, f"svc.{spec['name']}.deploy", f"{target_sha[:12]}:{backup_info['tier']}")

            return {
                "ok": True,
                "service": spec["name"],
                "deployed": True,
                "sha256": target_sha,
                "changed_files": changed,
                "backup": backup_info,
                "sync": sync_info,
                "restart": restart_res,
            }

    def rollback_release(
        self,
        actor: str,
        service: str,
        expected_generation: int = 0,
        target_release_id: int = 0,
        *,
        backup_id: str = "",
    ) -> dict[str, Any]:
        """Roll back a managed service from a local or GitHub backup, restart, and verify health."""
        spec = self._spec(service)
        spec["releases_dir"].mkdir(parents=True, exist_ok=True)
        with (spec["releases_dir"] / ".deploy.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            chosen = (backup_id or "").strip()
            if not chosen:
                available = self.backups.list_backups(target=f"svc_{spec['name']}")
                if not available:
                    raise ValueError(f"No local or GitHub backup available for {spec['name']}.")
                chosen = available[0]["backup_id"]
            loaded = self.backups.load_backup(chosen, target_override=f"svc_{spec['name']}")
            target_files = loaded["files"]
            live_before = _read_live_tree(spec)
            pre_rb = self.backups.create_backup(
                actor=actor,
                target=f"svc_{spec['name']}",
                files=live_before,
                note=f"pre-rollback before {chosen}",
                tier="local",
            )
            sync_info = _write_tree_atomic(spec, target_files)
            restart_res = self._restart_and_wait_health(spec)
            if restart_res["ok"]:
                self.trust.admit(
                    f"service:{spec['name']}",
                    "service",
                    loaded["sha256"],
                    actor=actor,
                    summary={"rolled_back_to": chosen},
                )
            with transaction(self.database, write=True) as db:
                audit_event(db, actor, f"svc.{spec['name']}.rollback", chosen)
            return {
                "ok": restart_res["ok"],
                "service": spec["name"],
                "rolled_back_to": chosen,
                "tier": loaded["tier"],
                "sha256": loaded["sha256"],
                "backup_before_rollback": pre_rb,
                "sync": sync_info,
                "restart": restart_res,
            }

    def restart_service(self, actor: str, service: str) -> dict[str, Any]:
        spec = self._spec(service)
        spec["releases_dir"].mkdir(parents=True, exist_ok=True)
        with (spec["releases_dir"] / ".deploy.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            res = self._restart_and_wait_health(spec)
        with transaction(self.database, write=True) as db:
            audit_event(db, actor, f"svc.{spec['name']}.restart", f"ok={res['ok']}")
        return {"service": spec["name"], **res}

    def read_logs(self, actor: str, service: str, stream: str = "stderr", lines: int = 100) -> dict[str, Any]:
        spec = self._spec(service)
        s_name = (stream or "stderr").strip().lower()
        log_map = spec["log_files"]
        if s_name not in log_map:
            raise ValueError(f"Unknown log stream {s_name}. Available: {sorted(log_map)}")
        log_path = log_map[s_name]
        lim = max(1, min(int(lines or 100), 400))
        if not log_path.is_file() or log_path.is_symlink():
            return {"ok": True, "service": spec["name"], "stream": s_name, "lines": 0, "content": ""}
        size = log_path.stat().st_size
        with log_path.open("rb") as f:
            if size > 131072:
                f.seek(size - 131072)
            raw = f.read(131072)
        text = raw.decode("utf-8", errors="replace")
        tail_lines = text.splitlines()[-lim:]
        joined = _redact_text("\n".join(tail_lines))
        if len(joined.encode("utf-8")) > 32768:
            joined = joined.encode("utf-8")[-32768:].decode("utf-8", errors="ignore")
        return {
            "ok": True,
            "service": spec["name"],
            "stream": s_name,
            "total_bytes": size,
            "returned_lines": len(tail_lines),
            "content": joined,
        }

    def release_history(self, actor: str, service: str) -> dict[str, Any]:
        """List tiered local and GitHub backups for a managed service."""
        spec = self._spec(service)
        live = _read_live_tree(spec)
        live_sha = fingerprint_mapping(live)
        return {
            "ok": True,
            "service": spec["name"],
            "live_sha256": live_sha,
            "trust": self.trust.evaluate(f"service:{spec['name']}", live_sha, target_type="service", actor=actor),
            "backups": self.backups.list_backups(target=f"svc_{spec['name']}"),
        }

    def get_limits(self, actor: str, service: str) -> dict[str, Any]:
        spec = self._spec(service)
        ops_limits = {k: spec[k] for k in OPS_LIMIT_BOUNDS}
        rt_values: dict[str, Any] = {}
        rt_file = spec.get("runtime_limits_file")
        rt_schema = spec.get("runtime_limits_schema") or {}
        if rt_schema:
            existing: dict[str, Any] = {}
            if rt_file and rt_file.is_file():
                try:
                    existing = json.loads(rt_file.read_text(encoding="utf-8"))
                except ValueError:
                    existing = {}
            for k, meta in rt_schema.items():
                rt_values[k] = existing.get(k, meta.get("default"))
        return {
            "ok": True,
            "service": spec["name"],
            "ops_limits": ops_limits,
            "ops_bounds": {k: {"type": t.__name__, "min": lo, "max": hi} for k, (t, lo, hi) in OPS_LIMIT_BOUNDS.items()},
            "runtime_limits": rt_values,
            "runtime_schema": rt_schema,
        }

    def set_limits(
        self,
        actor: str,
        service: str,
        *,
        ops_limits: dict[str, Any] | None = None,
        runtime_limits: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        spec = self._spec(service)
        if ops_limits:
            with transaction(self.database, write=True) as db:
                row = db.execute("SELECT overrides FROM svc_limit_overrides WHERE service = ?", (spec["name"],)).fetchone()
                cur = json.loads(row["overrides"]) if (row and row["overrides"]) else {}
                for k, v in ops_limits.items():
                    if k not in OPS_LIMIT_BOUNDS:
                        raise ValueError(f"Unsupported ops_limits key: {k}")
                    typ, lo, hi = OPS_LIMIT_BOUNDS[k]
                    val = typ(v)
                    if not (lo <= val <= hi):
                        raise ValueError(f"ops_limits.{k} must be between {lo} and {hi}.")
                    cur[k] = val
                db.execute(
                    "INSERT INTO svc_limit_overrides (service, overrides, actor, updated_at) VALUES (?, ?, ?, ?) "
                    "ON CONFLICT(service) DO UPDATE SET overrides=excluded.overrides, actor=excluded.actor, updated_at=excluded.updated_at",
                    (spec["name"], json.dumps(cur), actor, int(time.time())),
                )
        if runtime_limits:
            rt_file = spec.get("runtime_limits_file")
            rt_schema = spec.get("runtime_limits_schema") or {}
            if not rt_file or not rt_schema:
                raise ValueError(f"Service {spec['name']} does not declare runtime_limits.")
            cur_rt: dict[str, Any] = {}
            if rt_file.is_file():
                try:
                    cur_rt = json.loads(rt_file.read_text(encoding="utf-8"))
                except ValueError:
                    cur_rt = {}
            for k, v in runtime_limits.items():
                if k not in rt_schema:
                    raise ValueError(f"Unsupported runtime_limits key: {k}")
                meta = rt_schema[k]
                val = float(v) if meta.get("type") == "float" else int(v)
                if val < meta["min"] or val > meta["max"]:
                    raise ValueError(f"runtime_limits.{k} must be between {meta['min']} and {meta['max']}.")
                cur_rt[k] = val
            rt_file.parent.mkdir(parents=True, exist_ok=True)
            rt_file.write_text(json.dumps(cur_rt, indent=2), encoding="utf-8")
        with transaction(self.database, write=True) as db:
            audit_event(db, actor, f"svc.{spec['name']}.limits", "updated")
        return self.get_limits(actor, service)
