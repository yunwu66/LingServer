"""Generic L3 managed-service development, testing, release, deployment, restart, log, and rollback engine.

Designed to onboard any registered business service (e.g., LingBili, Translate, future MCP services)
declaratively via managed-services.json without hardcoding service logic or exposing core infrastructure
(OAuth, Caddy, Altare tunnel, Supervisor socket, or secret state directories).
"""
from __future__ import annotations

import ast
import fcntl
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import trusted_project
from control import audit_event, encoded, hash_bytes
from workspace import Workspace, checked_path, transaction


DEFAULT_REGISTRY = Path("/opt/lingserver-v2/app/managed-services.json")

# Hardcoded infrastructure boundaries that no registry entry may ever cross.
FORBIDDEN_SUPERVISOR_NAMES = frozenset({
    "ling-oauth",
    "ling-mcp",
    "ling-caddy",
    "ling-tunnel",
    "ling-executor",
})
FORBIDDEN_PATH_PREFIXES = (
    "/opt/lingserver-v2/app",
    "/opt/lingserver-v2/state",
    "/opt/lingserver-v2/run",
    "/opt/lingbili/state",
    "/root",
    "/etc",
    "/proc",
    "/sys",
    "/dev",
)
FORBIDDEN_NAME_MARKERS = (".env", "credential", "secret", "token", ".sqlite", ".db", ".key", ".pem")
FORBIDDEN_CMDLINE_TOKENS = frozenset({"oauth:build_app", "server:build_app", "supervisord"})
FORBIDDEN_CMDLINE_SUBSTRS = ("/usr/bin/caddy", "caddy run", "altr tunnel", "/opt/lingserver-v2/app/oauth.py", "/opt/lingserver-v2/app/control.py")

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
CREATE TABLE IF NOT EXISTS svc_draft_history (
    service TEXT NOT NULL,
    path TEXT NOT NULL,
    version INTEGER NOT NULL,
    deleted INTEGER NOT NULL DEFAULT 0,
    content TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    PRIMARY KEY (service, path, version)
);
CREATE TABLE IF NOT EXISTS svc_releases (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    service TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    manifest TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    UNIQUE (service, sha256)
);
CREATE TABLE IF NOT EXISTS svc_active_release (
    service TEXT PRIMARY KEY,
    current INTEGER,
    previous INTEGER,
    generation INTEGER NOT NULL DEFAULT 0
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


def _is_forbidden_path(path: Path) -> bool:
    resolved = str(path.resolve())
    for prefix in FORBIDDEN_PATH_PREFIXES:
        if resolved == prefix or resolved.startswith(prefix + "/"):
            return True
    return False


def _validate_service_name(name: str) -> str:
    clean = str(name or "").strip()
    if not re.fullmatch(r"[a-z][a-z0-9_-]{1,31}", clean):
        raise ValueError("Invalid service name.")
    return clean


def _validate_spec(name: str, raw: dict[str, Any]) -> dict[str, Any]:
    _validate_service_name(name)
    sup_name = str(raw.get("supervisor_name") or "").strip()
    if sup_name in FORBIDDEN_SUPERVISOR_NAMES:
        raise ValueError(f"Service {name} targets a protected infrastructure supervisor program.")
    src_dir = Path(str(raw.get("source_dir") or "")).resolve()
    rel_dir = Path(str(raw.get("releases_dir") or "")).resolve()
    if not str(src_dir).startswith("/opt/") and not str(src_dir).startswith("/tmp/"):
        raise ValueError(f"Service {name} source_dir must reside under /opt/ (or /tmp/ in tests).")
    if _is_forbidden_path(src_dir) or _is_forbidden_path(rel_dir):
        raise ValueError(f"Service {name} touches a protected infrastructure directory.")
    exts = tuple(str(e).lower() for e in (raw.get("allowed_extensions") or [".py", ".json", ".md", ".txt"]))
    denied = frozenset(str(x).lower() for x in (raw.get("denied_filenames") or []))
    proc_match = [str(x) for x in (raw.get("process_match") or []) if str(x).strip()]
    if not proc_match:
        raise ValueError(f"Service {name} must declare process_match tokens.")
    for tok in proc_match:
        low = tok.lower()
        if low in FORBIDDEN_CMDLINE_TOKENS or any(m in low for m in FORBIDDEN_CMDLINE_SUBSTRS):
            raise ValueError(f"Service {name} process_match overlaps protected infrastructure.")
    runtime_limits_file_raw = str(raw.get("runtime_limits_file") or "").strip()
    runtime_limits_file: Path | None = None
    if runtime_limits_file_raw:
        rl_path = Path(runtime_limits_file_raw).resolve()
        if _is_forbidden_path(rl_path):
            raise ValueError(f"Service {name} runtime_limits_file touches a protected directory.")
        runtime_limits_file = rl_path
    runtime_limits_schema = dict(raw.get("runtime_limits_schema") or {})
    return {
        "name": name,
        "display_name": str(raw.get("display_name") or name),
        "description": str(raw.get("description") or ""),
        "supervisor_name": sup_name,
        "source_dir": src_dir,
        "releases_dir": rel_dir,
        "python_bin": str(raw.get("python_bin") or "/usr/bin/python3"),
        "allowed_extensions": exts,
        "denied_filenames": denied,
        "max_file_bytes": max(1024, min(int(raw.get("max_file_bytes") or 262144), 4 * 1024 * 1024)),
        "max_files": max(1, min(int(raw.get("max_files") or 64), 512)),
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
        "runtime_limits_schema": runtime_limits_schema,
    }


def _checked_rel_path(spec: dict[str, Any], rel_path: str) -> str:
    clean = checked_path(rel_path)
    low = clean.lower()
    base = Path(clean).name.lower()
    if base in spec["denied_filenames"] or any(m in low for m in FORBIDDEN_NAME_MARKERS):
        raise ValueError(f"Path is forbidden by security policy: {clean}")
    if "__pycache__" in clean.split("/") or any(part.startswith(".") for part in clean.split("/")):
        raise ValueError(f"Hidden or cache paths are not allowed: {clean}")
    ext = Path(clean).suffix.lower()
    if ext not in spec["allowed_extensions"]:
        raise ValueError(f"Extension {ext or '(none)'} is not allowed for service {spec['name']}.")
    target = (spec["source_dir"] / clean).resolve()
    src_root = spec["source_dir"].resolve()
    if target != src_root and src_root not in target.parents:
        raise ValueError("Path escapes service source directory.")
    return clean


def _read_live_tree(spec: dict[str, Any]) -> dict[str, str]:
    root = spec["source_dir"]
    if not root.is_dir():
        return {}
    files: dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith(".") and d != "__pycache__")
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            if full.is_symlink() or not full.is_file():
                continue
            rel = full.relative_to(root).as_posix()
            try:
                clean = _checked_rel_path(spec, rel)
            except ValueError:
                continue
            data = full.read_bytes()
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
    def __init__(self, workspace: Workspace, registry_path: Path | None = None):
        self.workspace = workspace
        self.database = workspace.database
        self._explicit_registry = registry_path
        with transaction(self.database, write=True) as db:
            db.executescript(SCHEMA)

    def _registry_path(self) -> Path:
        if self._explicit_registry is not None:
            return Path(self._explicit_registry)
        env_p = os.environ.get("LING_MANAGED_SERVICES_CONFIG", "").strip()
        return Path(env_p) if env_p else DEFAULT_REGISTRY

    def _require_trusted(self, actor: str) -> None:
        if not trusted_project.authorized(actor):
            raise PermissionError("This OAuth client is not in the owner-approved L3 service ops allowlist (ai1/ge1).")

    def _load_registry(self) -> dict[str, dict[str, Any]]:
        path = self._registry_path()
        if not path.is_file() or path.is_symlink():
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        raw_services = data.get("services") if isinstance(data, dict) else None
        if not isinstance(raw_services, dict):
            return {}
        out: dict[str, dict[str, Any]] = {}
        for name, cfg in raw_services.items():
            if isinstance(cfg, dict):
                out[name] = _validate_spec(name, cfg)
        return out

    def _spec(self, service: str) -> dict[str, Any]:
        clean = _validate_service_name(service)
        reg = self._load_registry()
        if clean not in reg:
            raise ValueError(f"Unknown managed service: {clean}. Available: {sorted(reg)}")
        spec = dict(reg[clean])
        with transaction(self.database) as db:
            row = db.execute("SELECT overrides FROM svc_limit_overrides WHERE service = ?", (clean,)).fetchone()
        if row:
            try:
                overrides = json.loads(row["overrides"])
                if isinstance(overrides, dict):
                    for k, (typ, lo, hi) in OPS_LIMIT_BOUNDS.items():
                        if k in overrides:
                            val = typ(overrides[k])
                            if lo <= val <= hi:
                                spec[k] = val
            except Exception:
                pass
        return spec

    def _read_runtime_limits(self, spec: dict[str, Any]) -> dict[str, Any]:
        schema = spec.get("runtime_limits_schema") or {}
        effective = {k: v.get("default") for k, v in schema.items()}
        rl_file: Path | None = spec.get("runtime_limits_file")
        if rl_file and rl_file.is_file() and not rl_file.is_symlink():
            try:
                stored = json.loads(rl_file.read_text(encoding="utf-8"))
                if isinstance(stored, dict):
                    for k, meta in schema.items():
                        if k in stored:
                            t_fn = float if meta.get("type") == "float" else int
                            v = t_fn(stored[k])
                            if meta["min"] <= v <= meta["max"]:
                                effective[k] = v
            except Exception:
                pass
        return effective

    def get_limits(self, actor: str, service: str) -> dict[str, Any]:
        self._require_trusted(actor)
        spec = self._spec(service)
        ops_current = {k: spec[k] for k in OPS_LIMIT_BOUNDS}
        ops_bounds = {k: {"type": t.__name__, "min": lo, "max": hi} for k, (t, lo, hi) in OPS_LIMIT_BOUNDS.items()}
        return {
            "ok": True,
            "service": spec["name"],
            "ops_limits": ops_current,
            "ops_bounds": ops_bounds,
            "runtime_limits": self._read_runtime_limits(spec),
            "runtime_bounds": spec.get("runtime_limits_schema") or {},
            "hot_reload": bool(spec.get("runtime_limits_file")),
        }

    def set_limits(
        self,
        actor: str,
        service: str,
        *,
        ops_limits: dict[str, Any] | None = None,
        runtime_limits: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self._require_trusted(actor)
        spec = self._spec(service)
        now = int(time.time())
        changed_ops: dict[str, Any] = {}
        changed_runtime: dict[str, Any] = {}

        if ops_limits is not None:
            if not isinstance(ops_limits, dict):
                raise ValueError("ops_limits must be an object.")
            with transaction(self.database, write=True) as db:
                row = db.execute("SELECT overrides FROM svc_limit_overrides WHERE service = ?", (spec["name"],)).fetchone()
                cur = json.loads(row["overrides"]) if row else {}
                for k, raw_v in ops_limits.items():
                    if k not in OPS_LIMIT_BOUNDS:
                        raise ValueError(f"Unsupported or immutable ops_limit key: {k}. Allowed: {sorted(OPS_LIMIT_BOUNDS)}")
                    typ, lo, hi = OPS_LIMIT_BOUNDS[k]
                    val = typ(raw_v)
                    if not (lo <= val <= hi):
                        raise ValueError(f"ops_limits.{k} must be between {lo} and {hi}.")
                    cur[k] = val
                    changed_ops[k] = val
                db.execute(
                    """
                    INSERT INTO svc_limit_overrides (service, overrides, actor, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(service) DO UPDATE SET
                        overrides=excluded.overrides, actor=excluded.actor, updated_at=excluded.updated_at
                    """,
                    (spec["name"], json.dumps(cur, ensure_ascii=False), actor, now),
                )
                audit_event(db, actor, f"svc.{spec['name']}.ops_limits", json.dumps(changed_ops, separators=(",", ":")))

        if runtime_limits is not None:
            if not isinstance(runtime_limits, dict):
                raise ValueError("runtime_limits must be an object.")
            rl_file: Path | None = spec.get("runtime_limits_file")
            schema = spec.get("runtime_limits_schema") or {}
            if not rl_file or not schema:
                raise ValueError(f"Service {spec['name']} does not declare mutable runtime_limits.")
            cur_rt = self._read_runtime_limits(spec)
            for k, raw_v in runtime_limits.items():
                if k not in schema:
                    raise ValueError(f"Unsupported or protected runtime_limit key: {k}. Allowed: {sorted(schema)}")
                meta = schema[k]
                t_fn = float if meta.get("type") == "float" else int
                val = t_fn(raw_v)
                if not (meta["min"] <= val <= meta["max"]):
                    raise ValueError(f"runtime_limits.{k} must be between {meta['min']} and {meta['max']}.")
                cur_rt[k] = val
                changed_runtime[k] = val
            rl_file.parent.mkdir(parents=True, exist_ok=True)
            tmp = rl_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(cur_rt, ensure_ascii=False, indent=2), encoding="utf-8")
            os.chmod(tmp, 0o644)
            os.replace(tmp, rl_file)
            with transaction(self.database, write=True) as db:
                audit_event(db, actor, f"svc.{spec['name']}.runtime_limits", json.dumps(changed_runtime, separators=(",", ":")))

        latest = self.get_limits(actor, spec["name"])
        return {
            **latest,
            "updated_ops": changed_ops,
            "updated_runtime": changed_runtime,
        }

    def _draft_rows(self, db, service: str) -> dict[str, dict[str, Any]]:
        rows = db.execute(
            "SELECT path, version, deleted, content, updated_at FROM svc_drafts WHERE service = ?",
            (service,),
        ).fetchall()
        return {r["path"]: dict(r) for r in rows}

    def _effective_tree(self, spec: dict[str, Any], db, *, target: str = "draft") -> dict[str, str]:
        files = _read_live_tree(spec)
        if target == "live":
            return files
        drafts = self._draft_rows(db, spec["name"])
        for rel, row in drafts.items():
            if row["deleted"]:
                files.pop(rel, None)
            else:
                files[rel] = row["content"]
        return files

    def _active_state(self, db, service: str) -> dict[str, Any]:
        row = db.execute(
            "SELECT current, previous, generation FROM svc_active_release WHERE service = ?",
            (service,),
        ).fetchone()
        return dict(row) if row else {"current": None, "previous": None, "generation": 0}

    def _save_active_state(self, db, service: str, current: int | None, previous: int | None, generation: int) -> None:
        db.execute(
            """
            INSERT INTO svc_active_release (service, current, previous, generation)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(service) DO UPDATE SET
                current=excluded.current,
                previous=excluded.previous,
                generation=excluded.generation
            """,
            (service, current, previous, generation),
        )

    def _encode_bundle(self, service: str, files: dict[str, str]) -> tuple[bytes, str]:
        ordered = {k: files[k] for k in sorted(files)}
        payload = encoded({"service": service, "files": ordered})
        return payload, hash_bytes(payload)

    def _record_release_row(self, db, service: str, files: dict[str, str], *, note: str, actor: str) -> tuple[int, str, bytes]:
        payload, digest = self._encode_bundle(service, files)
        now = int(time.time())
        db.execute(
            """
            INSERT INTO svc_releases (service, sha256, manifest, note, actor, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(service, sha256) DO NOTHING
            """,
            (service, digest, payload.decode("utf-8"), str(note or "")[:200], actor, now),
        )
        rid = int(db.execute(
            "SELECT id FROM svc_releases WHERE service = ? AND sha256 = ?",
            (service, digest),
        ).fetchone()[0])
        return rid, digest, payload

    # ---------- Read / Browse / Version Inspection ----------

    def list_services(self, actor: str) -> dict[str, Any]:
        self._require_trusted(actor)
        reg = self._load_registry()
        items = []
        with transaction(self.database) as db:
            for name, spec in sorted(reg.items()):
                pids = _find_service_pids(spec)
                health = _check_health(spec)
                active = self._active_state(db, name)
                draft_cnt = db.execute("SELECT COUNT(*) FROM svc_drafts WHERE service = ?", (name,)).fetchone()[0]
                items.append({
                    "service": name,
                    "display_name": spec["display_name"],
                    "description": spec["description"],
                    "supervisor_name": spec["supervisor_name"],
                    "running": bool(pids),
                    "pids": pids,
                    "health": health,
                    "active_release": active,
                    "pending_drafts": draft_cnt,
                    "allowed_extensions": list(spec["allowed_extensions"]),
                })
        return {"ok": True, "count": len(items), "services": items}

    def list_files(self, actor: str, service: str, prefix: str = "") -> dict[str, Any]:
        self._require_trusted(actor)
        spec = self._spec(service)
        clean_prefix = checked_path(prefix) if prefix else ""
        live = _read_live_tree(spec)
        with transaction(self.database) as db:
            drafts = self._draft_rows(db, spec["name"])
        all_paths = sorted(set(live) | set(drafts))
        items = []
        for rel in all_paths:
            if clean_prefix and not (rel == clean_prefix or rel.startswith(clean_prefix + "/")):
                continue
            in_live = rel in live
            dr = drafts.get(rel)
            live_sha = hash_bytes(live[rel].encode("utf-8")) if in_live else None
            if dr is None:
                status = "clean"
                size = len(live[rel].encode("utf-8"))
                ver = 0
                eff_sha = live_sha
            elif dr["deleted"]:
                status = "deleted"
                size = 0
                ver = dr["version"]
                eff_sha = None
            else:
                eff_sha = hash_bytes(dr["content"].encode("utf-8"))
                status = "created" if not in_live else ("modified" if eff_sha != live_sha else "clean")
                size = len(dr["content"].encode("utf-8"))
                ver = dr["version"]
            items.append({
                "path": rel,
                "status": status,
                "bytes": size,
                "draft_version": ver,
                "live_sha256": live_sha[:12] if live_sha else None,
                "effective_sha256": eff_sha[:12] if eff_sha else None,
            })
        return {"ok": True, "service": spec["name"], "count": len(items), "files": items}

    def read_file(self, actor: str, service: str, path: str, source: str = "draft") -> dict[str, Any]:
        self._require_trusted(actor)
        spec = self._spec(service)
        clean = _checked_rel_path(spec, path)
        src_mode = (source or "draft").strip().lower()
        if src_mode not in {"draft", "live"}:
            raise ValueError("source must be 'draft' or 'live'.")
        live = _read_live_tree(spec)
        with transaction(self.database) as db:
            dr = db.execute(
                "SELECT version, deleted, content, updated_at FROM svc_drafts WHERE service = ? AND path = ?",
                (spec["name"], clean),
            ).fetchone()
        if src_mode == "live" or dr is None:
            if clean not in live:
                raise ValueError(f"File not found in live service: {clean}")
            content = live[clean]
            ver = 0
            actual_source = "live"
        else:
            if dr["deleted"]:
                raise ValueError(f"File is marked deleted in draft: {clean}")
            content = dr["content"]
            ver = int(dr["version"])
            actual_source = "draft"
        raw = content.encode("utf-8")
        return {
            "ok": True,
            "service": spec["name"],
            "path": clean,
            "source": actual_source,
            "version": ver,
            "bytes": len(raw),
            "sha256": hash_bytes(raw),
            "content": content,
        }

    # ---------- Create / Edit / Patch / Import / Version Management ----------

    def _next_history_version(self, db, service: str, path: str) -> int:
        row = db.execute(
            "SELECT COALESCE(MAX(version), 0) FROM svc_draft_history WHERE service = ? AND path = ?",
            (service, path),
        ).fetchone()
        return int(row[0]) + 1

    def create_file(self, actor: str, service: str, path: str, content: str) -> dict[str, Any]:
        self._require_trusted(actor)
        spec = self._spec(service)
        clean = _checked_rel_path(spec, path)
        if not isinstance(content, str):
            raise ValueError("content must be a UTF-8 string.")
        raw = content.encode("utf-8")
        if len(raw) > spec["max_file_bytes"]:
            raise ValueError(f"File exceeds {spec['max_file_bytes']} byte limit.")
        live = _read_live_tree(spec)
        now = int(time.time())
        with transaction(self.database, write=True) as db:
            drafts = self._draft_rows(db, spec["name"])
            if (clean in live and (clean not in drafts or not drafts[clean]["deleted"])) or (
                clean in drafts and not drafts[clean]["deleted"]
            ):
                raise ValueError(f"File already exists: {clean}. Use svc_write or svc_patch instead.")
            eff_count = len((set(live) | {p for p, r in drafts.items() if not r["deleted"]}) - {p for p, r in drafts.items() if r["deleted"]})
            if eff_count + 1 > spec["max_files"]:
                raise ValueError("Maximum file count reached for service.")
            new_ver = max((drafts[clean]["version"] if clean in drafts else 0) + 1, self._next_history_version(db, spec["name"], clean))
            db.execute(
                """
                INSERT INTO svc_drafts (service, path, version, deleted, content, updated_at)
                VALUES (?, ?, ?, 0, ?, ?)
                ON CONFLICT(service, path) DO UPDATE SET
                    version=excluded.version, deleted=0, content=excluded.content, updated_at=excluded.updated_at
                """,
                (spec["name"], clean, new_ver, content, now),
            )
            db.execute(
                "INSERT INTO svc_draft_history VALUES (?, ?, ?, 0, ?, ?, ?)",
                (spec["name"], clean, new_ver, content, actor, now),
            )
            audit_event(db, actor, f"svc.{spec['name']}.create", f"{clean}@v{new_ver}")
        return {"ok": True, "service": spec["name"], "path": clean, "version": new_ver, "bytes": len(raw), "sha256": hash_bytes(raw)}

    def write_file(self, actor: str, service: str, path: str, content: str, expected_version: int) -> dict[str, Any]:
        self._require_trusted(actor)
        spec = self._spec(service)
        clean = _checked_rel_path(spec, path)
        if not isinstance(content, str):
            raise ValueError("content must be a UTF-8 string.")
        raw = content.encode("utf-8")
        if len(raw) > spec["max_file_bytes"]:
            raise ValueError(f"File exceeds {spec['max_file_bytes']} byte limit.")
        live = _read_live_tree(spec)
        now = int(time.time())
        with transaction(self.database, write=True) as db:
            dr = db.execute(
                "SELECT version, deleted, content FROM svc_drafts WHERE service = ? AND path = ?",
                (spec["name"], clean),
            ).fetchone()
            current_ver = int(dr["version"]) if dr else 0
            if dr is None and clean not in live:
                raise ValueError(f"File does not exist: {clean}. Use svc_create first.")
            if current_ver != int(expected_version):
                raise ValueError(f"Version conflict for {clean}: expected {expected_version}, current is {current_ver}.")
            # Preserve live baseline as v0 in history on first draft edit
            if dr is None and clean in live:
                db.execute(
                    "INSERT OR IGNORE INTO svc_draft_history VALUES (?, ?, 0, 0, ?, 'live', ?)",
                    (spec["name"], clean, live[clean], now),
                )
            new_ver = max(current_ver + 1, self._next_history_version(db, spec["name"], clean))
            db.execute(
                """
                INSERT INTO svc_drafts (service, path, version, deleted, content, updated_at)
                VALUES (?, ?, ?, 0, ?, ?)
                ON CONFLICT(service, path) DO UPDATE SET
                    version=excluded.version, deleted=0, content=excluded.content, updated_at=excluded.updated_at
                """,
                (spec["name"], clean, new_ver, content, now),
            )
            db.execute(
                "INSERT INTO svc_draft_history VALUES (?, ?, ?, 0, ?, ?, ?)",
                (spec["name"], clean, new_ver, content, actor, now),
            )
            audit_event(db, actor, f"svc.{spec['name']}.write", f"{clean}@v{new_ver}")
        return {"ok": True, "service": spec["name"], "path": clean, "version": new_ver, "bytes": len(raw), "sha256": hash_bytes(raw)}

    def patch_file(
        self,
        actor: str,
        service: str,
        path: str,
        old_text: str,
        new_text: str,
        expected_version: int,
    ) -> dict[str, Any]:
        self._require_trusted(actor)
        if not old_text:
            raise ValueError("old_text must not be empty.")
        current = self.read_file(actor, service, path, source="draft")
        if current["version"] != int(expected_version):
            raise ValueError(f"Version conflict for {path}: expected {expected_version}, current is {current['version']}.")
        hits = current["content"].count(old_text)
        if hits == 0:
            raise ValueError("old_text was not found in the file.")
        if hits > 1:
            raise ValueError(f"old_text matched {hits} times; provide more surrounding context so it matches once.")
        updated = current["content"].replace(old_text, new_text, 1)
        return self.write_file(actor, service, path, updated, expected_version)

    def import_from_workspace(
        self,
        actor: str,
        service: str,
        workspace_path: str,
        target_path: str,
        expected_version: int = -1,
    ) -> dict[str, Any]:
        """Copy a file from the LingServer development workspace into a managed service's staging tree."""
        self._require_trusted(actor)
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
        self._require_trusted(actor)
        spec = self._spec(service)
        clean = _checked_rel_path(spec, path)
        live = _read_live_tree(spec)
        with transaction(self.database) as db:
            rows = db.execute(
                "SELECT version, deleted, length(CAST(content AS BLOB)) AS bytes, actor, created_at FROM svc_draft_history WHERE service = ? AND path = ? ORDER BY version DESC LIMIT 30",
                (spec["name"], clean),
            ).fetchall()
            out: dict[str, Any] = {
                "ok": True,
                "service": spec["name"],
                "path": clean,
                "exists_in_live": clean in live,
                "live_sha256": hash_bytes(live[clean].encode("utf-8"))[:12] if clean in live else None,
                "versions": [dict(r) for r in rows],
            }
            if int(version) >= 0:
                vrow = db.execute(
                    "SELECT version, deleted, content, actor, created_at FROM svc_draft_history WHERE service = ? AND path = ? AND version = ?",
                    (spec["name"], clean, int(version)),
                ).fetchone()
                if vrow is None:
                    raise ValueError(f"Version {version} not found for {clean}.")
                out["selected"] = dict(vrow)
            return out

    def revert_file(self, actor: str, service: str, path: str, version: int = 0) -> dict[str, Any]:
        """version=0 discards staged draft back to live; version>0 restores a historical draft version."""
        self._require_trusted(actor)
        spec = self._spec(service)
        clean = _checked_rel_path(spec, path)
        now = int(time.time())
        with transaction(self.database, write=True) as db:
            if int(version) == 0:
                cur = db.execute("DELETE FROM svc_drafts WHERE service = ? AND path = ?", (spec["name"], clean))
                audit_event(db, actor, f"svc.{spec['name']}.discard_draft", clean)
                return {"ok": True, "service": spec["name"], "path": clean, "action": "discarded_to_live", "removed_draft": cur.rowcount > 0}
            hrow = db.execute(
                "SELECT content, deleted FROM svc_draft_history WHERE service = ? AND path = ? AND version = ?",
                (spec["name"], clean, int(version)),
            ).fetchone()
            if hrow is None:
                raise ValueError(f"Historical version {version} not found for {clean}.")
            dr = db.execute("SELECT version FROM svc_drafts WHERE service = ? AND path = ?", (spec["name"], clean)).fetchone()
            new_ver = max((int(dr["version"]) if dr else 0) + 1, self._next_history_version(db, spec["name"], clean))
            db.execute(
                """
                INSERT INTO svc_drafts (service, path, version, deleted, content, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(service, path) DO UPDATE SET
                    version=excluded.version, deleted=excluded.deleted, content=excluded.content, updated_at=excluded.updated_at
                """,
                (spec["name"], clean, new_ver, int(hrow["deleted"]), hrow["content"], now),
            )
            db.execute(
                "INSERT INTO svc_draft_history VALUES (?, ?, ?, ?, ?, ?, ?)",
                (spec["name"], clean, new_ver, int(hrow["deleted"]), hrow["content"], actor, now),
            )
            audit_event(db, actor, f"svc.{spec['name']}.revert", f"{clean}@v{version}->v{new_ver}")
            return {"ok": True, "service": spec["name"], "path": clean, "action": "reverted", "restored_from": int(version), "new_version": new_ver}

    # ---------- Static Check, Compile & Functional Testing ----------

    def _verify_files(self, spec: dict[str, Any], files: dict[str, str], *, run_smoke: bool = True) -> dict[str, Any]:
        t0 = time.perf_counter()
        if not files:
            return {"ok": False, "compile_ok": False, "smoke_ok": False, "errors": [{"error": "No source files in bundle."}]}

        syntax_errors = []
        for rel, content in sorted(files.items()):
            try:
                _checked_rel_path(spec, rel)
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
            return {
                "ok": False,
                "compile_ok": False,
                "smoke_ok": False,
                "files_checked": len(files),
                "errors": syntax_errors,
                "duration_sec": round(time.perf_counter() - t0, 2),
            }

        with tempfile.TemporaryDirectory(prefix=f"svc-stage-{spec['name']}-") as tmp:
            stage_dir = Path(tmp)
            py_files: list[str] = []
            for rel, content in sorted(files.items()):
                dst = stage_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                dst.write_text(content, encoding="utf-8")
                if rel.endswith(".py"):
                    py_files.append(str(dst))

            compile_ok = True
            compile_stderr = ""
            if spec["compile_check"] and py_files:
                cp = subprocess.run(
                    [spec["python_bin"], "-B", "-m", "py_compile", *py_files],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                compile_ok = cp.returncode == 0
                compile_stderr = _redact_text(cp.stderr)[-2000:]
                if not compile_ok:
                    return {
                        "ok": False,
                        "compile_ok": False,
                        "smoke_ok": False,
                        "files_checked": len(files),
                        "errors": [{"stage": "py_compile", "stderr": compile_stderr}],
                        "duration_sec": round(time.perf_counter() - t0, 2),
                    }

            smoke_ok = True
            smoke_rc = 0
            stdout_tail = ""
            stderr_tail = ""
            if run_smoke and spec["test_cmd"]:
                cmd = [arg.replace("{stage_dir}", str(stage_dir)) for arg in spec["test_cmd"]]
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "HOME": str(stage_dir),
                    "TMPDIR": str(stage_dir),
                    "PYTHONDONTWRITEBYTECODE": "1",
                }
                for k, v in spec["test_env"].items():
                    env[k] = v.replace("{stage_dir}", str(stage_dir))
                try:
                    sp = subprocess.run(
                        cmd,
                        cwd=str(stage_dir),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=spec["test_timeout_sec"],
                        check=False,
                    )
                    smoke_rc = sp.returncode
                    smoke_ok = sp.returncode == 0
                    stdout_tail = _redact_text(sp.stdout)[-3000:]
                    stderr_tail = _redact_text(sp.stderr)[-3000:]
                except subprocess.TimeoutExpired as err:
                    smoke_ok = False
                    smoke_rc = -1
                    stderr_tail = f"Test command timed out after {spec['test_timeout_sec']}s: {_redact_text(str(err.stderr or ''))[-1000:]}"

            return {
                "ok": compile_ok and smoke_ok,
                "compile_ok": compile_ok,
                "smoke_ok": smoke_ok,
                "smoke_exit_code": smoke_rc,
                "files_checked": len(files),
                "errors": [] if (compile_ok and smoke_ok) else [{"stage": "smoke_test", "exit_code": smoke_rc}],
                "stdout_tail": stdout_tail,
                "stderr_tail": stderr_tail,
                "duration_sec": round(time.perf_counter() - t0, 2),
            }

    def test_service(self, actor: str, service: str, target: str = "draft", run_smoke: bool = True) -> dict[str, Any]:
        self._require_trusted(actor)
        spec = self._spec(service)
        t_mode = (target or "draft").strip().lower()
        if t_mode not in {"draft", "live"}:
            raise ValueError("target must be 'draft' or 'live'.")
        with transaction(self.database) as db:
            files = self._effective_tree(spec, db, target=t_mode)
        res = self._verify_files(spec, files, run_smoke=bool(run_smoke))
        return {"service": spec["name"], "target": t_mode, **res}

    # ---------- Build, Deploy, Restart, Auto-Rollback & Rollback ----------

    def build_release(self, actor: str, service: str, note: str = "") -> dict[str, Any]:
        self._require_trusted(actor)
        spec = self._spec(service)
        live = _read_live_tree(spec)
        with transaction(self.database) as db:
            files = self._effective_tree(spec, db, target="draft")
            active = self._active_state(db, spec["name"])

        test_res = self._verify_files(spec, files, run_smoke=True)
        if not test_res["ok"]:
            return {
                "ok": False,
                "service": spec["name"],
                "error": "Build rejected: syntax, compile, or functional smoke test failed.",
                "test": test_res,
            }

        changed = sorted(
            p for p in (set(live) | set(files))
            if live.get(p) != files.get(p)
        )
        with transaction(self.database, write=True) as db:
            rid, digest, payload = self._record_release_row(db, spec["name"], files, note=note, actor=actor)
            audit_event(db, actor, f"svc.{spec['name']}.build", f"rel#{rid}:{digest[:12]}")

        builds_dir = spec["releases_dir"] / "builds"
        builds_dir.mkdir(parents=True, exist_ok=True)
        bfile = builds_dir / f"rel-{rid}-{digest[:12]}.json"
        if not bfile.exists():
            bfile.write_bytes(payload)
            try:
                os.chmod(bfile, 0o600)
            except OSError:
                pass

        return {
            "ok": True,
            "service": spec["name"],
            "release_id": rid,
            "sha256": digest,
            "files_count": len(files),
            "changed_files": changed,
            "active_generation": active["generation"],
            "test": {
                "ok": True,
                "files_checked": test_res["files_checked"],
                "duration_sec": test_res["duration_sec"],
                "stdout_tail": test_res["stdout_tail"][-400:],
            },
        }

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
        # First wait briefly for old PIDs to exit and Supervisor to spawn a fresh PID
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

    def _create_backup(self, spec: dict[str, Any], live_files: dict[str, str]) -> dict[str, Any]:
        backups_dir = spec["releases_dir"] / "backups"
        backups_dir.mkdir(parents=True, exist_ok=True)
        payload, digest = self._encode_bundle(spec["name"], live_files)
        ts = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        bname = f"backup-{ts}-{digest[:12]}.json"
        bpath = backups_dir / bname
        bpath.write_bytes(payload)
        try:
            os.chmod(bpath, 0o600)
        except OSError:
            pass
        # Keep latest 20 backups to protect disk quota
        existing = sorted(backups_dir.glob("backup-*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
        for stale in existing[20:]:
            stale.unlink(missing_ok=True)
        return {"backup_id": bname, "sha256": digest, "files_count": len(live_files)}

    def deploy_release(
        self,
        actor: str,
        service: str,
        release_id: int,
        sha256: str,
        expected_generation: int,
    ) -> dict[str, Any]:
        self._require_trusted(actor)
        spec = self._spec(service)
        spec["releases_dir"].mkdir(parents=True, exist_ok=True)

        with (spec["releases_dir"] / ".deploy.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with transaction(self.database) as db:
                active = self._active_state(db, spec["name"])
                if active["generation"] != int(expected_generation):
                    raise ValueError(f"Generation mismatch: expected {expected_generation}, active is {active['generation']}.")
                row = db.execute(
                    "SELECT id, sha256, manifest FROM svc_releases WHERE id = ? AND service = ?",
                    (int(release_id), spec["name"]),
                ).fetchone()
                if row is None:
                    raise ValueError(f"Release {release_id} not found for service {spec['name']}.")
                if row["sha256"] != sha256 or hash_bytes(row["manifest"].encode("utf-8")) != row["sha256"]:
                    raise ValueError("Release SHA-256 verification failed.")
                target_files = json.loads(row["manifest"])["files"]

            # 1. Pre-deploy syntax, compile, and smoke re-verification
            pre_test = self._verify_files(spec, target_files, run_smoke=True)
            if not pre_test["ok"]:
                return {
                    "ok": False,
                    "service": spec["name"],
                    "deployed": False,
                    "error": "Pre-deploy verification failed; live files were not modified.",
                    "test": pre_test,
                }

            # 2. Pre-deploy backup of current live tree
            live_before = _read_live_tree(spec)
            backup_info = self._create_backup(spec, live_before)
            with transaction(self.database, write=True) as db:
                prev_rel_id = active["current"]
                if prev_rel_id is None and live_before:
                    prev_rel_id, _, _ = self._record_release_row(
                        db, spec["name"], live_before, note="auto pre-deploy live baseline", actor="system"
                    )

            # 3. Atomic write + independent restart + post-deploy health check
            sync_info = _write_tree_atomic(spec, target_files)
            restart_res = self._restart_and_wait_health(spec)

            # 4. Automatic rollback on failure!
            if not restart_res["ok"]:
                _write_tree_atomic(spec, live_before)
                rb_res = self._restart_and_wait_health(spec)
                with transaction(self.database, write=True) as db:
                    audit_event(db, actor, f"svc.{spec['name']}.deploy_auto_rollback", f"rel#{release_id}")
                return {
                    "ok": False,
                    "service": spec["name"],
                    "deployed": False,
                    "rolled_back": True,
                    "rollback_healthy": rb_res["ok"],
                    "error": restart_res.get("error") or "Post-deploy health check failed.",
                    "failed_health": restart_res.get("health"),
                    "rollback_health": rb_res.get("health"),
                    "backup": backup_info,
                }

            # 5. Commit active release & clear matching staged drafts
            new_gen = active["generation"] + 1
            with transaction(self.database, write=True) as db:
                self._save_active_state(db, spec["name"], int(release_id), prev_rel_id, new_gen)
                drafts = self._draft_rows(db, spec["name"])
                for dpath, drow in drafts.items():
                    if drow["deleted"] and dpath not in target_files:
                        db.execute("DELETE FROM svc_drafts WHERE service = ? AND path = ?", (spec["name"], dpath))
                    elif not drow["deleted"] and target_files.get(dpath) == drow["content"]:
                        db.execute("DELETE FROM svc_drafts WHERE service = ? AND path = ?", (spec["name"], dpath))
                audit_event(db, actor, f"svc.{spec['name']}.deploy", f"rel#{release_id}@gen{new_gen}")

            return {
                "ok": True,
                "service": spec["name"],
                "deployed": True,
                "release_id": int(release_id),
                "sha256": sha256,
                "generation": new_gen,
                "previous_release_id": prev_rel_id,
                "backup": backup_info,
                "sync": sync_info,
                "restart": restart_res,
            }

    def rollback_release(
        self,
        actor: str,
        service: str,
        expected_generation: int,
        target_release_id: int = 0,
    ) -> dict[str, Any]:
        self._require_trusted(actor)
        spec = self._spec(service)
        spec["releases_dir"].mkdir(parents=True, exist_ok=True)

        with (spec["releases_dir"] / ".deploy.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with transaction(self.database) as db:
                active = self._active_state(db, spec["name"])
                if active["generation"] != int(expected_generation):
                    raise ValueError(f"Generation mismatch: expected {expected_generation}, active is {active['generation']}.")
                tid = int(target_release_id or 0) or active["previous"]
                if not tid:
                    raise ValueError(f"No previous release available to roll back for {spec['name']}.")
                row = db.execute(
                    "SELECT id, sha256, manifest FROM svc_releases WHERE id = ? AND service = ?",
                    (int(tid), spec["name"]),
                ).fetchone()
                if row is None or hash_bytes(row["manifest"].encode("utf-8")) != row["sha256"]:
                    raise ValueError(f"Target rollback release {tid} is missing or corrupted.")
                target_files = json.loads(row["manifest"])["files"]

            live_before = _read_live_tree(spec)
            backup_info = self._create_backup(spec, live_before)
            sync_info = _write_tree_atomic(spec, target_files)
            restart_res = self._restart_and_wait_health(spec)
            new_gen = active["generation"] + 1
            with transaction(self.database, write=True) as db:
                self._save_active_state(db, spec["name"], int(tid), active["current"], new_gen)
                audit_event(db, actor, f"svc.{spec['name']}.rollback", f"rel#{tid}@gen{new_gen}")

            return {
                "ok": restart_res["ok"],
                "service": spec["name"],
                "rolled_back_to": int(tid),
                "sha256": row["sha256"],
                "generation": new_gen,
                "backup_before_rollback": backup_info,
                "sync": sync_info,
                "restart": restart_res,
            }

    def restart_service(self, actor: str, service: str) -> dict[str, Any]:
        self._require_trusted(actor)
        spec = self._spec(service)
        spec["releases_dir"].mkdir(parents=True, exist_ok=True)
        with (spec["releases_dir"] / ".deploy.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            res = self._restart_and_wait_health(spec)
        with transaction(self.database, write=True) as db:
            audit_event(db, actor, f"svc.{spec['name']}.restart", f"ok={res['ok']}")
        return {"service": spec["name"], **res}

    def read_logs(self, actor: str, service: str, stream: str = "stderr", lines: int = 100) -> dict[str, Any]:
        self._require_trusted(actor)
        spec = self._spec(service)
        s_name = (stream or "stderr").strip().lower()
        log_map = spec["log_files"]
        if s_name not in log_map:
            raise ValueError(f"Unknown log stream {s_name}. Available: {sorted(log_map)}")
        log_path = log_map[s_name]
        lim = max(1, min(int(lines or 100), 400))
        if not log_path.is_file() or log_path.is_symlink():
            return {"ok": True, "service": spec["name"], "stream": s_name, "lines": 0, "content": ""}
        # Read tail bounded to 128 KB raw, then slice last N lines and redact secrets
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
        self._require_trusted(actor)
        spec = self._spec(service)
        with transaction(self.database) as db:
            active = self._active_state(db, spec["name"])
            recent = [
                dict(r) for r in db.execute(
                    "SELECT id, sha256, note, actor, created_at FROM svc_releases WHERE service = ? ORDER BY id DESC LIMIT 20",
                    (spec["name"],),
                )
            ]
        backups_dir = spec["releases_dir"] / "backups"
        backups = []
        if backups_dir.is_dir():
            for p in sorted(backups_dir.glob("backup-*.json"), key=lambda x: x.stat().st_mtime, reverse=True)[:20]:
                backups.append({"backup_id": p.name, "bytes": p.stat().st_size, "created": int(p.stat().st_mtime)})
        return {
            "ok": True,
            "service": spec["name"],
            "active": active,
            "releases": recent,
            "backups": backups,
        }
