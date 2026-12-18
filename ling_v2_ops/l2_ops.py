"""L2 Controlled Ops (strictly read-only): service status and whitelisted log reading."""

from __future__ import annotations

import http.client
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .audit_store import AuditStore
from .models import AuthContext, OpsError, Role

CommandRunner = Callable[[Sequence[str], float], tuple[int, str, str]]
HealthTarget = tuple[str, int, str]
HealthChecker = Callable[[HealthTarget, float], dict[str, Any]]

DEFAULT_ALLOWED_SERVICES: tuple[str, ...] = (
    "ling-gw",
    "ling-ctrl",
    "ling-exec",
    "caddy",
    "shared-tunnel",
)

DEFAULT_HEALTH_ENDPOINTS: dict[str, HealthTarget] = {
    "ling-gw": ("127.0.0.1", 18770, "/v2/healthz"),
    "ling-ctrl": ("127.0.0.1", 18771, "/healthz"),
    "ling-exec": ("127.0.0.1", 18772, "/healthz"),
}

# Redact quoted fields before generic bearer and unquoted assignments so
# JSON values containing spaces or escaped quotes are not partly exposed.
_SENSITIVE_FIELD = (
    r"\b(?:[\w-]*(?:token|secret|password|passwd|api[_-]?key)"
    r"|sessdata|bili_jct|buvid3|dedeuserid|ac_time_value|cookie|set-cookie)\b"
)
_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(
            rf'''(?i)({_SENSITIVE_FIELD}["']?\s*[=:]\s*)(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')'''
        ),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r'''(?im)(\b(?:set-cookie|cookie)\s*:\s*)[^\r\n]+'''),
        r"\1[REDACTED]",
    ),
    (re.compile(r"(?i)((?:Bearer|Basic)\s+)[A-Za-z0-9._\-~+/]+=*"), r"\1[REDACTED]"),
    (
        re.compile(rf'''(?i)({_SENSITIVE_FIELD}["']?\s*[=:]\s*)([^\s,;"']+)'''),
        r"\1[REDACTED]",
    ),
)

@dataclass(frozen=True)
class LogSource:
    """Whitelisted log directory and filename mapping."""

    name: str
    base_dir: Path
    relative_path: str


def default_command_runner(cmd: Sequence[str], timeout: float) -> tuple[int, str, str]:
    proc = subprocess.run(
        list(cmd),
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout, proc.stderr


def default_health_checker(target: HealthTarget, timeout: float) -> dict[str, Any]:
    host, port, path = target
    conn = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        conn.request("GET", path)
        resp = conn.getresponse()
        resp.read()
        return {"ok": 200 <= resp.status < 300, "http_status": resp.status}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "http_status": None, "error": str(exc)}
    finally:
        conn.close()


def redact_sensitive_text(text: str) -> str:
    redacted = text
    for pattern, repl in _REDACTION_PATTERNS:
        redacted = pattern.sub(repl, redacted)
    return redacted


class L2OpsService:
    """Read-only controlled operations for Altare ai1 (Supervisor + PRoot safe)."""

    MAX_LOG_LINES = 200
    MAX_LOG_BYTES = 65536

    def __init__(
        self,
        audit: AuditStore,
        *,
        allowed_services: Sequence[str] = DEFAULT_ALLOWED_SERVICES,
        health_endpoints: Mapping[str, HealthTarget] = DEFAULT_HEALTH_ENDPOINTS,
        log_sources: Mapping[str, LogSource] | None = None,
        supervisorctl_bin: str = "supervisorctl",
        supervisor_conf: str = "/root/.local/share/ling-v2/supervisord-v2.conf",
        command_runner: CommandRunner = default_command_runner,
        health_checker: HealthChecker = default_health_checker,
    ) -> None:
        self.audit = audit
        self.allowed_services = tuple(allowed_services)
        self.health_endpoints = dict(health_endpoints)
        self.log_sources = dict(log_sources or self._default_log_sources())
        self.supervisorctl_bin = supervisorctl_bin
        self.supervisor_conf = supervisor_conf
        self.command_runner = command_runner
        self.health_checker = health_checker

    @staticmethod
    def _default_log_sources() -> dict[str, LogSource]:
        v2_logs = Path("/root/.local/share/ling-v2/logs")
        gw_logs = Path("/root/.local/share/ling-gateway/logs")
        return {
            "ling-gw": LogSource("ling-gw", v2_logs, "ling-gw.log"),
            "ling-ctrl": LogSource("ling-ctrl", v2_logs, "ling-ctrl.log"),
            "ling-exec": LogSource("ling-exec", v2_logs, "ling-exec.log"),
            "supervisord-v2": LogSource("supervisord-v2", v2_logs, "supervisord.log"),
            "caddy": LogSource("caddy", gw_logs, "caddy.log"),
            "shared-tunnel": LogSource("shared-tunnel", gw_logs, "shared-tunnel.log"),
        }

    def get_status(
        self,
        auth: AuthContext,
        *,
        services: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Inspect whitelisted Supervisor processes and loopback health endpoints."""
        try:
            auth.require_role(Role.L2_OPS)
        except OpsError as exc:
            self.audit.record_audit(
                actor_id=auth.actor_id or "anonymous",
                role=auth.role.name,
                layer="L2",
                action="ops_status",
                target=",".join(services or self.allowed_services),
                outcome="denied",
                detail=exc.to_dict(),
            )
            raise

        requested = list(services) if services else list(self.allowed_services)
        unknown = [s for s in requested if s not in self.allowed_services]
        if unknown:
            raise OpsError(
                400,
                "invalid_service",
                f"Service(s) not in L2 status allowlist: {', '.join(unknown)}",
            )

        supervisor_states = self._query_supervisor(requested)
        health_states: dict[str, Any] = {}
        for svc in requested:
            if svc in self.health_endpoints:
                health_states[svc] = self.health_checker(self.health_endpoints[svc], 3.0)

        result = {
            "ok": True,
            "services": {
                svc: {
                    "supervisor": supervisor_states.get(svc, "UNKNOWN"),
                    "health": health_states.get(svc),
                }
                for svc in requested
            },
        }
        self.audit.record_audit(
            actor_id=auth.actor_id,
            role=auth.role.name,
            layer="L2",
            action="ops_status",
            target=",".join(requested),
            outcome="allowed",
            detail={"service_count": len(requested)},
        )
        return result

    def _query_supervisor(self, services: Sequence[str]) -> dict[str, str]:
        cmd = [self.supervisorctl_bin, "-c", self.supervisor_conf, "status", *services]
        try:
            code, stdout, stderr = self.command_runner(cmd, 5.0)
        except Exception as exc:  # noqa: BLE001
            return {svc: f"UNAVAILABLE ({exc})" for svc in services}

        parsed: dict[str, str] = {}
        for raw_line in (stdout or "").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            parts = line.split(None, 2)
            if len(parts) >= 2 and parts[0] in services:
                parsed[parts[0]] = " ".join(parts[1:])

        if not parsed and code != 0:
            err = (stderr or stdout or f"exit={code}").strip()
            return {svc: f"ERROR ({err})" for svc in services}
        return parsed

    def read_log(
        self,
        auth: AuthContext,
        *,
        source: str,
        lines: int = 80,
    ) -> dict[str, Any]:
        """Read tail lines from a strictly whitelisted log source with secret redaction."""
        try:
            auth.require_role(Role.L2_OPS)
        except OpsError as exc:
            self.audit.record_audit(
                actor_id=auth.actor_id or "anonymous",
                role=auth.role.name,
                layer="L2",
                action="ops_read_log",
                target=source,
                outcome="denied",
                detail=exc.to_dict(),
            )
            raise

        if source not in self.log_sources:
            self.audit.record_audit(
                actor_id=auth.actor_id,
                role=auth.role.name,
                layer="L2",
                action="ops_read_log",
                target=source,
                outcome="denied",
                detail={"error": "invalid_log_source"},
            )
            raise OpsError(
                400,
                "invalid_log_source",
                f"Log source '{source}' is not in the L2 allowlist.",
            )

        log_spec = self.log_sources[source]
        safe_path = self._resolve_safe_log_path(log_spec)
        line_limit = max(1, min(int(lines), self.MAX_LOG_LINES))

        if not safe_path.exists():
            raise OpsError(404, "log_not_found", f"Log file for '{source}' does not exist yet.")

        raw_tail = self._read_tail_bytes(safe_path, self.MAX_LOG_BYTES)
        all_lines = raw_tail.splitlines()
        selected = all_lines[-line_limit:]
        redacted_lines = [redact_sensitive_text(line) for line in selected]

        self.audit.record_audit(
            actor_id=auth.actor_id,
            role=auth.role.name,
            layer="L2",
            action="ops_read_log",
            target=source,
            outcome="allowed",
            detail={"lines_returned": len(redacted_lines)},
        )
        return {
            "source": source,
            "lines_returned": len(redacted_lines),
            "content": "\n".join(redacted_lines),
        }

    @staticmethod
    def _resolve_safe_log_path(log_spec: LogSource) -> Path:
        if ".." in Path(log_spec.relative_path).parts:
            raise OpsError(403, "path_traversal", "Parent traversal is forbidden.")
        base_real = Path(os.path.realpath(log_spec.base_dir))
        candidate = log_spec.base_dir / log_spec.relative_path
        resolved = Path(os.path.realpath(candidate))
        try:
            resolved.relative_to(base_real)
        except ValueError as exc:
            raise OpsError(
                403,
                "symlink_escape",
                "Resolved log path escapes the allowed log directory.",
            ) from exc
        return resolved

    @staticmethod
    def _read_tail_bytes(path: Path, max_bytes: int) -> str:
        size = path.stat().st_size
        with path.open("rb") as fh:
            partial_line = False
            if size > max_bytes:
                # A suffix of a credential may have no identifying field name.
                # Drop a line cut by the byte limit instead of returning it.
                fh.seek(size - max_bytes - 1)
                partial_line = fh.read(1) != b"\n"
            data = fh.read(max_bytes)
        if partial_line:
            _, separator, data = data.partition(b"\n")
            if not separator:
                return ""
        return data.decode("utf-8", errors="replace")
