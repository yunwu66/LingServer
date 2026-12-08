"""L3 Admin Operations: direct single-step execution with strict per-action authorization."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping

from .audit_store import AuditStore
from .l2_ops import CommandRunner, default_command_runner
from .models import AuthContext, OpsError, Role


@dataclass(frozen=True)
class L3ActionSpec:
    """Declarative specification for one individually-authorized L3 admin action."""

    action_id: str
    description: str
    allowed_targets: tuple[str, ...]
    build_command: Callable[[str], list[str]]
    timeout_seconds: float = 15.0


def build_default_l3_actions(
    *,
    supervisorctl_bin: str = "supervisorctl",
    supervisor_conf: str = "/root/.local/share/ling-v2/supervisord-v2.conf",
    caddy_bin: str = "caddy",
    caddyfile_path: str = "/root/.local/share/ling-gateway/Caddyfile",
) -> dict[str, L3ActionSpec]:
    """Fixed, non-shell command templates; never exposes arbitrary command execution."""
    return {
        "service.restart": L3ActionSpec(
            action_id="service.restart",
            description="Restart one whitelisted LingServer v2 Supervisor process.",
            allowed_targets=("ling-gw", "ling-ctrl", "ling-exec"),
            build_command=lambda target: [
                supervisorctl_bin,
                "-c",
                supervisor_conf,
                "restart",
                target,
            ],
        ),
        "caddy.validate": L3ActionSpec(
            action_id="caddy.validate",
            description="Validate existing Caddyfile syntax without altering ingress.",
            allowed_targets=("gateway",),
            build_command=lambda _target: [
                caddy_bin,
                "validate",
                "--config",
                caddyfile_path,
            ],
        ),
        "caddy.reload": L3ActionSpec(
            action_id="caddy.reload",
            description="Reload Caddy using the existing Caddyfile (preserves :8765 ingress).",
            allowed_targets=("gateway",),
            build_command=lambda _target: [
                caddy_bin,
                "reload",
                "--config",
                caddyfile_path,
            ],
        ),
        "backup.state_snapshot": L3ActionSpec(
            action_id="backup.state_snapshot",
            description="Create a timestamped SQLite/config backup under /root/.local/share/ling-v2/backups.",
            allowed_targets=("ling-v2",),
            build_command=lambda _target: [
                "/root/.local/share/ling-v2/scripts/snapshot_state.sh",
            ],
            timeout_seconds=30.0,
        ),
    }


class L3AdminService:
    """Executes individually authorized L3 actions directly in one step."""

    def __init__(
        self,
        audit: AuditStore,
        *,
        actions: Mapping[str, L3ActionSpec] | None = None,
        command_runner: CommandRunner = default_command_runner,
    ) -> None:
        self.audit = audit
        self.actions = dict(actions if actions is not None else build_default_l3_actions())
        self.command_runner = command_runner

    def list_actions(self, auth: AuthContext) -> dict[str, Any]:
        """List registered L3 actions and whether the caller holds each individual grant."""
        auth.require_role(Role.L2_OPS)
        items = []
        for spec in self.actions.values():
            granted = (
                auth.role >= Role.L3_ADMIN
                and spec.action_id in auth.l3_granted_actions
            )
            items.append(
                {
                    "action_id": spec.action_id,
                    "description": spec.description,
                    "allowed_targets": list(spec.allowed_targets),
                    "authorized_for_caller": granted,
                }
            )
        return {"actions": items}

    def execute_action(
        self,
        auth: AuthContext,
        *,
        action_id: str,
        target: str,
        reason: str = "",
    ) -> dict[str, Any]:
        """Verify L3 role + per-action grant and execute the fixed command template."""
        try:
            auth.require_l3_action(action_id)
        except OpsError as exc:
            self.audit.record_audit(
                actor_id=auth.actor_id or "anonymous",
                role=auth.role.name,
                layer="L3",
                action=f"execute:{action_id}",
                target=target,
                outcome="denied",
                detail=exc.to_dict(),
            )
            raise

        spec = self.actions.get(action_id)
        if spec is None:
            raise OpsError(404, "unknown_action", f"L3 action '{action_id}' does not exist.")
        if target not in spec.allowed_targets:
            self.audit.record_audit(
                actor_id=auth.actor_id,
                role=auth.role.name,
                layer="L3",
                action=f"execute:{action_id}",
                target=target,
                outcome="denied",
                detail={"error": "invalid_target"},
            )
            raise OpsError(
                400,
                "invalid_target",
                f"Target '{target}' is not allowed for '{action_id}'.",
            )

        cmd = spec.build_command(target)
        code, stdout, stderr = self.command_runner(cmd, spec.timeout_seconds)
        outcome = "succeeded" if code == 0 else "failed"

        self.audit.record_audit(
            actor_id=auth.actor_id,
            role=auth.role.name,
            layer="L3",
            action=f"execute:{action_id}",
            target=target,
            outcome=outcome,
            detail={"exit_code": code, "reason": (reason or "").strip()},
        )
        return {
            "ok": code == 0,
            "action_id": action_id,
            "target": target,
            "exit_code": code,
            "stdout": stdout[-4000:],
            "stderr": stderr[-4000:],
        }
