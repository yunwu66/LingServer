"""MCP tool declarations and dispatcher for LingServer v2 L2/L3 tools."""

from __future__ import annotations

from typing import Any

from .l2_ops import L2OpsService
from .l3_admin import L3AdminService
from .models import AuthContext, OpsError


class L2L3ToolRouter:
    """Mounts L2 and L3 tools onto existing LingServer v2 MCP/REST gateway."""

    def __init__(self, l2: L2OpsService, l3: L3AdminService) -> None:
        self.l2 = l2
        self.l3 = l3

    @staticmethod
    def tool_definitions() -> list[dict[str, Any]]:
        """Tool metadata with behavior-accurate MCP annotations independent of role."""
        return [
            {
                "name": "v2_ops_status",
                "description": "[L2 Read-Only] Inspect whitelisted LingServer v2 Supervisor services and loopback health.",
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "services": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "Optional subset of whitelisted service names.",
                        }
                    },
                },
            },
            {
                "name": "v2_ops_read_log",
                "description": "[L2 Read-Only] Read redacted tail lines from a whitelisted LingServer v2/gateway log.",
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
                "inputSchema": {
                    "type": "object",
                    "required": ["source"],
                    "properties": {
                        "source": {"type": "string"},
                        "lines": {"type": "integer", "minimum": 1, "maximum": 200, "default": 80},
                    },
                },
            },
            {
                "name": "v2_admin_list_actions",
                "description": "[L2/L3 Read-Only] List L3 admin actions and caller's per-action grant status.",
                "annotations": {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": False,
                },
                "inputSchema": {"type": "object", "properties": {}},
            },
            {
                "name": "v2_admin_execute_action",
                "description": "[L3 Per-Action Auth] Directly execute an individually authorized L3 admin action.",
                "annotations": {
                    "readOnlyHint": False,
                    "destructiveHint": True,
                    "idempotentHint": False,
                    "openWorldHint": False,
                },
                "inputSchema": {
                    "type": "object",
                    "required": ["action_id", "target"],
                    "properties": {
                        "action_id": {"type": "string"},
                        "target": {"type": "string"},
                        "reason": {"type": "string", "description": "Optional audit note."},
                    },
                },
            },
        ]

    def dispatch(
        self,
        auth: AuthContext,
        tool_name: str,
        arguments: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        args = arguments or {}
        if tool_name == "v2_ops_status":
            return self.l2.get_status(auth, services=args.get("services"))
        if tool_name == "v2_ops_read_log":
            return self.l2.read_log(
                auth,
                source=str(args.get("source", "")),
                lines=int(args.get("lines", 80)),
            )
        if tool_name == "v2_admin_list_actions":
            return self.l3.list_actions(auth)
        if tool_name == "v2_admin_execute_action":
            return self.l3.execute_action(
                auth,
                action_id=str(args.get("action_id", "")),
                target=str(args.get("target", "")),
                reason=str(args.get("reason", "")),
            )
        raise OpsError(404, "unknown_tool", f"Tool '{tool_name}' is not registered.")
