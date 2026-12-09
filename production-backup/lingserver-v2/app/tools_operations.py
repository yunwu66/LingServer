import json

from mcp.types import CallToolResult, TextContent

from mcp_contract import CREATE_ONLY, MODIFY, READ_ONLY, require
from oauth import CONTROL
from operations import APPROVED_TARGETS


def register_operations_tools(mcp, control, operations):
    @mcp.tool(annotations=READ_ONLY)
    def v2_project_check(directory: str = "") -> dict:
        """Statically check Python and JSON syntax within a development directory."""
        require(CONTROL)
        return operations.project_check(directory)

    @mcp.tool(annotations=CREATE_ONLY)
    def v2_release_build(path: str, expected_revision: int) -> dict:
        """Validate and build a versioned JSON extension manifest containing approved tool aliases."""
        return operations.build(require(CONTROL), path, expected_revision)

    @mcp.tool(annotations=READ_ONLY)
    def v2_release_status() -> dict:
        """List the active extension release, its aliases and recent builds."""
        require(CONTROL)
        return operations.release_status()

    @mcp.tool(annotations=MODIFY)
    async def v2_release_deploy(release_id: int, sha256: str, expected_generation: int) -> dict:
        """Activate a validated extension release after a health check, with an optimistic generation guard."""
        actor = require(CONTROL)
        listed = {tool.name for tool in await mcp.list_tools()}
        if not APPROVED_TARGETS <= listed or not control.status()["executor_online"]:
            raise ValueError("Release preflight failed: a base tool or the executor is unavailable.")
        return operations.deploy(actor, release_id, sha256, expected_generation)

    @mcp.tool(annotations=MODIFY)
    def v2_release_rollback(expected_generation: int) -> dict:
        """Roll back the extension registry to its previous generation."""
        return operations.rollback(require(CONTROL), expected_generation)

    @mcp.tool(annotations=READ_ONLY)
    async def v2_extension_call(alias: str, arguments: dict | None = None) -> CallToolResult:
        """Call an active extension alias using the underlying read-only tool schema."""
        require(CONTROL)
        result = await mcp.call_tool(operations.target(alias), arguments or {})
        if isinstance(result, CallToolResult):
            return result
        if isinstance(result, tuple):
            blocks, structured = result
            return CallToolResult(content=blocks, structuredContent=structured)
        if isinstance(result, dict):
            block = TextContent(type="text", text=json.dumps(result, ensure_ascii=False))
            return CallToolResult(content=[block], structuredContent=result)
        return CallToolResult(content=list(result))

    @mcp.tool(annotations=MODIFY)
    def v2_executor_restart() -> dict:
        """Request a supervised restart of the LingServer executor only."""
        return control.restart_executor(require(CONTROL))

    @mcp.tool(annotations=CREATE_ONLY)
    def v2_backup_create() -> dict:
        """Create and verify a consistent SQLite copy of the development workspace and its history."""
        return operations.backup(require(CONTROL))

    @mcp.tool(annotations=READ_ONLY)
    def v2_backup_list() -> dict:
        """List available workspace database backups on the server."""
        require(CONTROL)
        return {"backups": operations.list_backups()}

    @mcp.tool(annotations=READ_ONLY)
    def v2_backup_verify(backup_id: str) -> dict:
        """Recheck an existing database backup's SHA-256 and SQLite integrity."""
        require(CONTROL)
        return operations.verify_backup(backup_id)

    @mcp.tool(annotations=CREATE_ONLY)
    def v2_backup_prepare_restore(backup_id: str) -> dict:
        """Prepare a logical workspace snapshot from a verified database backup for preview and restore."""
        return operations.prepare_restore(require(CONTROL), backup_id)
