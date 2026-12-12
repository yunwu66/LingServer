from mcp_contract import CREATE_ONLY, MODIFY, READ_ONLY, require


def register_operations_tools(mcp, control, operations):
    @mcp.tool(annotations=MODIFY)
    def v2_project_check(directory: str = "", admit: bool = True) -> dict[str, object]:
        """Verify syntax, secret safety, and isolated py_compile for a workspace directory and update trust admission."""
        return operations.project_check(directory, actor=require(), admit=admit)

    @mcp.tool(annotations=MODIFY)
    def v2_executor_restart() -> dict[str, object]:
        """Request a supervised restart of the LingServer executor."""
        return control.restart_executor(require())

    @mcp.tool(annotations=CREATE_ONLY)
    def v2_backup_create(target: str = "workspace", directory: str = "", note: str = "", tier: str = "auto") -> dict[str, object]:
        """Create a tiered backup (small -> local gzip backup on server; large -> private GitHub repository)."""
        return operations.backup(require(), target=target, directory=directory, note=note, tier=tier)

    @mcp.tool(annotations=READ_ONLY)
    def v2_backup_list(target: str = "") -> dict[str, object]:
        """List available local small backups and private GitHub repository backups."""
        require()
        return {"backups": operations.list_backups(target=target)}

    @mcp.tool(annotations=READ_ONLY)
    def v2_backup_verify(backup_id: str) -> dict[str, object]:
        """Verify checksum and readability of a local or GitHub backup."""
        require()
        return operations.verify_backup(backup_id)

    @mcp.tool(annotations=CREATE_ONLY)
    def v2_backup_prepare_restore(backup_id: str) -> dict[str, object]:
        """Validate a local or GitHub backup and prepare metadata for preview/restore."""
        return operations.prepare_restore(require(), backup_id)
