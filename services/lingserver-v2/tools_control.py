from mcp_contract import CREATE_ONLY, MODIFY, READ_ONLY, require


def register_control_tools(mcp, control):
    @mcp.tool(annotations=READ_ONLY)
    def v2_executor_status() -> dict[str, object]:
        """Inspect the local executor heartbeat and workspace queue depth."""
        require()
        return control.status()

    @mcp.tool(annotations=CREATE_ONLY)
    def v2_job_submit(operation: str) -> dict[str, object]:
        """Queue workspace_check, snapshot_create, or cleanup."""
        return control.submit(require(), operation)

    @mcp.tool(annotations=READ_ONLY)
    def v2_job_status(job_id: int) -> dict[str, object]:
        """Read one's own job status and result."""
        return control.job(require(), job_id)

    @mcp.tool(annotations=MODIFY)
    def v2_job_cancel(job_id: int) -> dict[str, object]:
        """Cancel one's own queued job."""
        return control.cancel(require(), job_id)

    @mcp.tool(annotations=READ_ONLY)
    def v2_snapshot_list() -> list[dict]:
        """List available tiered workspace backups (local small backups & private GitHub backups)."""
        require()
        return control.snapshots()

    @mcp.tool(annotations=READ_ONLY)
    def v2_snapshot_preview(backup_id: str = "", snapshot_id: str = "") -> dict[str, object]:
        """Preview restoring a workspace backup and return the current workspace checksum."""
        require()
        return control.preview_restore(backup_id or snapshot_id)

    @mcp.tool(annotations=MODIFY)
    def v2_snapshot_restore(backup_id: str = "", workspace_sha256: str = "", snapshot_id: str = "") -> dict[str, object]:
        """Restore a verified local or GitHub workspace backup after preview, saving a local undo backup."""
        return control.restore(require(), backup_id or snapshot_id, workspace_sha256)

    @mcp.tool(annotations=READ_ONLY)
    def v2_audit_export(after: int = 0, limit: int = 50) -> dict[str, object]:
        """Export ordered checksummed control audit events."""
        require()
        return control.export_audit(after, limit)
