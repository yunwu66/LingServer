from mcp_contract import CREATE_ONLY, MODIFY, READ_ONLY, require
from oauth import CONTROL, OPERATE


def register_control_tools(mcp, control):
    @mcp.tool(annotations=READ_ONLY)
    def v2_executor_status() -> dict:
        """Inspect the local executor heartbeat and workspace queue depth."""
        require(OPERATE)
        return control.status()

    @mcp.tool(annotations=CREATE_ONLY)
    def v2_job_submit(operation: str) -> dict:
        """Queue workspace_check or snapshot_create."""
        return control.submit(require(OPERATE), operation)

    @mcp.tool(annotations=READ_ONLY)
    def v2_job_status(job_id: int) -> dict:
        """Read one's own job status and result."""
        return control.job(require(OPERATE), job_id)

    @mcp.tool(annotations=MODIFY)
    def v2_job_cancel(job_id: int) -> dict:
        """Cancel one's own queued job."""
        return control.cancel(require(OPERATE), job_id)

    @mcp.tool(annotations=READ_ONLY)
    def v2_snapshot_list() -> list[dict]:
        """List workspace snapshot IDs, sizes and checksums."""
        require(OPERATE)
        return control.snapshots()

    @mcp.tool(annotations=READ_ONLY)
    def v2_snapshot_preview(snapshot_id: int) -> dict:
        """Preview a restore and return the current workspace checksum."""
        require(OPERATE)
        return control.preview_restore(snapshot_id)

    @mcp.tool(annotations=MODIFY)
    def v2_snapshot_restore(snapshot_id: int, workspace_sha256: str) -> dict:
        """Restore a snapshot after preview, preserving an undo snapshot and historical revisions."""
        return control.restore(require(CONTROL), snapshot_id, workspace_sha256)

    @mcp.tool(annotations=READ_ONLY)
    def v2_audit_export(after: int = 0, limit: int = 50) -> dict:
        """Export ordered checksummed control audit events for an independent owner-managed sink."""
        require(CONTROL)
        return control.export_audit(after, limit)
