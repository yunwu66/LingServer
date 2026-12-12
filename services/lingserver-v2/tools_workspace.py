from mcp_contract import CREATE_ONLY, MODIFY, READ_ONLY, require


def register_workspace_tools(mcp, workspace):
    @mcp.tool(annotations=READ_ONLY)
    def v2_health() -> dict[str, object]:
        """Check the authenticated LingServer v2 workspace service."""
        require()
        return {"ok": True, "workspace": "development"}

    @mcp.tool(annotations=READ_ONLY)
    def workspace_list(directory: str = "") -> list[dict]:
        """List direct children of a directory in development."""
        require()
        return workspace.list(directory)

    @mcp.tool(annotations=READ_ONLY)
    def workspace_read(path: str) -> dict[str, object]:
        """Read a UTF-8 text file and its current revision."""
        require()
        return workspace.read(path)

    @mcp.tool(annotations=CREATE_ONLY)
    def workspace_create(path: str, content: str) -> dict[str, object]:
        """Create a UTF-8 text file at an unused relative path."""
        return workspace.create(require(), path, content)

    @mcp.tool(annotations=MODIFY)
    def workspace_write(path: str, content: str, expected_revision: int) -> dict[str, object]:
        """Replace a file's text if its current revision matches (auto-saves lightweight local backup)."""
        return workspace.write(require(), path, content, expected_revision)

    @mcp.tool(annotations=MODIFY)
    def workspace_patch(path: str, original: str, replacement: str, expected_revision: int) -> dict[str, object]:
        """Replace one uniquely matching text segment if the revision matches."""
        return workspace.replace(require(), path, original, replacement, expected_revision)

    @mcp.tool(annotations=MODIFY)
    def workspace_move(path: str, destination: str, expected_revision: int) -> dict[str, object]:
        """Move or rename a file without overwriting the destination."""
        return workspace.move(require(), path, destination, expected_revision)

    @mcp.tool(annotations=READ_ONLY)
    def workspace_versions(path: str) -> list[dict]:
        """List available lightweight local/Git backups for a workspace file."""
        require()
        return workspace.versions(path)

    @mcp.tool(annotations=MODIFY)
    def workspace_rollback(path: str, revision: int = 1, expected_revision: int = 1, backup_id: str = "") -> dict[str, object]:
        """Restore a workspace file from a lightweight local backup (by backup_id or 1-based index)."""
        return workspace.rollback(require(), path, revision, expected_revision, backup_id=backup_id)

    @mcp.tool(annotations=READ_ONLY)
    def v2_audit() -> list[dict]:
        """Read the 50 latest workspace changes."""
        require()
        return workspace.audit()
