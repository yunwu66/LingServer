from mcp_contract import CREATE_ONLY, MODIFY, READ_ONLY, require
from oauth import DEVELOP, OBSERVE


def register_workspace_tools(mcp, workspace):
    @mcp.tool(annotations=READ_ONLY)
    def v2_health() -> dict:
        """Check the authenticated LingServer v2 workspace service."""
        require(OBSERVE)
        return {"ok": True, "workspace": "development"}

    @mcp.tool(annotations=READ_ONLY)
    def workspace_list(directory: str = "") -> list[dict]:
        """List direct children of a directory in development."""
        require(OBSERVE)
        return workspace.list(directory)

    @mcp.tool(annotations=READ_ONLY)
    def workspace_read(path: str) -> dict:
        """Read a UTF-8 text file and its current revision."""
        require(OBSERVE)
        return workspace.read(path)

    @mcp.tool(annotations=CREATE_ONLY)
    def workspace_create(path: str, content: str) -> dict:
        """Create a UTF-8 text file at an unused relative path."""
        return workspace.create(require(DEVELOP), path, content)

    @mcp.tool(annotations=MODIFY)
    def workspace_write(path: str, content: str, expected_revision: int) -> dict:
        """Replace a file's text if its current revision matches."""
        return workspace.write(require(DEVELOP), path, content, expected_revision)

    @mcp.tool(annotations=MODIFY)
    def workspace_patch(path: str, original: str, replacement: str, expected_revision: int) -> dict:
        """Replace one uniquely matching text segment if the revision matches."""
        return workspace.replace(require(DEVELOP), path, original, replacement, expected_revision)

    @mcp.tool(annotations=MODIFY)
    def workspace_move(path: str, destination: str, expected_revision: int) -> dict:
        """Move or rename a file without overwriting the destination."""
        return workspace.move(require(DEVELOP), path, destination, expected_revision)

    @mcp.tool(annotations=READ_ONLY)
    def workspace_versions(path: str) -> list[int]:
        """List up to 100 stored revisions of a path."""
        require(OBSERVE)
        return workspace.versions(path)

    @mcp.tool(annotations=MODIFY)
    def workspace_rollback(path: str, revision: int, expected_revision: int) -> dict:
        """Restore historical text as a new revision."""
        return workspace.rollback(require(DEVELOP), path, revision, expected_revision)

    @mcp.tool(annotations=READ_ONLY)
    def v2_audit() -> list[dict]:
        """Read the 50 latest workspace changes."""
        require(DEVELOP)
        return workspace.audit()
