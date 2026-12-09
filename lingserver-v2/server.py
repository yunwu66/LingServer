import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.routes import create_protected_resource_routes
from mcp.server.auth.settings import AuthSettings
from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from pydantic import AnyHttpUrl
from starlette.responses import JSONResponse

from oauth import ADMIN, DEVELOP, OBSERVE, OPERATE, ORIGIN, RESOURCE, SCOPES, Provider
from ops import OpsManager
from workspace import Workspace


class Verifier:
    async def verify_token(self, token: str):
        return await Provider().load_access_token(token)


def require(scope: str) -> str:
    token = get_access_token()
    if token is None or token.resource != RESOURCE or scope not in token.scopes:
        raise PermissionError(f"Missing required scope: {scope}")
    return token.client_id


def build_app(ops_manager: OpsManager | None = None):
    workspace = Workspace(Path(os.environ.get("LING_WORKSPACE_DB", "state/workspace.sqlite3")))
    ops = ops_manager or OpsManager()
    mcp = FastMCP(
        "LingServer v2",
        instructions="Operate on versioned text files in the development workspace.",
        token_verifier=Verifier(),
        auth=AuthSettings(issuer_url=AnyHttpUrl(ORIGIN), resource_server_url=AnyHttpUrl(RESOURCE), required_scopes=[OBSERVE]),
        transport_security=TransportSecuritySettings(
            allowed_hosts=[urlsplit(ORIGIN).netloc, "127.0.0.1:18770"],
            allowed_origins=[ORIGIN],
        ),
        streamable_http_path="/v2/mcp",
        stateless_http=True,
        json_response=True,
        max_request_body_size=256 * 1024,
    )
    read_only = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
    create_only = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
    modify = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)

    @mcp.custom_route("/v2/healthz", methods=["GET"])
    async def health(_request):
        return JSONResponse({"ok": True, "service": "LingServer v2"})

    @mcp.tool(annotations=read_only)
    def v2_health() -> dict:
        """Check the authenticated LingServer v2 workspace service."""
        require(OBSERVE)
        return {"ok": True, "workspace": "development"}

    @mcp.tool(annotations=read_only)
    def workspace_list(directory: str = "") -> list[dict]:
        """List direct children of a directory in development."""
        require(OBSERVE)
        return workspace.list(directory)

    @mcp.tool(annotations=read_only)
    def workspace_read(path: str) -> dict:
        """Read a UTF-8 text file and its current revision."""
        require(OBSERVE)
        return workspace.read(path)

    @mcp.tool(annotations=read_only)
    def workspace_read_text(path: str) -> dict:
        """Read the same versioned UTF-8 file as JSON in a text field for connector compatibility."""
        require(OBSERVE)
        return {"text": json.dumps(workspace.read(path), ensure_ascii=False)}

    @mcp.tool(annotations=create_only)
    def workspace_create(path: str, content: str) -> dict:
        """Create a UTF-8 text file at an unused relative path."""
        return workspace.create(require(DEVELOP), path, content)

    @mcp.tool(annotations=modify)
    def workspace_write(path: str, content: str, expected_revision: int) -> dict:
        """Replace a file's text if its current revision matches."""
        return workspace.write(require(DEVELOP), path, content, expected_revision)

    @mcp.tool(annotations=modify)
    def workspace_patch(path: str, original: str, replacement: str, expected_revision: int) -> dict:
        """Replace one uniquely matching text segment if the revision matches."""
        return workspace.replace(require(DEVELOP), path, original, replacement, expected_revision)

    @mcp.tool(annotations=modify)
    def workspace_move(path: str, destination: str, expected_revision: int) -> dict:
        """Move or rename a file without overwriting the destination."""
        return workspace.move(require(DEVELOP), path, destination, expected_revision)

    @mcp.tool(annotations=read_only)
    def workspace_versions(path: str) -> list[int]:
        """List up to 100 stored revisions of a path."""
        require(OBSERVE)
        return workspace.versions(path)

    @mcp.tool(annotations=modify)
    def workspace_rollback(path: str, revision: int, expected_revision: int) -> dict:
        """Restore historical text as a new revision."""
        return workspace.rollback(require(DEVELOP), path, revision, expected_revision)

    @mcp.tool(annotations=read_only)
    def v2_audit() -> list[dict]:
        """Read the 50 latest workspace changes."""
        require(DEVELOP)
        return workspace.audit()

    @mcp.tool(annotations=read_only)
    def ops_status(service: str = "") -> dict:
        """L2: Inspect supervisor status for allowlisted LingServer services."""
        return ops.status(require(OPERATE), service)

    @mcp.tool(annotations=read_only)
    def ops_logs(service: str, stream: str = "stderr", lines: int = 80) -> dict:
        """L2: Read recent redacted log lines for an allowlisted service."""
        return ops.read_logs(require(OPERATE), service, stream, lines)

    @mcp.tool(annotations=read_only)
    def ops_audit(limit: int = 50) -> dict:
        """L2: Read recent L2/L3 operations audit records."""
        return ops.audit_entries(require(OPERATE), limit)

    @mcp.tool(annotations=create_only)
    def admin_request(action: str, target: str = "", reason: str = "") -> dict:
        """L3: Request single-use owner authorization for one allowlisted management action."""
        return ops.request_l3(require(ADMIN), action, target, reason)

    @mcp.tool(annotations=read_only)
    def admin_request_status(request_id: str) -> dict:
        """L3: Check approval or execution status of one L3 request."""
        return ops.request_status(require(ADMIN), request_id)

    @mcp.tool(annotations=modify)
    def admin_execute(request_id: str, approval_token: str) -> dict:
        """L3: Execute one owner-approved L3 management action with its one-time token."""
        return ops.execute_l3(require(ADMIN), request_id, approval_token)

    app = mcp.streamable_http_app()
    metadata = create_protected_resource_routes(
        resource_url=AnyHttpUrl(RESOURCE),
        authorization_servers=[AnyHttpUrl(ORIGIN)],
        scopes_supported=SCOPES,
    )
    metadata_paths = {route.path for route in metadata}
    app.router.routes[:] = [route for route in app.routes if route.path not in metadata_paths] + metadata
    return app
