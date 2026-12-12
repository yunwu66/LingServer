"""LingServer v2 MCP server (/v2/mcp) with unified OAuth admin auth, kernel isolation, and tiered backups."""
import os
from pathlib import Path
from urllib.parse import urlsplit

from mcp.server.auth.routes import create_protected_resource_routes
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.responses import JSONResponse

from auth_guard import UnifiedTokenVerifier
from backup_manager import BackupManager
from control import Control
from managed_services import ManagedServices
from mcp_contract import LingMCP
from oauth import ADMIN_SCOPE, ORIGIN, RESOURCE
from operations import Operations
from shell_ops import ShellQueue
from tools_cloud import register_cloud_tools
from tools_control import register_control_tools
from tools_operations import register_operations_tools
from tools_services import register_service_tools
from tools_shell import register_shell_tools
from tools_workspace import register_workspace_tools
from trust_policy import TrustPolicy
from workspace import Workspace


def build_app():
    workspace = Workspace(Path(os.environ.get("LING_WORKSPACE_DB", "state/workspace.sqlite3")))
    backups = BackupManager(workspace.database)
    trust = TrustPolicy(workspace.database)
    workspace.attach_backups(backups)
    control = Control(workspace, backups=backups)
    operations = Operations(workspace, backups=backups, trust=trust)
    services = ManagedServices(workspace, backups=backups, trust=trust)
    mcp = LingMCP(
        "LingServer v2",
        instructions=(
            "Operate on files in the development workspace, run commands/projects with real "
            "kernel isolation for untrusted code (shell_run, shell_submit, shell_exec, shell_output, "
            "shell_artifact, shell_cancel), manage tiered local/GitHub backups, and develop/test/deploy/rollback "
            "registered business services via svc_* tools. All owner-approved OAuth clients have unified admin access."
        ),
        token_verifier=UnifiedTokenVerifier(RESOURCE),
        auth=AuthSettings(issuer_url=AnyHttpUrl(ORIGIN), resource_server_url=AnyHttpUrl(RESOURCE), required_scopes=[]),
        transport_security=TransportSecuritySettings(
            allowed_hosts=[urlsplit(ORIGIN).netloc, "127.0.0.1:18770", "127.0.0.1:*", "localhost:*"],
            allowed_origins=[ORIGIN],
        ),
        streamable_http_path="/v2/mcp",
        stateless_http=True,
        json_response=True,
        max_request_body_size=256 * 1024,
    )

    @mcp.custom_route("/v2/healthz", methods=["GET"])
    async def health(_request):
        return JSONResponse({"ok": True, "service": "LingServer v2"})

    register_workspace_tools(mcp, workspace)
    register_control_tools(mcp, control)
    register_operations_tools(mcp, control, operations)
    queue = ShellQueue(control, trust=trust)
    register_shell_tools(mcp, queue)
    register_cloud_tools(mcp, workspace, control, operations, queue, services)
    register_service_tools(mcp, services)

    app = mcp.streamable_http_app()
    metadata = create_protected_resource_routes(
        resource_url=AnyHttpUrl(RESOURCE),
        authorization_servers=[AnyHttpUrl(ORIGIN)],
        scopes_supported=[ADMIN_SCOPE],
    )
    metadata_paths = {route.path for route in metadata}
    app.router.routes[:] = [route for route in app.routes if route.path not in metadata_paths] + metadata
    return app
