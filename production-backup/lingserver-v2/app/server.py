import os
from pathlib import Path
from urllib.parse import urlsplit

from mcp.server.auth.routes import create_protected_resource_routes
from mcp.server.auth.settings import AuthSettings
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.responses import JSONResponse

from control import Control
from managed_services import ManagedServices
from mcp_contract import LingMCP
from oauth import OBSERVE, ORIGIN, RESOURCE, SCOPES, Provider
from operations import Operations
from shell_ops import ShellQueue
from tools_control import register_control_tools
from tools_operations import register_operations_tools
from tools_services import register_service_tools
from tools_shell import register_shell_tools
from tools_workspace import register_workspace_tools
from workspace import Workspace


class Verifier:
    async def verify_token(self, token: str):
        return await Provider().load_access_token(token)


def build_app():
    workspace = Workspace(Path(os.environ.get("LING_WORKSPACE_DB", "state/workspace.sqlite3")))
    control = Control(workspace)
    operations = Operations(workspace.database)
    services = ManagedServices(workspace)
    mcp = LingMCP(
        "LingServer v2",
        instructions=(
            "Operate on versioned text files in the development workspace, run commands/projects "
            "inside the kernel-isolated executor (shell_run, shell_submit, shell_output, shell_artifact, shell_cancel), "
            "and develop/test/build/deploy/restart/rollback registered business services via svc_* tools."
        ),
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
    @mcp.custom_route("/v2/healthz", methods=["GET"])
    async def health(_request):
        return JSONResponse({"ok": True, "service": "LingServer v2"})

    register_workspace_tools(mcp, workspace)
    register_control_tools(mcp, control)
    register_operations_tools(mcp, control, operations)
    register_shell_tools(mcp, ShellQueue(control))
    register_service_tools(mcp, services)

    app = mcp.streamable_http_app()
    metadata = create_protected_resource_routes(
        resource_url=AnyHttpUrl(RESOURCE),
        authorization_servers=[AnyHttpUrl(ORIGIN)],
        scopes_supported=SCOPES,
    )
    metadata_paths = {route.path for route in metadata}
    app.router.routes[:] = [route for route in app.routes if route.path not in metadata_paths] + metadata
    return app
