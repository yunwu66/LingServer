"""L3 MCP tools for generic managed business service development, testing, release, deploy, limits, logs, restart & rollback."""
from __future__ import annotations

from mcp.types import ToolAnnotations

from mcp_contract import CREATE_ONLY, READ_ONLY, require
from oauth import CONTROL


# Reversible business-service dev/ops writes (versioned, backed up, and auto-rolled-back on deploy failure).
# Never masquerades as read-only (readOnlyHint=False), while accurately marking destructiveHint=False.
SAFE_WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
SAFE_WRITE_IDEMPOTENT = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False)


def register_service_tools(mcp, services):
    @mcp.tool(annotations=READ_ONLY)
    def svc_list() -> dict:
        """[L3] List all registered managed business services, live health, PIDs, active releases, and draft counts."""
        return services.list_services(require(CONTROL))

    @mcp.tool(annotations=READ_ONLY)
    def svc_files(service: str, prefix: str = "") -> dict:
        """[L3] List source files of a managed service (merging live files and staged drafts)."""
        return services.list_files(require(CONTROL), service, prefix=prefix)

    @mcp.tool(annotations=READ_ONLY)
    def svc_read(service: str, path: str, source: str = "draft") -> dict:
        """[L3] Read a managed service source file (source: 'draft' or 'live') with version and SHA-256."""
        return services.read_file(require(CONTROL), service, path, source=source)

    @mcp.tool(annotations=CREATE_ONLY)
    def svc_create(service: str, path: str, content: str) -> dict:
        """[L3] Create a new versioned source file in a managed service's staging workspace."""
        return services.create_file(require(CONTROL), service, path, content)

    @mcp.tool(annotations=SAFE_WRITE)
    def svc_write(service: str, path: str, content: str, expected_version: int) -> dict:
        """[L3] Update a managed service source file in staging with optimistic version checking (use 0 for first edit of a live file)."""
        return services.write_file(require(CONTROL), service, path, content, expected_version)

    @mcp.tool(annotations=SAFE_WRITE)
    def svc_patch(service: str, path: str, old_text: str, new_text: str, expected_version: int) -> dict:
        """[L3] Surgically replace a unique exact snippet in a managed service source file in staging."""
        return services.patch_file(require(CONTROL), service, path, old_text, new_text, expected_version)

    @mcp.tool(annotations=SAFE_WRITE)
    def svc_import(service: str, workspace_path: str, target_path: str, expected_version: int = -1) -> dict:
        """[L3] Import a file from the LingServer development workspace into a managed service's staging tree."""
        return services.import_from_workspace(require(CONTROL), service, workspace_path, target_path, expected_version=expected_version)

    @mcp.tool(annotations=READ_ONLY)
    def svc_versions(service: str, path: str, version: int = -1) -> dict:
        """[L3] View version history of a managed service source file; pass version>=0 to inspect historical content."""
        return services.file_versions(require(CONTROL), service, path, version=version)

    @mcp.tool(annotations=SAFE_WRITE)
    def svc_revert(service: str, path: str, version: int = 0) -> dict:
        """[L3] Revert a staged file: version=0 discards staged draft back to live; version>0 restores a historical version."""
        return services.revert_file(require(CONTROL), service, path, version=version)

    @mcp.tool(annotations=READ_ONLY)
    def svc_test(service: str, target: str = "draft", run_smoke: bool = True) -> dict:
        """[L3] Run syntax check, py_compile, and functional smoke tests against a service's 'draft' or 'live' tree in an isolated staging dir."""
        return services.test_service(require(CONTROL), service, target=target, run_smoke=run_smoke)

    @mcp.tool(annotations=CREATE_ONLY)
    def svc_build(service: str, note: str = "") -> dict:
        """[L3] Verify syntax/compile/smoke tests on staged files and build an immutable SHA-256 release bundle."""
        return services.build_release(require(CONTROL), service, note=note)

    @mcp.tool(annotations=SAFE_WRITE)
    def svc_deploy(service: str, release_id: int, sha256: str, expected_generation: int) -> dict:
        """[L3] Pre-verify, back up live files, atomically deploy release, restart service independently, health-check, and auto-rollback on failure."""
        return services.deploy_release(require(CONTROL), service, release_id, sha256, expected_generation)

    @mcp.tool(annotations=SAFE_WRITE)
    def svc_rollback(service: str, expected_generation: int, target_release_id: int = 0) -> dict:
        """[L3] Roll back a managed service to its previous (or specified) release, restart independently, and verify health."""
        return services.rollback_release(require(CONTROL), service, expected_generation, target_release_id=target_release_id)

    @mcp.tool(annotations=SAFE_WRITE_IDEMPOTENT)
    def svc_restart(service: str) -> dict:
        """[L3] Independently restart a registered managed business service and verify its health endpoint."""
        return services.restart_service(require(CONTROL), service)

    @mcp.tool(annotations=READ_ONLY)
    def svc_logs(service: str, stream: str = "stderr", lines: int = 100) -> dict:
        """[L3] Read the secret-redacted tail of a managed service's stderr or stdout log."""
        return services.read_logs(require(CONTROL), service, stream=stream, lines=lines)

    @mcp.tool(annotations=READ_ONLY)
    def svc_releases(service: str) -> dict:
        """[L3] Inspect a managed service's active release, generation, build history, and pre-deploy backups."""
        return services.release_history(require(CONTROL), service)

    @mcp.tool(annotations=READ_ONLY)
    def svc_limits_get(service: str) -> dict:
        """[L3] Read current dynamic ops_limits and runtime_limits (with allowed bounds) for a managed business service."""
        return services.get_limits(require(CONTROL), service)

    @mcp.tool(annotations=SAFE_WRITE_IDEMPOTENT)
    def svc_limits_set(
        service: str,
        ops_limits: dict | None = None,
        runtime_limits: dict | None = None,
    ) -> dict:
        """[L3] Dynamically adjust non-secret resource limits (concurrency, timeouts, cache, budgets, file/test caps) with hot reload. Cannot touch secrets or OAuth boundaries."""
        return services.set_limits(require(CONTROL), service, ops_limits=ops_limits, runtime_limits=runtime_limits)
