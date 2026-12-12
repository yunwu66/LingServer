"""MCP tools for managed business service development, isolated verification, deployment, tiered backups & rollback."""
from __future__ import annotations

from mcp.types import ToolAnnotations

from mcp_contract import CREATE_ONLY, READ_ONLY, require


SAFE_WRITE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
SAFE_WRITE_IDEMPOTENT = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=True, openWorldHint=False)


def register_service_tools(mcp, services):
    @mcp.tool(annotations=READ_ONLY)
    def svc_list() -> dict[str, object]:
        """List all registered managed business services, live health, PIDs, trust status, and draft counts."""
        return services.list_services(require())

    @mcp.tool(annotations=READ_ONLY)
    def svc_files(service: str, prefix: str = "") -> dict[str, object]:
        """List source files of a managed service (merging live files and staged drafts)."""
        return services.list_files(require(), service, prefix=prefix)

    @mcp.tool(annotations=READ_ONLY)
    def svc_read(service: str, path: str, source: str = "draft") -> dict[str, object]:
        """Read a managed service source file (source: 'draft' or 'live') with version and SHA-256."""
        return services.read_file(require(), service, path, source=source)

    @mcp.tool(annotations=CREATE_ONLY)
    def svc_create(service: str, path: str, content: str) -> dict[str, object]:
        """Create a new source file in a managed service's staging workspace."""
        return services.create_file(require(), service, path, content)

    @mcp.tool(annotations=SAFE_WRITE)
    def svc_write(service: str, path: str, content: str, expected_version: int) -> dict[str, object]:
        """Update a managed service source file in staging with optimistic version checking."""
        return services.write_file(require(), service, path, content, expected_version)

    @mcp.tool(annotations=SAFE_WRITE)
    def svc_patch(service: str, path: str, old_text: str, new_text: str, expected_version: int) -> dict[str, object]:
        """Surgically replace a unique exact snippet in a managed service source file in staging."""
        return services.patch_file(require(), service, path, old_text, new_text, expected_version)

    @mcp.tool(annotations=SAFE_WRITE)
    def svc_import(service: str, workspace_path: str, target_path: str, expected_version: int = -1) -> dict[str, object]:
        """Import a file from the development workspace into a managed service's staging tree."""
        return services.import_from_workspace(require(), service, workspace_path, target_path, expected_version=expected_version)

    @mcp.tool(annotations=READ_ONLY)
    def svc_versions(service: str, path: str, version: int = -1) -> dict[str, object]:
        """List available tiered local/GitHub backups for a managed service."""
        return services.file_versions(require(), service, path, version=version)

    @mcp.tool(annotations=SAFE_WRITE)
    def svc_revert(service: str, path: str, version: int = 0) -> dict[str, object]:
        """Discard a staged draft file back to live."""
        return services.revert_file(require(), service, path, version=version or None)

    @mcp.tool(annotations=READ_ONLY)
    def svc_test(service: str, target: str = "draft", run_smoke: bool = True) -> dict[str, object]:
        """Run syntax, secret scan, py_compile, and functional smoke tests in kernel isolation."""
        return services.test_service(require(), service, target=target, run_smoke=run_smoke)

    @mcp.tool(annotations=CREATE_ONLY)
    def svc_build(service: str, note: str = "") -> dict[str, object]:
        """Verify staged files in kernel isolation and compute SHA-256 deployment readiness."""
        return services.build_release(require(), service, note=note)

    @mcp.tool(annotations=SAFE_WRITE)
    def svc_deploy(
        service: str,
        release_id: int = 0,
        sha256: str = "",
        expected_generation: int = 0,
        note: str = "",
        tier: str = "auto",
    ) -> dict[str, object]:
        """Verify in isolation, create tiered backup (local/GitHub), atomically deploy, restart, health-check, and auto-rollback on failure."""
        return services.deploy_release(
            require(), service, release_id, sha256, expected_generation, note=note, tier=tier
        )

    @mcp.tool(annotations=SAFE_WRITE)
    def svc_rollback(
        service: str,
        expected_generation: int = 0,
        target_release_id: int = 0,
        backup_id: str = "",
    ) -> dict[str, object]:
        """Roll back a managed service from a local or GitHub backup, restart, and verify health."""
        return services.rollback_release(
            require(), service, expected_generation, target_release_id, backup_id=backup_id
        )

    @mcp.tool(annotations=SAFE_WRITE_IDEMPOTENT)
    def svc_restart(service: str) -> dict[str, object]:
        """Independently restart a registered managed business service and verify its health endpoint."""
        return services.restart_service(require(), service)

    @mcp.tool(annotations=READ_ONLY)
    def svc_logs(service: str, stream: str = "stderr", lines: int = 100) -> dict[str, object]:
        """Read the secret-redacted tail of a managed service's stderr or stdout log."""
        return services.read_logs(require(), service, stream=stream, lines=lines)

    @mcp.tool(annotations=READ_ONLY)
    def svc_releases(service: str) -> dict[str, object]:
        """Inspect a managed service's live SHA-256, trust state, and local/GitHub backup history."""
        return services.release_history(require(), service)

    @mcp.tool(annotations=READ_ONLY)
    def svc_limits_get(service: str) -> dict[str, object]:
        """Read current dynamic ops_limits and runtime_limits for a managed business service."""
        return services.get_limits(require(), service)

    @mcp.tool(annotations=SAFE_WRITE_IDEMPOTENT)
    def svc_limits_set(
        service: str,
        ops_limits: dict | None = None,
        runtime_limits: dict | None = None,
    ) -> dict[str, object]:
        """Dynamically adjust non-secret resource limits with hot reload."""
        return services.set_limits(require(), service, ops_limits=ops_limits, runtime_limits=runtime_limits)
