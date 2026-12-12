import asyncio

from mcp_contract import CREATE_ONLY, MODIFY, READ_ONLY, require
from shell_ops import TERMINAL


def register_shell_tools(mcp, queue):
    @mcp.tool(annotations=CREATE_ONLY)
    async def shell_exec(command: str, directory: str = "") -> dict[str, object]:
        """Run a shell command synchronously (up to 15s wait). Command whitelist removed; untrusted targets run in kernel isolation."""
        actor = require()
        job = await asyncio.to_thread(queue.submit, actor, command, directory)
        for _ in range(75):
            result = await asyncio.to_thread(queue.output, actor, job["id"])
            if result["state"] in TERMINAL:
                return result
            await asyncio.sleep(0.2)
        return result

    @mcp.tool(annotations=MODIFY.model_copy(update={"openWorldHint": True}))
    async def shell_run(
        command: str,
        args: list[str] | None = None,
        runtime: str = "bash",
        directory: str = "",
        workdir: str = "",
        network: bool = True,
        timeout: int = 0,
        wait: bool = True,
    ) -> dict[str, object]:
        """Run any command or script (bash, sh, python, exec) with trust-aware Linux Landlock+Seccomp isolation.
        Unknown, external, or modified code automatically runs inside kernel isolation.
        Write output files to $LING_ARTIFACT_DIR and fetch them via shell_artifact.
        """
        actor = require()
        job = await asyncio.to_thread(
            queue.submit_run,
            actor,
            command,
            args=args,
            runtime=runtime,
            directory=directory,
            workdir=workdir,
            network=network,
            timeout=timeout,
        )
        if not wait:
            return job
        for _ in range(100):
            result = await asyncio.to_thread(queue.output, actor, job["id"])
            if result["state"] in TERMINAL:
                return result
            await asyncio.sleep(0.2)
        return result

    @mcp.tool(annotations=MODIFY.model_copy(update={"openWorldHint": True}))
    def shell_submit(command: str, directory: str = "", profile: str = "") -> dict[str, object]:
        """Queue any shell command or project operation (project.exec, project.venv, project.deps, project.test, package.install, or raw shell)."""
        return queue.submit(require(), command, directory, profile)

    @mcp.tool(annotations=READ_ONLY)
    def shell_status(job_id: int) -> dict[str, object]:
        """Read the state and exit code of a Shell job."""
        return queue.status(require(), job_id)

    @mcp.tool(annotations=READ_ONLY)
    def shell_output(job_id: int, offset: int = 0) -> dict[str, object]:
        """Read bounded combined output plus artifacts manifest for a Shell job."""
        return queue.output(require(), job_id, offset)

    @mcp.tool(annotations=READ_ONLY)
    def shell_artifact(job_id: int, path: str, offset: int = 0) -> dict[str, object]:
        """Download an owned job artifact in base64 pages, verified by SHA-256."""
        return queue.artifact(require(), job_id, path, offset)

    @mcp.tool(annotations=MODIFY)
    def shell_cancel(job_id: int) -> dict[str, object]:
        """Cancel a queued Shell job or stop a running one."""
        return queue.cancel(require(), job_id)

    @mcp.tool(annotations=READ_ONLY)
    def v2_process_list() -> list[dict]:
        """List queued and running Shell jobs."""
        return queue.process_list(require())

    @mcp.tool(annotations=READ_ONLY)
    def v2_service_status() -> dict[str, object]:
        """Check LingServer MCP, executor, and kernel isolation backend status."""
        require()
        return queue.service_status()

    @mcp.tool(annotations=READ_ONLY)
    def v2_package_profiles() -> dict[str, object]:
        """List offline wheel profiles and current isolation/network readiness."""
        require()
        return queue.package_profiles()

    @mcp.tool(annotations=CREATE_ONLY)
    def v2_package_install(profile: str) -> dict[str, object]:
        """Install a pinned offline profile into a disposable, network-isolated virtual environment."""
        return queue.submit(require(), "package.install", profile=profile)

    @mcp.tool(annotations=READ_ONLY)
    def v2_shell_policy() -> dict[str, object]:
        """Read isolated execution toggle, network toggle, timeout, generation, and verified kernel isolation details."""
        require()
        return queue.policy()

    @mcp.tool(annotations=MODIFY)
    def v2_shell_policy_set(
        sandbox_enabled: bool,
        max_seconds: int,
        expected_generation: int,
        network_enabled: bool | None = None,
    ) -> dict[str, object]:
        """Update isolated execution policy (sandbox_enabled, max_seconds 5..120, optional network_enabled)."""
        return queue.set_policy(require(), sandbox_enabled, max_seconds, expected_generation, network_enabled)
