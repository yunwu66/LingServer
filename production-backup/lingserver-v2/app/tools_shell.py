import asyncio

from mcp_contract import CREATE_ONLY, MODIFY, READ_ONLY, require
from oauth import CONTROL, OPERATE
from shell_ops import DIAGNOSTICS, TERMINAL
from trusted_project import is_project_operation


def register_shell_tools(mcp, queue):
    @mcp.tool(annotations=CREATE_ONLY)
    async def shell_exec(command: str, directory: str = "") -> dict:
        """Run one of the five quick diagnostics (pwd, ls -la, df -h, free -m, ps aux).
        For general commands or scripts in the isolated environment, use shell_run or shell_submit.
        """
        actor = require(OPERATE)
        if command.strip() not in DIAGNOSTICS:
            raise ValueError("Choose one of the five diagnostic commands, or use shell_run for general commands.")
        job = await asyncio.to_thread(queue.submit, actor, command, directory)
        for _ in range(30):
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
    ) -> dict:
        """Run a general command or script inside LingServer's kernel-isolated runner (L3 ling:control).
        Writes are restricted to the job's disposable workspace (and its project venv when prepared),
        internal service ports, TCP binds, AF_UNIX sockets, and cross-process signals are kernel-blocked.
        Parameters:
        - command: command string (bash/sh), inline Python code (python), or binary name (exec).
        - args: optional argument list passed safely without shell re-quoting.
        - runtime: 'bash' (default), 'sh', 'python', or 'exec'.
        - directory: optional workspace project directory exported into $LING_PROJECT_DIR before running.
        - workdir: optional relative subdirectory inside the exported project.
        - network: True (default) allows outbound TCP 53/80/443 only; False runs completely offline.
        - timeout: 0 uses policy max_seconds, or specify 1..max_seconds.
        - wait: True (default) waits up to 20s and returns output + artifacts manifest; False returns queued job ID immediately.
        Write output files to $LING_ARTIFACT_DIR and fetch them via shell_artifact.
        """
        actor = require(CONTROL)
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
    def shell_submit(command: str, directory: str = "", profile: str = "") -> dict:
        """Queue diagnostics, isolated project tests, or L3 isolated commands.
        Supported forms:
        - Diagnostics (L2): pwd, ls -la, df -h, free -m, ps aux
        - Offline tests/packages (L2, requires sandbox_enabled): project.test, package.install
        - L3 isolated project/general commands (ling:control):
          project.exec <python|bash|shell> <file> [args], project.venv, project.deps,
          shell.run <bash command>, or project.run <bash command>.
        All L3 commands run inside Landlock + Seccomp kernel isolation with $LING_ARTIFACT_DIR output capture.
        """
        actor = require(CONTROL if is_project_operation(command) else OPERATE)
        return queue.submit(actor, command, directory, profile)

    @mcp.tool(annotations=READ_ONLY)
    def shell_status(job_id: int) -> dict:
        """Read the state and exit code of this client's Shell job."""
        return queue.status(require(OPERATE), job_id)

    @mcp.tool(annotations=READ_ONLY)
    def shell_output(job_id: int, offset: int = 0) -> dict:
        """Read bounded combined output (resuming from next_offset) plus artifacts manifest for project/shell_run jobs."""
        return queue.output(require(OPERATE), job_id, offset)

    @mcp.tool(annotations=READ_ONLY)
    def shell_artifact(job_id: int, path: str, offset: int = 0) -> dict:
        """Download an owned job artifact in base64 pages, verified by SHA-256."""
        return queue.artifact(require(CONTROL), job_id, path, offset)

    @mcp.tool(annotations=MODIFY)
    def shell_cancel(job_id: int) -> dict:
        """Cancel a queued Shell job or stop a running one started by this client."""
        return queue.cancel(require(OPERATE), job_id)

    @mcp.tool(annotations=READ_ONLY)
    def v2_process_list() -> list[dict]:
        """List this client's queued and running Shell jobs."""
        return queue.process_list(require(OPERATE))

    @mcp.tool(annotations=READ_ONLY)
    def v2_service_status() -> dict:
        """Check LingServer MCP, executor, and kernel isolation backend status. Restart uses v2_executor_restart (L3)."""
        require(OPERATE)
        return queue.service_status()

    @mcp.tool(annotations=READ_ONLY)
    def v2_package_profiles() -> dict:
        """List owner-installed offline wheel profiles and current isolation/network readiness."""
        require(OPERATE)
        return queue.package_profiles()

    @mcp.tool(annotations=CREATE_ONLY)
    def v2_package_install(profile: str) -> dict:
        """Install a pinned offline profile into a disposable, network-isolated virtual environment and report its packages."""
        return queue.submit(require(OPERATE), "package.install", profile=profile)

    @mcp.tool(annotations=READ_ONLY)
    def v2_shell_policy() -> dict:
        """Read isolated execution toggle, network toggle, timeout, generation, and verified kernel isolation details."""
        require(CONTROL)
        return queue.policy()

    @mcp.tool(annotations=MODIFY)
    def v2_shell_policy_set(
        sandbox_enabled: bool,
        max_seconds: int,
        expected_generation: int,
        network_enabled: bool | None = None,
    ) -> dict:
        """Update isolated execution policy (sandbox_enabled, max_seconds 5..120, optional network_enabled).
        Turning sandbox_enabled off cancels queued and running isolated jobs.
        """
        return queue.set_policy(require(CONTROL), sandbox_enabled, max_seconds, expected_generation, network_enabled)
