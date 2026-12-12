"""General command and project execution runner with real Linux Landlock+Seccomp isolation.

Removed in Phase 1:
- Secondary client allowlist (trusted-project-clients.json / authorized()) — unified in ling-oauth.
- Binary directory whitelist (/usr/bin, /bin only) for exec runtime.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import resource
import shlex
import shutil
import stat
from pathlib import Path

from shell_sandbox import (
    ALLOWED_ONLINE_TCP_PORTS,
    PROFILE_DIRECTORY,
    make_preexec_fn,
    offline_stage_command,
)
from workspace import checked_path

OPERATIONS = {"project.exec", "project.venv", "project.deps", "shell.run", "project.run"}
RUN_RUNTIMES = {"bash", "sh", "python", "exec"}
ARTIFACT_FILES = 16
ARTIFACT_BYTES = 1024 * 1024
ARTIFACT_PAGE = 16 * 1024
MAX_COMMAND_BYTES = 8192
MAX_ARGS = 64

PREPARE_ENV = """
import pathlib
import subprocess
import sys
import venv

mode, directory, manifest = sys.argv[1:]
environment = pathlib.Path(directory)
marker = environment / ".ling-ready"
if not marker.exists():
    venv.EnvBuilder(with_pip=True, clear=True).create(environment)
    marker.touch()
python = environment / "bin" / "python"
pip = [python, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check"]
if mode == "project.deps":
    manifest = pathlib.Path(manifest)
    subprocess.run(pip + [
        "install", "--no-index", "--only-binary=:all:", "--require-hashes",
        "--find-links", manifest.parent / "wheels", "-r", manifest,
    ], check=True)
subprocess.run(pip + ["list", "--format=json"], check=True)
"""


def is_project_operation(command: str) -> bool:
    parts = command.strip().split(maxsplit=1)
    if not parts:
        return False
    head = parts[0]
    return head in OPERATIONS or head.startswith("shell.run:")


def is_general_run(command: str) -> bool:
    parts = command.strip().split(maxsplit=1)
    if not parts:
        return False
    head = parts[0]
    return head in {"shell.run", "project.run"} or head.startswith("shell.run:")


def parse(command: str):
    raw = command.strip()
    if not raw or len(raw.encode("utf-8")) > MAX_COMMAND_BYTES or "\0" in raw:
        raise ValueError("Use a valid shell or project command at most 8192 bytes long.")
    head_parts = raw.split(maxsplit=1)
    head = head_parts[0]
    if head in {"shell.run", "project.run"}:
        if len(head_parts) < 2 or not head_parts[1].strip():
            raise ValueError("Provide a shell command after shell.run or project.run.")
        return "shell.run", "bash", head_parts[1], []
    if head in {"project.venv", "project.deps", "project.exec"}:
        if len(raw.encode("utf-8")) > 2048 or any(c in raw for c in "\r\n"):
            raise ValueError("Use a single project operation at most 2048 bytes long.")
        parts = shlex.split(raw)
        if parts in (["project.venv"], ["project.deps"]):
            return parts[0], None, None, []
        if len(parts) >= 3 and parts[0] == "project.exec" and parts[1] in {"python", "bash", "shell"}:
            return parts[0], parts[1], checked_path(parts[2]), parts[3:]
        raise ValueError("Use project.exec <python|bash|shell> <project file> [args], project.venv, or project.deps.")
    # Any arbitrary shell command is accepted (command whitelist removed in Phase 1)
    return "shell.run", "bash", raw, []


def validate_run_spec(
    command: str,
    *,
    args: list[str] | None = None,
    runtime: str = "bash",
    directory: str = "",
    workdir: str = "",
    network: bool = True,
    timeout: int = 0,
    max_seconds: int = 45,
) -> dict:
    if runtime not in RUN_RUNTIMES:
        raise ValueError("Choose runtime from bash, sh, python, or exec.")
    if not isinstance(command, str) or not command.strip():
        raise ValueError("Provide a non-empty command.")
    if len(command.encode("utf-8")) > MAX_COMMAND_BYTES or "\0" in command:
        raise ValueError("Command must be at most 8192 bytes and contain no null bytes.")
    if runtime == "exec":
        exe = command.strip()
        if any(ch in exe for ch in "\r\n \t") or ".." in exe.split("/"):
            raise ValueError("Invalid executable path for exec runtime.")
    arg_list: list[str] = []
    if args is not None:
        if not isinstance(args, list) or len(args) > MAX_ARGS:
            raise ValueError(f"Provide at most {MAX_ARGS} arguments.")
        total_bytes = 0
        for item in args:
            if not isinstance(item, str) or "\0" in item:
                raise ValueError("All arguments must be strings without null bytes.")
            total_bytes += len(item.encode("utf-8"))
            if total_bytes > MAX_COMMAND_BYTES:
                raise ValueError("Combined arguments exceed 8192 bytes.")
            arg_list.append(item)
    clean_dir = checked_path(directory) if directory else ""
    clean_workdir = checked_path(workdir) if workdir else ""
    if not isinstance(timeout, int) or timeout < 0 or timeout > max_seconds:
        raise ValueError(f"Timeout must be 0 (policy default) or between 1 and {max_seconds} seconds.")
    return {
        "runtime": runtime,
        "command": command.strip() if runtime == "exec" else command,
        "args": arg_list,
        "directory": clean_dir,
        "workdir": clean_workdir,
        "network": bool(network),
        "timeout": timeout or max_seconds,
    }


def deployment_file(path: Path, *, directory: bool = False) -> bool:
    try:
        identity = {0, os.geteuid()}
        predicate = stat.S_ISDIR if directory else stat.S_ISREG
        info = path.lstat()
        if not predicate(info.st_mode) or info.st_uid not in identity or info.st_mode & 0o022:
            return False
        for parent in path.parents:
            info = parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid not in identity or info.st_mode & 0o022:
                return False
        return True
    except OSError:
        return False


def project_profile(name: str) -> Path:
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", name):
        raise ValueError("Invalid dependency profile.")
    lockfile = PROFILE_DIRECTORY / f"{name}.txt"
    if not deployment_file(lockfile) or not deployment_file(PROFILE_DIRECTORY / "wheels", directory=True):
        raise ValueError("Dependency profile or offline wheel directory is unavailable.")
    return lockfile


def available_profiles() -> list[str]:
    if not deployment_file(PROFILE_DIRECTORY, directory=True):
        return []
    if not deployment_file(PROFILE_DIRECTORY / "wheels", directory=True):
        return []
    return sorted(
        path.stem for path in PROFILE_DIRECTORY.glob("*.txt")
        if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", path.stem) and deployment_file(path)
    )


def _resolve_exec_binary(name: str, environment: Path | None) -> str:
    """Resolve executable via PATH or absolute path (directory whitelist removed in Phase 1)."""
    if "/" not in name:
        search_path = os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin")
        if environment is not None and (environment / ".ling-ready").is_file():
            search_path = f"{environment / 'bin'}:{search_path}"
        found = shutil.which(name, path=search_path)
        if not found:
            raise ValueError(f"Executable not found: {name}")
        return found
    target = Path(name)
    if not target.is_absolute() or not target.is_file() or not os.access(target, os.X_OK):
        raise ValueError(f"Executable is not accessible: {name}")
    return str(target)


def launch(
    database: Path,
    job,
    project: Path,
    staging: Path | None = None,
    *,
    policy_network_enabled: bool = True,
    use_kernel_sandbox: bool = True,
    offline_bwrap: bool = False,
    writable_extra: tuple[Path, ...] = (),
):
    if staging is None:
        staging = project.parent
    home_dir = staging / "home"
    tmp_dir = staging / "tmp"
    home_dir.mkdir(mode=0o700, exist_ok=True)
    tmp_dir.mkdir(mode=0o700, exist_ok=True)

    payload_raw = job["payload"] if "payload" in job.keys() else ""
    spec = json.loads(payload_raw) if payload_raw else None

    directory = job["directory"] or ""
    environment: Path | None = None
    if directory:
        key = hashlib.sha256(json.dumps([job["actor"], directory]).encode()).hexdigest()
        environment = database.resolve().parent / "project-environments" / key

    run_cwd = project
    writable_paths: list[Path] = [staging, *writable_extra]
    allow_network = bool(policy_network_enabled)

    if spec is not None:
        runtime = spec["runtime"]
        cmd_text = spec["command"]
        args = spec.get("args", [])
        allow_network = bool(spec.get("network", True)) and bool(policy_network_enabled)
        if spec.get("workdir"):
            candidate_cwd = (project / checked_path(spec["workdir"])).resolve()
            project_resolved = project.resolve()
            if project_resolved != candidate_cwd and project_resolved not in candidate_cwd.parents:
                raise ValueError("Workdir must remain inside the project directory.")
            if not candidate_cwd.is_dir():
                raise ValueError("Requested workdir does not exist in the project.")
            run_cwd = candidate_cwd
        interpreter = (
            environment / "bin" / "python"
            if environment is not None and (environment / ".ling-ready").is_file()
            else Path("/usr/bin/python3")
        )
        if runtime == "bash":
            argv = ["/usr/bin/bash", "--noprofile", "--norc", "-c", cmd_text, "--", *args]
        elif runtime == "sh":
            argv = ["/usr/bin/sh", "-c", cmd_text, "--", *args]
        elif runtime == "python":
            argv = [str(interpreter), "-E", "-s", "-B", "-u", "-c", cmd_text, *args]
        elif runtime == "exec":
            binary = _resolve_exec_binary(cmd_text, environment)
            argv = [binary, *args]
        else:
            raise ValueError("Unsupported runtime.")
        if environment is not None and (environment / ".ling-ready").is_file():
            writable_paths.append(environment)
    else:
        mode, language, entry, args = parse(job["command"])
        if mode == "shell.run":
            argv = ["/usr/bin/bash", "--noprofile", "--norc", "-c", entry]
            if environment is not None and (environment / ".ling-ready").is_file():
                writable_paths.append(environment)
        elif mode == "project.exec":
            entrypoint = project / entry
            if not entrypoint.is_file():
                raise ValueError("The entrypoint is missing from the submitted project.")
            interpreter = (
                environment / "bin" / "python"
                if environment is not None and (environment / ".ling-ready").is_file()
                else Path("/usr/bin/python3")
            )
            runtimes = {
                "python": [str(interpreter), "-E", "-s", "-B", "-u"],
                "bash": ["/usr/bin/bash", "--noprofile", "--norc"],
                "shell": ["/usr/bin/sh"],
            }
            argv = runtimes[language] + [str(entrypoint), *args]
            if environment is not None and (environment / ".ling-ready").is_file():
                writable_paths.append(environment)
        else:
            if environment is None:
                raise ValueError("Provide a workspace project directory.")
            environment.mkdir(mode=0o700, parents=True, exist_ok=True)
            writable_paths.append(environment)
            if mode == "project.deps":
                allow_network = False
            manifest = str(project_profile(job["profile"])) if mode == "project.deps" else ""
            argv = [
                "/usr/bin/python3", "-I", "-B", "-u", "-c",
                PREPARE_ENV, mode, str(environment), manifest,
            ]

    path_prefix = f"{environment / 'bin'}:" if environment is not None and (environment / ".ling-ready").is_file() else ""
    env = {
        "PATH": f"{path_prefix}/usr/local/bin:/usr/bin:/bin",
        "HOME": str(home_dir),
        "TMPDIR": str(tmp_dir),
        "LANG": "C.UTF-8",
        "PIP_CONFIG_FILE": "/dev/null",
        "PIP_CACHE_DIR": str(tmp_dir / "pip-cache"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "LING_PROJECT_DIR": str(project),
        "LING_ARTIFACT_DIR": str(project / "artifacts"),
    }
    if offline_bwrap:
        if len(writable_paths) != 1:
            raise ValueError("The offline Bubblewrap backend cannot mount a persistent environment.")
        isolated = offline_stage_command(staging, run_cwd, env, limit_arguments(job["timeout"]) + argv)
        return isolated, None, None, None
    preexec_fn = None
    if use_kernel_sandbox:
        preexec_fn = make_preexec_fn(
            writable_paths=tuple(writable_paths),
            allow_network=allow_network,
            allowed_tcp_ports=ALLOWED_ONLINE_TCP_PORTS,
            block_af_unix=True,
        )
    return limit_arguments(job["timeout"]) + argv, env, run_cwd, preexec_fn


def limit_arguments(timeout: int) -> list[str]:
    limits = ["/usr/bin/prlimit"]
    for name, kind, ceiling in (
        ("cpu", resource.RLIMIT_CPU, timeout + 2),
        ("fsize", resource.RLIMIT_FSIZE, 33554432),
        ("nofile", resource.RLIMIT_NOFILE, 64),
        ("core", resource.RLIMIT_CORE, 0),
    ):
        soft, hard = resource.getrlimit(kind)
        new_soft = ceiling if soft == resource.RLIM_INFINITY else min(soft, ceiling)
        new_hard = ceiling if hard == resource.RLIM_INFINITY else min(hard, ceiling)
        if (soft, hard) != (new_soft, new_hard):
            limits.append(f"--{name}={new_soft}:{new_hard}")
    return limits + ["--"]


def collect_artifacts(root: Path):
    artifacts = []
    total = 0
    incomplete = False
    if root.is_symlink() or not root.is_dir():
        return artifacts, root.is_symlink()
    visited = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        visited += 1
        if visited > 128:
            return artifacts, True
        dirs.sort()
        for name in sorted(files):
            visited += 1
            if visited > 128 or len(artifacts) >= ARTIFACT_FILES:
                return artifacts, True
            path = Path(directory) / name
            try:
                relative = checked_path(path.relative_to(root).as_posix())
                descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with os.fdopen(descriptor, "rb") as handle:
                    info = os.fstat(handle.fileno())
                    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > ARTIFACT_BYTES - total:
                        incomplete = True
                        continue
                    data = handle.read(ARTIFACT_BYTES - total + 1)
                if len(data) > ARTIFACT_BYTES - total:
                    incomplete = True
                    continue
            except (OSError, ValueError):
                incomplete = True
                continue
            total += len(data)
            artifacts.append((relative, data, hashlib.sha256(data).hexdigest()))
    return artifacts, incomplete
