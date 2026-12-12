"""Kernel-isolated project and command execution using Bubblewrap or Linux Landlock + Seccomp."""

import ctypes
import os
import platform
import re
import socket
import stat
import struct
import subprocess
import tempfile
from pathlib import Path

from control import MAX_SNAPSHOT_BYTES
from workspace import checked_path, transaction

PROFILE_DIRECTORY = Path("/opt/lingserver-v2/shell-profiles")
BWRAP = Path("/usr/bin/bwrap")
MAX_PROJECT_FILES = 1000
ALLOWED_ONLINE_TCP_PORTS = (53, 80, 443)

# Linux x86_64 Landlock syscalls & flags (ABI v1-v6)
_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_ADD_RULE = 445
_SYS_LANDLOCK_RESTRICT_SELF = 446
_LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
_LANDLOCK_RULE_PATH_BENEATH = 1
_LANDLOCK_RULE_NET_PORT = 2

_FS_EXECUTE = 1 << 0
_FS_WRITE_FILE = 1 << 1
_FS_READ_FILE = 1 << 2
_FS_READ_DIR = 1 << 3
_FS_REMOVE_DIR = 1 << 4
_FS_REMOVE_FILE = 1 << 5
_FS_MAKE_CHAR = 1 << 6
_FS_MAKE_DIR = 1 << 7
_FS_MAKE_REG = 1 << 8
_FS_MAKE_SOCK = 1 << 9
_FS_MAKE_FIFO = 1 << 10
_FS_MAKE_BLOCK = 1 << 11
_FS_MAKE_SYM = 1 << 12
_FS_REFER = 1 << 13
_FS_TRUNCATE = 1 << 14
_FS_IOCTL_DEV = 1 << 15

_NET_BIND_TCP = 1 << 0
_NET_CONNECT_TCP = 1 << 1
_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
_SCOPE_SIGNAL = 1 << 1

_PR_SET_NO_NEW_PRIVS = 38
_PR_SET_SECCOMP = 22
_SECCOMP_MODE_FILTER = 2
_AUDIT_ARCH_X86_64 = 0xC000003E
_SYS_SOCKET_X86_64 = 41
_SYS_PTRACE_X86_64 = 101
_SYS_PROCESS_VM_READV_X86_64 = 310
_SYS_PROCESS_VM_WRITEV_X86_64 = 311
_AF_UNIX = 1
_SECCOMP_RET_ALLOW = 0x7FFF0000
_SECCOMP_RET_ERRNO_EPERM = 0x00050000 | 1
_SECCOMP_RET_ERRNO_EACCES = 0x00050000 | 13
_O_PATH = 0o10000000

_SAFE_WRITABLE_DEVICES = (
    "/dev/null",
    "/dev/zero",
    "/dev/urandom",
    "/dev/random",
    "/dev/tty",
)

BOOTSTRAP = """
import subprocess
import sys

mode, has_profile, venv_dir, wheels_dir, req_file = sys.argv[1:]
python = sys.executable
if has_profile == "yes":
    subprocess.run([python, "-I", "-m", "venv", venv_dir], check=True)
    python = venv_dir + "/bin/python"
    subprocess.run([
        python, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check",
        "install", "--no-index", "--only-binary=:all:", "--require-hashes",
        "--find-links=" + wheels_dir, "-r", req_file,
    ], check=True)
if mode == "packages":
    raise SystemExit(subprocess.call([
        python, "-I", "-m", "pip", "--isolated", "--disable-pip-version-check", "list"
    ]))
raise SystemExit(subprocess.call([python, "-B", "-m", "unittest", "discover", "-v"]))
"""


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def _libc():
    return ctypes.CDLL("libc.so.6", use_errno=True)


def trusted(path: Path, *, directory: bool = False) -> bool:
    """Accept regular root-owned configuration through root-owned directories."""
    try:
        info = path.lstat()
        expected = stat.S_ISDIR if directory else stat.S_ISREG
        return expected(info.st_mode) and info.st_uid == 0 and not info.st_mode & (
            stat.S_IWGRP | stat.S_IWOTH | stat.S_ISUID | stat.S_ISGID
        ) and all(
            stat.S_ISDIR(parent.lstat().st_mode)
            and parent.lstat().st_uid == 0
            and not parent.lstat().st_mode & (stat.S_IWGRP | stat.S_IWOTH)
            for parent in path.parents
        )
    except OSError:
        return False


def profile_file(name: str) -> Path:
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", name):
        raise ValueError("Invalid dependency profile.")
    path = PROFILE_DIRECTORY / f"{name}.txt"
    if not trusted(path) or not trusted(PROFILE_DIRECTORY / "wheels", directory=True):
        raise ValueError("Dependency profile or offline wheel directory is unavailable.")
    return path


def profiles() -> list[str]:
    if not trusted(PROFILE_DIRECTORY, directory=True):
        return []
    if not trusted(PROFILE_DIRECTORY / "wheels", directory=True):
        return []
    return sorted(
        path.stem for path in PROFILE_DIRECTORY.glob("*.txt")
        if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", path.stem) and trusted(path)
    )


def export_project(database: Path, directory: str, target: Path, *, allow_empty: bool = False) -> None:
    if not directory and allow_empty:
        return
    prefix = checked_path(directory) + "/" if directory else ""
    with transaction(database) as db:
        count, size = db.execute(
            "SELECT count(*), COALESCE(sum(length(CAST(content AS BLOB))"
            " + length(CAST(path AS BLOB))), 0) FROM files WHERE substr(path, 1, ?) = ?",
            (len(prefix), prefix),
        ).fetchone()
        if not count:
            if allow_empty:
                return
            raise ValueError("Project directory has no files.")
        if count > MAX_PROJECT_FILES or size > MAX_SNAPSHOT_BYTES:
            raise ValueError("Project exceeds the isolated runner's file or byte limit.")
        for path, content in db.execute(
            "SELECT path, content FROM files WHERE substr(path, 1, ?) = ? ORDER BY path",
            (len(prefix), prefix),
        ):
            destination = target / checked_path(path[len(prefix):])
            destination.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
            destination.write_text(content, encoding="utf-8")
            destination.chmod(0o644)
    for directory_name, _, _ in os.walk(target):
        Path(directory_name).chmod(0o755)


def landlock_abi() -> int:
    if platform.machine() != "x86_64":
        return -1
    try:
        libc = _libc()
        abi = int(libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, 0, 0, _LANDLOCK_CREATE_RULESET_VERSION))
        return abi if abi > 0 else -1
    except OSError:
        return -1


def _fs_write_mask(abi: int) -> int:
    mask = (
        _FS_WRITE_FILE | _FS_REMOVE_DIR | _FS_REMOVE_FILE | _FS_MAKE_CHAR
        | _FS_MAKE_DIR | _FS_MAKE_REG | _FS_MAKE_SOCK | _FS_MAKE_FIFO
        | _FS_MAKE_BLOCK | _FS_MAKE_SYM
    )
    if abi >= 2:
        mask |= _FS_REFER
    if abi >= 3:
        mask |= _FS_TRUNCATE
    if abi >= 5:
        mask |= _FS_IOCTL_DEV
    return mask


def _install_seccomp_filter(libc) -> None:
    """Block AF_UNIX sockets (e.g. supervisor.sock) and cross-process ptrace/vm_read/write."""
    if platform.machine() != "x86_64":
        return
    insns = (
        (0x20, 0, 0, 4),                          # 0: LD W [4] (arch)
        (0x15, 0, 7, _AUDIT_ARCH_X86_64),         # 1: JEQ x86_64, jt=0->2, jf=7->9(ALLOW)
        (0x20, 0, 0, 0),                          # 2: LD W [0] (syscall nr)
        (0x15, 6, 0, _SYS_PTRACE_X86_64),         # 3: JEQ ptrace -> 10(EPERM)
        (0x15, 5, 0, _SYS_PROCESS_VM_READV_X86_64),   # 4: JEQ process_vm_readv -> 10(EPERM)
        (0x15, 4, 0, _SYS_PROCESS_VM_WRITEV_X86_64),  # 5: JEQ process_vm_writev -> 10(EPERM)
        (0x15, 0, 2, _SYS_SOCKET_X86_64),         # 6: JEQ socket -> 7, else -> 9(ALLOW)
        (0x20, 0, 0, 16),                         # 7: LD W [16] (arg0 = domain)
        (0x15, 2, 0, _AF_UNIX),                   # 8: JEQ AF_UNIX -> 11(EACCES), else -> 9(ALLOW)
        (0x06, 0, 0, _SECCOMP_RET_ALLOW),         # 9: ALLOW
        (0x06, 0, 0, _SECCOMP_RET_ERRNO_EPERM),   # 10: EPERM
        (0x06, 0, 0, _SECCOMP_RET_ERRNO_EACCES),  # 11: EACCES
    )
    bpf_bytes = b"".join(struct.pack("HBBI", *item) for item in insns)
    buf = ctypes.create_string_buffer(bpf_bytes)
    prog = _SockFprog(len(insns), ctypes.addressof(buf))
    rc = libc.prctl(_PR_SET_SECCOMP, _SECCOMP_MODE_FILTER, ctypes.byref(prog), 0, 0)
    if rc != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), "prctl(PR_SET_SECCOMP)")


def apply_kernel_sandbox(
    *,
    writable_paths: tuple[Path, ...],
    allow_network: bool = False,
    allowed_tcp_ports: tuple[int, ...] = ALLOWED_ONLINE_TCP_PORTS,
    block_af_unix: bool = True,
) -> None:
    """Apply irreversible Linux Landlock + Seccomp isolation to the current child process."""
    if os.geteuid() == 0:
        raise ValueError("Kernel isolation requires a non-root LingServer executor.")
    abi = landlock_abi()
    if abi < 4:
        raise OSError("Linux Landlock ABI >= 4 is required for filesystem and network isolation.")

    libc = _libc()
    if libc.prctl(_PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), "prctl(PR_SET_NO_NEW_PRIVS)")

    fs_mask = _fs_write_mask(abi)
    net_mask = _NET_BIND_TCP | _NET_CONNECT_TCP
    scope_mask = (_SCOPE_ABSTRACT_UNIX_SOCKET | _SCOPE_SIGNAL) if abi >= 6 else 0
    if abi >= 6:
        attr = struct.pack("QQQ", fs_mask, net_mask, scope_mask)
    else:
        attr = struct.pack("QQ", fs_mask, net_mask)

    ruleset_fd = int(libc.syscall(_SYS_LANDLOCK_CREATE_RULESET, ctypes.c_char_p(attr), len(attr), 0))
    if ruleset_fd < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), "landlock_create_ruleset")

    file_write_mask = (_FS_WRITE_FILE | _FS_TRUNCATE | _FS_IOCTL_DEV) & fs_mask
    try:
        def add_path_rule(raw_path: str | Path, access: int) -> None:
            resolved = os.path.realpath(str(raw_path))
            if not os.path.exists(resolved):
                return
            fd = os.open(resolved, _O_PATH | os.O_CLOEXEC)
            try:
                effective = access if os.path.isdir(resolved) else (access & file_write_mask)
                if not effective:
                    return
                rule = struct.pack("=Qi", effective, fd)
                if libc.syscall(_SYS_LANDLOCK_ADD_RULE, ruleset_fd, _LANDLOCK_RULE_PATH_BENEATH,
                                ctypes.c_char_p(rule), 0) != 0:
                    err = ctypes.get_errno()
                    raise OSError(err, os.strerror(err), f"landlock_add_rule({resolved})")
            finally:
                os.close(fd)

        device_access = (_FS_WRITE_FILE | _FS_IOCTL_DEV) & fs_mask
        for dev in _SAFE_WRITABLE_DEVICES:
            add_path_rule(dev, device_access)

        seen: set[str] = set()
        for path in writable_paths:
            resolved = os.path.realpath(str(path))
            if resolved in seen:
                continue
            seen.add(resolved)
            add_path_rule(resolved, fs_mask)

        if allow_network:
            for port in allowed_tcp_ports:
                if not 1 <= int(port) <= 65535:
                    raise ValueError(f"Invalid TCP port: {port}")
                rule = struct.pack("=QQ", _NET_CONNECT_TCP, int(port))
                if libc.syscall(_SYS_LANDLOCK_ADD_RULE, ruleset_fd, _LANDLOCK_RULE_NET_PORT,
                                ctypes.c_char_p(rule), 0) != 0:
                    err = ctypes.get_errno()
                    raise OSError(err, os.strerror(err), f"landlock_add_rule(port={port})")

        if libc.syscall(_SYS_LANDLOCK_RESTRICT_SELF, ruleset_fd, 0) != 0:
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), "landlock_restrict_self")
    finally:
        os.close(ruleset_fd)

    if block_af_unix:
        _install_seccomp_filter(libc)


def make_preexec_fn(
    *,
    writable_paths: tuple[Path, ...],
    allow_network: bool = False,
    allowed_tcp_ports: tuple[int, ...] = ALLOWED_ONLINE_TCP_PORTS,
    block_af_unix: bool = True,
):
    paths = tuple(Path(p) for p in writable_paths)
    ports = tuple(int(p) for p in allowed_tcp_ports)

    def _apply() -> None:
        apply_kernel_sandbox(
            writable_paths=paths,
            allow_network=allow_network,
            allowed_tcp_ports=ports,
            block_af_unix=block_af_unix,
        )

    return _apply


def sandbox_prefix(project: Path, *, staged_cwd: Path | None = None) -> list[str]:
    if os.geteuid() == 0 or not trusted(BWRAP):
        raise ValueError("Project isolation requires a non-root executor and trusted Bubblewrap.")
    argv = [
        str(BWRAP), "--unshare-user", "--unshare-ipc", "--unshare-pid",
        "--unshare-net", "--unshare-uts", "--uid", "65534", "--gid", "65534",
        "--disable-userns", "--cap-drop", "ALL", "--die-with-parent", "--new-session",
        "--clearenv", "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "HOME", "/tmp", "--setenv", "LANG", "C.UTF-8",
        "--setenv", "PIP_CONFIG_FILE", "/dev/null", "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
        "--proc", "/proc", "--remount-ro", "/proc", "--dev", "/dev",
        "--size", "67108864", "--tmpfs", "/tmp",
    ]
    if staged_cwd is None:
        argv.extend(("--ro-bind", str(project), "/project", "--chdir", "/project"))
    else:
        # Only the disposable private stage is writable. Preserve its absolute path
        # so compiler inputs and artifact locations are valid inside the namespace.
        stage = project.resolve(strict=True)
        cwd = staged_cwd.resolve(strict=True)
        if not cwd.is_relative_to(stage):
            raise ValueError("Command directory must stay within the temporary stage.")
        argv.extend(("--bind", str(stage), str(stage), "--chdir", str(cwd)))
    for location in ("/usr/bin", "/usr/lib", "/usr/lib64", "/usr/share"):
        if Path(location).is_dir():
            argv.extend(("--ro-bind", location, location))
    for location in ("/bin", "/lib", "/lib64"):
        if Path(location).is_symlink():
            argv.extend(("--symlink", os.readlink(location), location))
        elif Path(location).is_dir():
            argv.extend(("--ro-bind", location, location))
    return argv


def offline_stage_command(stage: Path, cwd: Path, env: dict[str, str], argv: list[str]) -> list[str]:
    """Run inside Bubblewrap's private network and filesystem namespaces."""
    prefix = sandbox_prefix(stage, staged_cwd=cwd)
    for key, value in env.items():
        prefix.extend(("--setenv", key, value))
    return [*prefix, "--", *argv]


def _probe_bwrap() -> bool:
    try:
        with tempfile.TemporaryDirectory(prefix="ling-shell-probe-") as staging:
            argv = sandbox_prefix(Path(staging)) + [
                "--", "/usr/bin/python3", "-I", "-c",
                "import os; assert os.geteuid() == 65534; assert not os.path.exists('/etc/passwd')",
            ]
            result = subprocess.run(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, env={"PATH": "/usr/bin:/bin"}, timeout=4,
            )
            return result.returncode == 0
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False


def _probe_landlock() -> dict:
    abi = landlock_abi()
    if os.geteuid() == 0 or abi < 4:
        return {"ready": False, "backend": "none", "landlock_abi": abi}
    try:
        with tempfile.TemporaryDirectory(prefix="ling-ll-probe-") as outer:
            inner = Path(outer) / "work"
            inner.mkdir(mode=0o700)
            outside_probe = Path(outer) / "outside-blocked.txt"
            pid = os.fork()
            if pid == 0:
                code = 1
                try:
                    apply_kernel_sandbox(
                        writable_paths=(inner,),
                        allow_network=False,
                        block_af_unix=True,
                    )
                    # 1. Allowed write inside inner directory
                    (inner / "ok.txt").write_text("ok", encoding="utf-8")
                    # 2. Denied write outside inner directory
                    try:
                        outside_probe.write_text("bad", encoding="utf-8")
                        os._exit(11)
                    except PermissionError:
                        pass
                    # 3. Denied TCP bind
                    try:
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        try:
                            s.bind(("127.0.0.1", 0))
                        finally:
                            s.close()
                        os._exit(12)
                    except PermissionError:
                        pass
                    # 4. Denied TCP connect (internal port)
                    try:
                        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        s.settimeout(1.0)
                        try:
                            s.connect(("127.0.0.1", 18770))
                        finally:
                            s.close()
                        os._exit(13)
                    except PermissionError:
                        pass
                    # 5. Denied AF_UNIX socket creation (seals supervisor.sock)
                    try:
                        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        s.close()
                        os._exit(14)
                    except PermissionError:
                        pass
                    # 6. Denied cross-scope signal (ABI >= 6)
                    if abi >= 6:
                        try:
                            os.kill(os.getppid(), 0)
                            os._exit(15)
                        except PermissionError:
                            pass
                    # 7. Subprocess execution still works cleanly inside sandbox
                    res = subprocess.run(
                        ["/usr/bin/bash", "--noprofile", "--norc", "-c", "echo probe-ok"],
                        cwd=str(inner),
                        env={"PATH": "/usr/bin:/bin", "HOME": str(inner), "TMPDIR": str(inner), "LANG": "C.UTF-8"},
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        text=True,
                        timeout=4,
                    )
                    if res.returncode != 0 or res.stdout.strip() != "probe-ok":
                        os._exit(16)
                    code = 0
                except BaseException:
                    code = 19
                finally:
                    os._exit(code)
            _, status = os.waitpid(pid, 0)
            if os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0:
                return {
                    "ready": True,
                    "backend": f"landlock-v{abi}+seccomp",
                    "landlock_abi": abi,
                    "fs_write_isolated": True,
                    "fs_read_isolated": False,
                    "net_isolated": True,
                    "net_allowed_ports_when_online": list(ALLOWED_ONLINE_TCP_PORTS),
                    "signal_isolated": abi >= 6,
                    "unix_socket_isolated": platform.machine() == "x86_64",
                }
    except OSError:
        pass
    return {"ready": False, "backend": "none", "landlock_abi": abi}


def probe_info() -> dict:
    if _probe_bwrap():
        return {
            "ready": True,
            "backend": "bwrap",
            "landlock_abi": landlock_abi(),
            "fs_write_isolated": True,
            "fs_read_isolated": True,
            "net_isolated": True,
            "net_allowed_ports_when_online": [],
            "signal_isolated": True,
            "unix_socket_isolated": True,
        }
    return _probe_landlock()


def probe() -> bool:
    return bool(probe_info()["ready"])


def sandbox_command(
    project: Path,
    mode: str,
    profile: str,
    timeout: int,
    *,
    staging: Path | None = None,
    backend: str = "bwrap",
):
    """Build command + optional env/cwd/preexec_fn for offline isolated project.test / package.install."""
    if backend == "bwrap":
        argv = sandbox_prefix(project)
        if profile:
            manifest = profile_file(profile)
            argv.extend((
                "--ro-bind", str(manifest.parent / "wheels"), "/wheels",
                "--ro-bind", str(manifest), "/requirements.txt",
            ))
        full = argv + [
            "--", "/usr/bin/prlimit", f"--cpu={timeout}:{timeout}", "--nproc=32:32",
            "--fsize=33554432:33554432", "--core=0:0", "--",
            "/usr/bin/python3", "-I", "-B", "-u", "-c", BOOTSTRAP,
            mode, "yes" if profile else "no", "/tmp/venv", "/wheels", "/requirements.txt",
        ]
        return full, None, None, None

    if staging is None:
        staging = project.parent
    tmp_dir = staging / "tmp"
    tmp_dir.mkdir(mode=0o700, exist_ok=True)
    venv_dir = staging / "venv"
    wheels_dir = ""
    req_file = ""
    if profile:
        manifest = profile_file(profile)
        wheels_dir = str(manifest.parent / "wheels")
        req_file = str(manifest)
    full = [
        "/usr/bin/prlimit", f"--cpu={timeout}:{timeout}",
        "--fsize=33554432:33554432", "--core=0:0", "--",
        "/usr/bin/python3", "-I", "-B", "-u", "-c", BOOTSTRAP,
        mode, "yes" if profile else "no", str(venv_dir), wheels_dir, req_file,
    ]
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(tmp_dir),
        "TMPDIR": str(tmp_dir),
        "LANG": "C.UTF-8",
        "PIP_CONFIG_FILE": "/dev/null",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    preexec = make_preexec_fn(writable_paths=(staging,), allow_network=False, block_af_unix=True)
    return full, env, project, preexec
