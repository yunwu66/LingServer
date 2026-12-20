"""Child-only limits, mandatory Landlock and seccomp for the managed Linux worker."""

import ctypes as C
import os
import resource
import signal
import sys


def lower(kind, n):
    soft, hard = resource.getrlimit(kind)
    resource.setrlimit(kind, tuple(n if v < 0 else min(v, n) for v in (soft, hard)))


def isolate(port):
    lib = C.CDLL(None, use_errno=True)
    if os.uname().machine != "x86_64" or lib.syscall(444, 0, 0, 1) < 6:
        raise RuntimeError("Landlock v6 required")
    if lib.prctl(38, 1, 0, 0, 0):
        raise RuntimeError("no_new_privs")
    # Deny filesystem writes and all TCP connects. Bind only the assigned port.
    import struct

    fs = sum(1 << k for k in [1, *range(4, 16)])
    rule = struct.pack("QQQ", fs, 3, 3)
    fd = lib.syscall(444, C.c_char_p(rule), len(rule), 0)
    if fd < 0:
        raise RuntimeError("ruleset")
    try:
        net = struct.pack("QQ", 1, port)
        if lib.syscall(445, fd, 2, C.c_char_p(net), 0) or lib.syscall(446, fd, 0):
            raise RuntimeError("net")
    finally:
        os.close(fd)
    sc = C.CDLL("libseccomp.so.2")
    sc.seccomp_init.restype = C.c_void_p
    ctx = C.c_void_p(sc.seccomp_init(0x7FFF0000))
    if not ctx:
        raise RuntimeError("seccomp")
    for name in (
        b"connect",
        b"ptrace",
        b"process_vm_writev",
        b"process_vm_readv",
        b"fork",
        b"vfork",
        b"mount",
        b"unshare",
        b"setns",
        b"bpf",
        b"keyctl",
        b"io_uring_setup",
    ):
        nr = sc.seccomp_syscall_resolve_name(name)
        if nr < 0 or sc.seccomp_rule_add(ctx, 0x50001, nr, 0):
            raise RuntimeError("seccomp rule")
    if sc.seccomp_load(ctx):
        raise RuntimeError("seccomp load")
    sc.seccomp_release(ctx)


def limits():
    lower(resource.RLIMIT_AS, 1664 << 20)
    lower(resource.RLIMIT_FSIZE, 1 << 20)
    lower(resource.RLIMIT_CORE, 0)
    lower(resource.RLIMIT_NOFILE, 64)
    os.nice(8)
    parent = os.getppid()
    if (
        C.CDLL(None).prctl(1, signal.SIGKILL, 0, 0, 0)
        or os.getppid() != parent
        or parent == 1
    ):
        raise RuntimeError("parent watch")


if __name__ == "__main__":
    limits()
    isolate(int(sys.argv[1]))
    os.execv(sys.argv[2], sys.argv[2:])
