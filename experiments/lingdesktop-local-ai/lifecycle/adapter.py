"""Host-side binding. No privileged executable, credentials or policy flags are accepted from MCP."""

from pathlib import Path
from lifecycle import Manager, SERVICE, PROGRAM, require, register, digest


class PlatformBroker:
    """Provided by LingServer bootstrap after provisioning an isolated, named program.
    platform is an authenticated object in the operator process, never an MCP parameter.
    """

    def __init__(self, platform, services):
        self.p = platform
        self.services = services

    def fenced(self):
        f = self.p.sandbox_profile(PROGRAM)
        return (
            all(
                f.get(x) is True
                for x in (
                    "separate_credentials",
                    "isolated_files",
                    "single_instance",
                    "no_desktop",
                    "no_shell",
                    "read_only_runtime",
                    "loopback_only",
                    "seccomp",
                    "storage_reserved",
                    "dedicated_service_account",
                    "legacy_writer_blocked",
                    "approval_ledger",
                )
            )
            and f.get("landlock_abi", 0) >= 6
        )

    def current(self):
        state = self.p.status(PROGRAM)
        require(state["state"] in ("absent", "stopped", "running"), "unstable program")
        return state["release"], state["state"] == "running"

    def authorize_once(self, ticket, intent):
        return self.p.consume_approval(
            ticket, dict(intent), permission="lingserver.inference.lifecycle"
        )

    def read_release(self, sha):
        files = self.p.read_verified_files(SERVICE, sha)
        require(digest(files) == sha, "pinned files changed")
        return files

    def admitted(self, sha):
        record = self.p.admission(SERVICE, sha)
        return (
            record.get("sha256") == sha
            and record.get("environment") == "ai1"
            and all(
                record.get(x) is True
                for x in (
                    "current",
                    "trusted",
                    "compiled",
                    "functional",
                    "resource",
                    "backup_restored",
                    "x11",
                    "oauth",
                    "pressure",
                    "recovery",
                    "model_verified",
                    "hub_reviewed",
                )
            )
        )

    def resources_ok(self):
        try:
            root = Path("/sys/fs/cgroup")
            cap = int((root / "memory.max").read_text())
            current = int((root / "memory.current").read_text())
            return 0 < current and current + (1120 << 20) < min(
                cap * 0.84, cap - (512 << 20)
            )
        except (ValueError, OSError):
            return False

    def audit(self, event, request):
        return self.p.append_audit("svc.linginference." + event, request)

    def stop(self):
        self.p.stop_and_wait(PROGRAM)

    def start(self):
        self.p.start_and_wait(PROGRAM)

    def healthy(self, sha):
        return self.p.authenticated_probe(PROGRAM, release=sha)

    def switch_verified(self, sha):
        if sha:
            require(
                self.admitted(sha) and digest(self.read_release(sha)) == sha,
                "uncertified",
            )
            self.p.select_readonly_release(PROGRAM, sha)
        else:
            self.p.detach_preserving_backups(PROGRAM)


def attach(mcp, services, platform):
    from managed_services import _validate_spec

    if platform is None:
        raise RuntimeError("managed host required")
    broker = PlatformBroker(platform, services)
    require(broker.fenced(), "platform prerequisites missing")
    manager = Manager(
        services._registry_path(),
        platform.private_state(PROGRAM),
        broker,
        _validate_spec,
    )
    register(mcp, manager)
    return manager
