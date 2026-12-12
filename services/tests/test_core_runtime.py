"""Isolate imports of the flat core service and never use the real state directory."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import time
from contextvars import ContextVar
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

CORE = Path(__file__).resolve().parents[1] / "lingserver-v2"


@pytest.fixture
def core(tmp_path, monkeypatch):
    monkeypatch.setenv("LING_OAUTH_DB", str(tmp_path / "oauth.db"))
    monkeypatch.setenv("LING_WORKSPACE_DB", str(tmp_path / "workspace.db"))
    monkeypatch.setenv("LING_GITHUB_BACKUP_REPO", str(tmp_path / "empty.git"))
    monkeypatch.setenv("LING_MANAGED_SERVICES_CONFIG", str(tmp_path / "services.json"))
    monkeypatch.setenv("LING_OAUTH_ISSUERS_FILE", str(CORE / "oauth-issuers.json"))
    with patch.dict(sys.modules), patch.object(sys, "path", [str(CORE), *sys.path]):
        for item in CORE.glob("*.py"):
            sys.modules.pop(item.stem, None)
        import control
        import managed_services
        import mcp_contract
        import oauth
        import operations
        import shell_ops
        import tools_cloud
        import workspace

        ws = workspace.Workspace(tmp_path / "workspace.db")
        ctrl = control.Control(ws)
        queue = shell_ops.ShellQueue(ctrl)
        services = managed_services.ManagedServices(
            ws, registry_path=tmp_path / "services.json"
        )
        ops = operations.Operations(ws)
        actor = ContextVar("actor", default="alice")
        tools_cloud.require = actor.get

        class Registry:
            def tool(self, **kwargs):
                def keep(fn):
                    setattr(self, fn.__name__, fn)
                    return fn

                return keep

        tools = Registry()
        tools_cloud.register_cloud_tools(tools, ws, ctrl, ops, queue, services)
        yield SimpleNamespace(
            ws=ws,
            ctrl=ctrl,
            queue=queue,
            services=services,
            ops=ops,
            actor=actor,
            tools=tools,
            workspace=workspace,
            control=control,
            shell_ops=shell_ops,
            mcp_contract=mcp_contract,
            oauth=oauth,
            tmp_path=tmp_path,
        )


def test_single_claim_and_recovery(core):
    c = core.ctrl
    job = c.submit("a", "cleanup")
    entered = threading.Event()
    release = threading.Event()

    def block():
        entered.set()
        assert release.wait(3)
        return {"removed": 0}

    c._backups = SimpleNamespace(cleanup_local=block)
    t = threading.Thread(target=c.execute_next)
    t.start()
    try:
        assert entered.wait(1)
        assert c.job("a", job["id"])["state"] == "running"
        assert not c.execute_next()
        with pytest.raises(ValueError):
            c.cancel("a", job["id"])
    finally:
        release.set()
        t.join(3)
    assert c.job("a", job["id"])["state"] == "done"
    with core.workspace.transaction(c.database, write=True) as db:
        db.execute("UPDATE control_jobs SET state='running'")
    c.recover()
    assert c.job("a", job["id"])["state"] == "interrupted"


def test_restore_preserves_simultaneous_edits(core):
    core.ws.create("a", "f", "one")

    def backup(**kwargs):
        core.ws.create("b", "other", "two")
        return {"backup_id": "undo"}

    core.ctrl._backups = SimpleNamespace(
        load_backup=lambda *a, **kw: {
            "backup_id": "original",
            "tier": "local",
            "files": {"f": "zero"},
        },
        create_backup=backup,
    )
    preview = core.ctrl.preview_restore("original")
    with pytest.raises(ValueError, match="changed"):
        core.ctrl.restore("a", "original", preview["workspace_sha256"])
    assert core.ws.all_files() == {"f": "one", "other": "two"}


def test_incremental_snapshot_encoding(core):
    core.ws.create("a", "f", "测试\n")
    core.ws.create("a", "g", "z")
    with core.workspace.transaction(core.ws.database) as db:
        assert core.control.workspace_state(db) == core.control.encoded(
            [["f", 1, "测试\n"], ["g", 1, "z"]]
        )
        with (
            patch.object(core.control, "MAX_SNAPSHOT_BYTES", 6),
            pytest.raises(ValueError),
        ):
            core.control.workspace_state(db)


def test_failed_worker_setup_is_a_job_failure(core, monkeypatch):
    core.ctrl.execute_next()
    job = core.queue.submit_run("a", "true")
    monkeypatch.setattr(core.shell_ops, "landlock_abi", lambda: 6)
    with patch.object(
        core.queue, "_run", side_effect=subprocess.SubprocessError("failed setup")
    ):
        assert core.queue.execute_next(threading.Event())
    assert core.queue.output("a", job["id"])["state"] == "failed"


def test_fail_closed_without_isolation(core):
    import trust_policy

    with (
        patch.object(trust_policy, "landlock_abi", return_value=-1),
        patch.object(trust_policy, "probe_info", return_value={"backend": "none"}),
        patch.object(subprocess, "run") as run,
    ):
        result = core.ops.trust.verify_and_admit_files(
            target_key="demo",
            target_type="workspace",
            files={"demo.py": "print(1)"},
            actor="a",
        )
        assert not result["ok"] and result["stage"] == "isolation"
        run.assert_not_called()


def test_cloud_flow_revision_and_task_ownership(core):
    t = core.tools
    edits = [
        {"action": "create", "path": "a", "content": "initial"},
        {"action": "write", "path": "a", "expected_revision": 99, "content": "wrong"},
        {"action": "create", "path": "b", "content": "skipped"},
    ]
    with patch.object(core.ops, "project_check") as verify:
        flow = t.v2_dev_flow(edits=edits)
        assert flow["ok"] is False and flow["edit"]["completed"] == 2
        assert not verify.called
    assert core.ws.all_files() == {"a": "initial"}
    assert t.v2_files_edit(
        [
            {
                "action": "patch",
                "path": "a",
                "original": "initial",
                "replacement": "终" * 100,
                "expected_revision": 1,
            }
        ]
    )["ok"]
    assert t.v2_files_read(["a"], max_bytes=256)["truncated"]
    read = t.v2_files_read(["a", "missing"])
    assert read["fail_count"] == 1 and read["files"][0]["content"] == "终" * 100
    assert not t.v2_dev_flow(read_paths=["missing"], edits=[edits[-1]])["ok"]
    assert "b" not in core.ws.all_files()
    job = core.ctrl.submit("alice", "workspace_check")["id"]
    other = core.ctrl.submit("bob", "cleanup")["id"]
    assert [r["id"] for r in t.v2_task()["control"]] == [job]
    with pytest.raises(ValueError):
        t.v2_task("cancel", "control", other)
    assert t.v2_task("cancel", "control", job)["state"] == "cancelled"
    assert "services" in t.v2_status(include_services=True)
    with pytest.raises(ValueError):
        t.v2_status(["unknown"])


def test_service_draft_guard_and_status(core):
    d = core.tmp_path
    (d / "app").mkdir()
    (d / "app" / "demo.py").write_text("live")
    (d / "services.json").write_text(
        json.dumps(
            {
                "services": {
                    "demo": {
                        "source_dir": str(d / "app"),
                        "releases_dir": str(d / "releases"),
                        "process_match": ["demo-unique-name"],
                    }
                }
            }
        )
    )
    t = core.tools

    def edit(action, version):
        return t.v2_files_edit(
            [
                {
                    "action": action,
                    "path": "demo.py",
                    "expected_version": version,
                    "content": "draft",
                }
            ],
            scope="service",
            service="demo",
        )

    assert edit("write", 0)["ok"]
    assert not edit("revert", 0)["ok"]
    assert (
        t.v2_files_read(["demo.py"], "service", "demo")["files"][0]["content"]
        == "draft"
    )
    core.services.trust.admit("service:demo", "service", "stale", actor="alice")
    assert t.v2_status(include_services=True)["services"][0]["trust"] == "quarantined"
    assert edit("revert", 1)["ok"]
    assert (d / "app" / "demo.py").read_text() == "live"


@pytest.mark.asyncio
async def test_offloaded_handler_preserves_auth_context(core):
    api = core.mcp_contract.LingMCP("core-test")
    core.actor.set("bob")
    loop_thread = threading.get_ident()

    @api.tool(annotations=core.mcp_contract.READ_ONLY)
    def who(value: int) -> dict[str, object]:
        return {
            "id": core.actor.get(),
            "offloop": threading.get_ident() != loop_thread,
            "value": value,
        }

    _, payload = await api.call_tool("who", {"value": 42})
    assert payload == {"id": "bob", "offloop": True, "value": 42}


@pytest.mark.asyncio
async def test_delegation_and_revocation(core):
    o = core.oauth
    o.initialize()
    hub = o.ISSUER_BY_SLUG["hub"]
    target = o.ISSUER_BY_RESOURCE[o.RESOURCE]
    with core.workspace.transaction(o.DATABASE, write=True) as db:
        token = o.mint(
            db,
            "alice",
            [o.ADMIN_SCOPE],
            "test-family",
            int(time.time()) + 600,
            hub.internal_resource,
            hub.issuer,
        )
    delegated = o._delegate_token(token.access_token, target, 30)
    assert delegated.status_code == 200
    downstream = json.loads(delegated.body)["access_token"]
    provider = o.Provider()
    assert await provider.load_access_token(downstream)
    o.Provider(hub).revoke_client_token("alice", token.access_token)
    assert await provider.load_access_token(downstream) is None
    assert o._delegate_token(token.access_token, target, 30).status_code == 401
