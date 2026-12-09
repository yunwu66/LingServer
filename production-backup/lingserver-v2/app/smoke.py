"""Exercise OAuth and MCP against disposable databases without external clients."""
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import threading
import tempfile
from html import unescape
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from starlette.testclient import TestClient

logging.getLogger("httpx").setLevel(logging.WARNING)


def exercise():
    import oauth
    import server
    from control import Control, encoded, hash_bytes
    from shell_ops import ShellQueue
    from workspace import Workspace, transaction

    redirect_uri = "http://127.0.0.1:4173/oauth/callback"
    origin = oauth.ORIGIN
    resource = oauth.RESOURCE
    verifier = secrets.token_urlsafe(45)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    with TestClient(oauth.build_app(), base_url=origin, follow_redirects=False) as auth:
        with TestClient(server.build_app(), base_url=origin) as mcp:
            assert mcp.get("/v2/healthz").json()["ok"]
            discovery = mcp.get("/.well-known/oauth-protected-resource/v2/mcp")
            assert discovery.json()["resource"] == resource, discovery.text
            assert set(discovery.json()["scopes_supported"]) == set(oauth.SCOPES)
            headers = {"Accept": "application/json, text/event-stream"}

            def rpc(method, params=None, token=None):
                request = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
                auth_headers = {"Authorization": f"Bearer {token}"} if token else {}
                return mcp.post("/v2/mcp", json=request, headers={**headers, **auth_headers})

            def call(name, arguments, token, *, error=False):
                response = rpc("tools/call", {"name": name, "arguments": arguments}, token)
                result = response.json()["result"]
                assert result.get("isError", False) == error, result
                structured = result.get("structuredContent")
                if structured is None and not error:
                    blocks = result["content"]
                    if len(blocks) == 1 and blocks[0]["type"] == "text":
                        return json.loads(blocks[0]["text"])
                    return blocks
                if structured is None:
                    return result
                return structured.get("result", structured)

            def check_list(name, arguments, token):
                result = rpc("tools/call", {"name": name, "arguments": arguments}, token).json()["result"]
                items = result["structuredContent"]["result"]
                assert len(result["content"]) == 1
                assert json.loads(result["content"][0]["text"]) == items
                return items

            assert rpc("tools/list").status_code == 401
            assert "registration_endpoint" in auth.get("/.well-known/oauth-authorization-server").json()
            registration = {
                "client_name": "Disposable smoke test",
                "redirect_uris": [redirect_uri],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            }
            assert auth.post("/register", json={**registration, "redirect_uris": ["https://example.invalid/callback"]}).status_code == 400
            google_callback = "https://oauth-redirect.googleusercontent.com/r/disposable-test"
            google_callbacks = [
                f"https://oauth-redirect{suffix}.googleusercontent.com/{kind}/disposable-test"
                for suffix in ("", "-sandbox", "-test") for kind in ("r", "a")
            ]
            google = auth.post("/register", json={**registration, "redirect_uris": google_callbacks})
            assert google.status_code == 201, google.text
            assert auth.post("/register", json={
                **registration, "redirect_uris": ["https://oauth-redirect.googleusercontent.com.example.invalid/r/disposable-test"],
            }).status_code == 400
            assert auth.post("/register", json={
                **registration, "redirect_uris": [google_callback + "?next=https://example.invalid"],
            }).status_code == 400
            client = auth.post("/register", json=registration)
            assert client.status_code == 201, client.text
            client_id = client.json()["client_id"]
            mismatch = auth.get("/authorize", params={
                "client_id": client_id, "response_type": "code", "redirect_uri": google_callback,
                "code_challenge": challenge, "code_challenge_method": "S256", "resource": resource,
            })
            assert mismatch.status_code == 400, mismatch.text

            def authorize(role, requesting_client=client_id, callback=redirect_uri, scopes=oauth.BASE_SCOPES):
                authorization = auth.get("/authorize", params={
                    "client_id": requesting_client, "response_type": "code", "redirect_uri": callback,
                    "code_challenge": challenge, "code_challenge_method": "S256", "state": "trial-state",
                    "resource": resource, "scope": " ".join(scopes),
                })
                assert authorization.status_code in (302, 303, 307), authorization.text
                pair_url = authorization.headers["location"]
                assert auth.post(pair_url, headers={"Origin": origin}).status_code == 403
                page = auth.get(pair_url)
                assert page.headers["referrer-policy"] == "same-origin"
                req_id = re.search(r"<code>([a-f0-9]{16})</code>", page.text)[1]
                with transaction(oauth.DATABASE, write=True) as db:
                    db.execute("UPDATE pending SET role = ? WHERE id = ?", (role, req_id))
                assert auth.post(pair_url, headers={"Origin": "https://example.invalid"}).status_code == 403
                approval = auth.post(pair_url, headers={"Origin": origin})
                if callback == google_callback:
                    assert approval.status_code == 200, approval.text
                    assert approval.headers["referrer-policy"] == "no-referrer"
                    assert "form-action 'self'" in approval.headers["content-security-policy"]
                    location = unescape(re.search(r'<a href="([^"]+)">Return to Gemini</a>', approval.text)[1])
                else:
                    assert approval.status_code == 303, approval.text
                    location = approval.headers["location"]
                assert location.split("?", 1)[0] == callback
                callbacks = parse_qs(urlsplit(location).query)
                assert callbacks["state"] == ["trial-state"]
                assert auth.post(pair_url, headers={"Origin": origin}).status_code == 404
                exchange = {"grant_type": "authorization_code", "client_id": requesting_client,
                            "redirect_uri": callback, "code_verifier": verifier, "code": callbacks["code"][0]}
                assert auth.post("/token", data={**exchange, "resource": resource + "/other"}).status_code == 400
                assert auth.post("/token", data={**exchange, "code_verifier": secrets.token_urlsafe(45)}).status_code == 400
                tokens = auth.post("/token", data={**exchange, "resource": resource})
                assert tokens.status_code == 200, tokens.text
                assert auth.post("/token", data=exchange).status_code == 400
                return tokens.json()

            observe = authorize("L0")["access_token"]
            developer = authorize("L1")
            google_observe = authorize("L0", google.json()["client_id"], google_callback)["access_token"]
            access = developer["access_token"]
            listing = rpc("tools/list", token=access).json()["result"]["tools"]
            assert len(listing) == 60, len(listing)
            by_name_all = {t["name"]: t for t in listing}
            for svc_t in ("svc_write", "svc_patch", "svc_deploy", "svc_rollback", "svc_restart", "svc_limits_set"):
                ann = by_name_all[svc_t].get("annotations") or {}
                assert ann.get("readOnlyHint") is False and ann.get("destructiveHint") is False, (svc_t, ann)
            tool_names = {item["name"] for item in listing}
            assert "shell_run" in tool_names and "shell_artifact" in tool_names
            assert {item["name"]: item["annotations"]["readOnlyHint"] for item in listing}["workspace_create"] is False
            assert {item["name"]: item["annotations"]["openWorldHint"] for item in listing}["shell_run"] is True
            assert call("v2_health", {}, observe)["ok"]
            assert call("v2_health", {}, google_observe)["ok"]
            assert check_list("workspace_list", {}, observe) == []
            args = {"path": "demo/example.py", "content": "print('ok')"}
            call("workspace_create", args, observe, error=True)
            call("workspace_create", {**args, "path": "../not-allowed"}, access, error=True)
            initial = call("workspace_create", args, access)
            assert initial["revision"] == 1
            call("workspace_write", {**args, "content": "new text", "expected_revision": 0}, access, error=True)
            assert call("workspace_patch", {"path": args["path"], "original": "ok", "replacement": "edited", "expected_revision": 1}, access)["revision"] == 2
            assert call("workspace_rollback", {"path": args["path"], "revision": 1, "expected_revision": 2}, access)["revision"] == 3
            assert check_list("workspace_versions", {"path": args["path"]}, observe) == [3, 2, 1]
            assert call("workspace_read", {"path": args["path"]}, observe)["content"] == args["content"]
            relocated = call("workspace_move", {"path": args["path"], "destination": "demo/renamed.py", "expected_revision": 3}, access)
            assert relocated["revision"] == 1
            call("workspace_read", {"path": args["path"]}, observe, error=True)
            assert call("workspace_read", {"path": "demo/renamed.py"}, observe)["content"] == args["content"]
            assert call("v2_audit", {}, access)
            assert len(check_list("v2_audit", {}, access)) > 1
            ops = authorize("L2", scopes=oauth.SCOPES)["access_token"]
            control = authorize("L3", scopes=oauth.SCOPES)["access_token"]
            limited_control = authorize("L3", scopes=oauth.BASE_SCOPES)["access_token"]
            call("v2_executor_status", {}, access, error=True)
            call("v2_executor_status", {}, limited_control, error=True)
            call("v2_audit_export", {}, ops, error=True)
            call("v2_job_submit", {"operation": "shell.exec"}, ops, error=True)
            job = call("v2_job_submit", {"operation": "snapshot_create"}, ops)
            assert call("v2_job_status", {"job_id": job["id"]}, ops)["state"] == "queued"
            executor = Control(Workspace(Path(os.environ["LING_WORKSPACE_DB"])))
            assert executor.execute_next()
            assert call("v2_executor_status", {}, ops)["executor_online"]
            snapshot = call("v2_job_status", {"job_id": job["id"]}, ops)["result"]["snapshot_id"]
            call("workspace_write", {"path": "demo/renamed.py", "content": "changed", "expected_revision": 1}, access)
            call("workspace_create", {"path": "only-after.txt", "content": "keep in undo"}, access)
            preview = call("v2_snapshot_preview", {"snapshot_id": snapshot}, ops)
            restore = {"snapshot_id": snapshot, "workspace_sha256": preview["workspace_sha256"]}
            call("v2_snapshot_restore", restore, ops, error=True)
            call("v2_snapshot_restore", {**restore, "workspace_sha256": "0" * 64}, control, error=True)
            restored = call("v2_snapshot_restore", restore, control)
            assert call("workspace_read", {"path": "demo/renamed.py"}, observe)["revision"] == 3
            call("workspace_read", {"path": "only-after.txt"}, observe, error=True)
            assert restored["undo_snapshot_id"] != snapshot
            assert len(check_list("v2_snapshot_list", {}, ops)) == 2
            assert call("v2_snapshot_preview", {"snapshot_id": restored["undo_snapshot_id"]}, ops)["write"] == 2
            cancelled = call("v2_job_submit", {"operation": "workspace_check"}, ops)
            assert call("v2_job_cancel", {"job_id": cancelled["id"]}, ops)["state"] == "cancelled"
            assert not executor.execute_next()
            events = call("v2_audit_export", {}, control)["events"]
            previous = "0" * 64
            for event in events:
                body = [event[key] for key in ("id", "time", "actor", "action", "reference", "previous_sha256")]
                assert event["previous_sha256"] == previous
                assert event["sha256"] == hash_bytes(encoded(body))
                previous = event["sha256"]
            call("v2_release_status", {}, ops, error=True)
            call("v2_backup_create", {}, ops, error=True)
            call("v2_job_submit", {"operation": "executor_restart"}, ops, error=True)
            manifest = {"path": "release.json", "content": '{"tools":{"ext_list":"workspace_list","ext_health":"v2_health"}}'}
            call("workspace_create", manifest, access)
            assert call("v2_project_check", {}, control)["ok"]
            build_request = {"path": "release.json", "expected_revision": 1}
            release = call("v2_release_build", build_request, control)
            deploy = {"release_id": release["release_id"], "sha256": release["sha256"], "expected_generation": 0}
            call("v2_release_deploy", {**deploy, "sha256": "0" * 64}, control, error=True)
            assert call("v2_release_deploy", deploy, control)["current"] == release["release_id"]
            assert call("v2_extension_call", {"alias": "ext_list"}, control)
            assert call("v2_extension_call", {"alias": "ext_health"}, control)["ok"]
            call("v2_extension_call", {"alias": "ext_list"}, ops, error=True)
            call("v2_release_rollback", {"expected_generation": 0}, control, error=True)
            assert call("v2_release_rollback", {"expected_generation": 1}, control)["current"] is None
            call("v2_extension_call", {"alias": "ext_list"}, control, error=True)
            backup = call("v2_backup_create", {}, control)
            assert call("v2_backup_verify", {"backup_id": backup["id"]}, control)["ok"]
            assert call("v2_backup_list", {}, control)["backups"][0]["id"] == backup["id"]
            prepared = call("v2_backup_prepare_restore", {"backup_id": backup["id"]}, control)
            assert call("v2_snapshot_preview", {"snapshot_id": prepared["snapshot_id"]}, control)["write"] == 0
            restart = call("v2_executor_restart", {}, control)
            assert executor.execute_next() == "restart"
            assert call("v2_job_status", {"job_id": restart["id"]}, control)["result"]["restart_requested"]
            shell = ShellQueue(executor)
            assert call("v2_service_status", {}, ops)["services"]["ling-executor"] == "online"
            call("shell_submit", {"command": "pwd"}, observe, error=True)
            call("shell_exec", {"command": "pwd"}, access, error=True)
            call("shell_submit", {"command": "pwd"}, limited_control, error=True)
            call("shell_submit", {"command": "pwd; ls"}, ops, error=True)
            call("shell_submit", {"command": "ls -la", "directory": "../outside"}, ops, error=True)
            call("shell_submit", {"command": "project.test"}, ops, error=True)
            call("v2_shell_policy", {}, ops, error=True)
            call("v2_shell_policy_set", {"sandbox_enabled": True, "max_seconds": 5, "expected_generation": 0},
                 control, error=True)
            policy = call("v2_shell_policy", {}, control)
            assert not policy["sandbox_enabled"]
            update = {"sandbox_enabled": False, "max_seconds": 30, "expected_generation": policy["generation"]}
            assert call("v2_shell_policy_set", update, control)["max_seconds"] == 30
            call("v2_shell_policy_set", update, control, error=True)

            shell_id = call("shell_submit", {"command": "ls -la", "directory": "demo"}, ops)["id"]
            call("shell_status", {"job_id": shell_id}, google_observe, error=True)
            google_ops = authorize("L2", google.json()["client_id"], google_callback, oauth.SCOPES)["access_token"]
            for name in ("shell_status", "shell_output", "shell_cancel"):
                hidden = call(name, {"job_id": shell_id}, google_ops, error=True)
                assert "Shell job not found" in hidden["content"][0]["text"]
            assert check_list("v2_process_list", {}, google_ops) == []
            assert check_list("v2_process_list", {}, ops)[0]["id"] == shell_id

            abandoned = call("shell_submit", {"command": "pwd"}, ops)["id"]
            assert call("shell_cancel", {"job_id": abandoned}, ops)["state"] == "cancelled"
            stopped = threading.Event()
            assert shell.execute_next(stopped)
            assert call("shell_status", {"job_id": shell_id}, ops)["state"] == "done"
            output = call("shell_output", {"job_id": shell_id}, ops)
            assert "renamed.py" in output["output"]
            assert call("shell_output", {"job_id": shell_id, "offset": output["next_offset"]}, ops)["output"] == ""

            running_id = call("shell_submit", {"command": "pwd"}, ops)["id"]
            running = shell._claim()
            assert running["id"] == running_id
            assert call("shell_cancel", {"job_id": running_id}, ops)["state"] == "cancelling"
            shell._finish(running, "done", 0, "", False)
            assert call("shell_status", {"job_id": running_id}, ops)["state"] == "cancelled"

            worker = threading.Thread(target=shell.work, args=(stopped,))
            worker.start()
            try:
                assert call("shell_exec", {"command": "pwd"}, ops)["output"].strip() == "/workspace/development"
                if os.geteuid() != 0:
                    for command in ("df -h", "free -m"):
                        result = call("shell_exec", {"command": command}, ops)
                        assert result["state"] == "done" and result["output"], result
            finally:
                stopped.set()
                worker.join()
            # Managed business service L3 dev/ops regression (generic registry + auto-rollback)
            import sys
            import trusted_project
            orig_authorized = trusted_project.authorized
            orig_svc_cfg = os.environ.get("LING_MANAGED_SERVICES_CONFIG")
            try:
                with tempfile.TemporaryDirectory(prefix="svc-smoke-") as svc_tmp:
                    svc_root = Path(svc_tmp)
                    src_dir = svc_root / "app"
                    rel_dir = svc_root / "releases"
                    log_dir = svc_root / "log"
                    src_dir.mkdir()
                    log_dir.mkdir()
                    (src_dir / "mod.py").write_text("VALUE = 1\n", encoding="utf-8")
                    (src_dir / "test_mod.py").write_text("import mod; assert mod.VALUE >= 1; print('MOD_OK')\n", encoding="utf-8")
                    (log_dir / "err.log").write_text("INFO ok\nAuthorization: Bearer supersecret123456\n", encoding="utf-8")
                    reg_file = svc_root / "managed-services.json"
                    reg_data = {
                        "services": {
                            "demo": {
                                "display_name": "Demo Service",
                                "supervisor_name": "ling-demo",
                                "source_dir": str(src_dir),
                                "releases_dir": str(rel_dir),
                                "python_bin": sys.executable,
                                "allowed_extensions": [".py", ".json"],
                                "health_url": "",
                                "process_match": ["demo_service_dummy"],
                                "log_files": {"stderr": str(log_dir / "err.log")},
                                "test_cmd": [sys.executable, "-B", "{stage_dir}/test_mod.py"],
                                "test_env": {"PYTHONPATH": "{stage_dir}"},
                                "skip_restart_in_test": True,
                                "runtime_limits_file": str(rel_dir / "runtime_limits.json"),
                                "runtime_limits_schema": {
                                    "api_concurrency": {"type": "int", "default": 4, "min": 1, "max": 32},
                                    "cache_max_mb": {"type": "int", "default": 500, "min": 64, "max": 4096},
                                },
                            }
                        }
                    }
                    reg_file.write_text(json.dumps(reg_data), encoding="utf-8")
                    os.environ["LING_MANAGED_SERVICES_CONFIG"] = str(reg_file)

                    # Untrusted L3 client must be denied svc_list
                    call("svc_list", {}, control, error=True)

                    # Allowlist this L3 client temporarily (mimicking ai1/ge1)
                    trusted_project.authorized = lambda a: a == client_id

                    # Also check non-L3 cannot access svc_list
                    call("svc_list", {}, ops, error=True)

                    listed_svc = call("svc_list", {}, control)
                    assert listed_svc["ok"] is True and listed_svc["count"] == 1
                    assert call("svc_files", {"service": "demo"}, control)["count"] == 2
                    rd = call("svc_read", {"service": "demo", "path": "mod.py"}, control)
                    assert rd["version"] == 0 and "VALUE = 1" in rd["content"]

                    # Patch, versions, create, import, revert, test, build, deploy, rollback
                    p1 = call("svc_patch", {"service": "demo", "path": "mod.py", "old_text": "VALUE = 1", "new_text": "VALUE = 2", "expected_version": 0}, control)
                    assert p1["version"] == 1
                    vers = call("svc_versions", {"service": "demo", "path": "mod.py"}, control)
                    assert len(vers["versions"]) >= 2
                    cr = call("svc_create", {"service": "demo", "path": "helper.py", "content": "X = 9\n"}, control)
                    assert cr["version"] == 1
                    call("svc_revert", {"service": "demo", "path": "helper.py", "version": 0}, control)

                    # Broken syntax rejected at test/build
                    call("svc_patch", {"service": "demo", "path": "mod.py", "old_text": "VALUE = 2", "new_text": "VALUE = (", "expected_version": 1}, control)
                    assert call("svc_test", {"service": "demo"}, control)["ok"] is False
                    assert call("svc_build", {"service": "demo"}, control)["ok"] is False

                    # Revert to good v1, build, deploy
                    call("svc_revert", {"service": "demo", "path": "mod.py", "version": 1}, control)
                    bld = call("svc_build", {"service": "demo", "note": "v2"}, control)
                    assert bld["ok"] is True, bld
                    dep = call("svc_deploy", {"service": "demo", "release_id": bld["release_id"], "sha256": bld["sha256"], "expected_generation": 0}, control)
                    assert dep["ok"] is True and dep["generation"] == 1, dep
                    assert "VALUE = 2" in (src_dir / "mod.py").read_text(encoding="utf-8")

                    # Logs redact bearer secret
                    lg = call("svc_logs", {"service": "demo", "stream": "stderr", "lines": 20}, control)
                    assert "supersecret123456" not in lg["content"] and "[REDACTED]" in lg["content"]

                    # Auto-rollback when post-deploy health check fails (point health_url at closed loopback port)
                    reg_data["services"]["demo"]["health_url"] = "http://127.0.0.1:19999/nope"
                    reg_data["services"]["demo"]["health_timeout_sec"] = 1
                    reg_file.write_text(json.dumps(reg_data), encoding="utf-8")
                    call("svc_patch", {"service": "demo", "path": "mod.py", "old_text": "VALUE = 2", "new_text": "VALUE = 3", "expected_version": 0}, control)
                    bld3 = call("svc_build", {"service": "demo", "note": "v3-fail-health"}, control)
                    assert bld3["ok"] is True
                    dep_fail = call("svc_deploy", {"service": "demo", "release_id": bld3["release_id"], "sha256": bld3["sha256"], "expected_generation": 1}, control)
                    assert dep_fail["ok"] is False and dep_fail["rolled_back"] is True, dep_fail
                    assert "VALUE = 2" in (src_dir / "mod.py").read_text(encoding="utf-8")

                    # Explicit rollback to baseline (restore empty health_url for test)
                    reg_data["services"]["demo"]["health_url"] = ""
                    reg_file.write_text(json.dumps(reg_data), encoding="utf-8")
                    rb = call("svc_rollback", {"service": "demo", "expected_generation": 1}, control)
                    assert rb["ok"] is True and rb["generation"] == 2, rb
                    assert "VALUE = 1" in (src_dir / "mod.py").read_text(encoding="utf-8")
                    assert len(call("svc_releases", {"service": "demo"}, control)["backups"]) >= 2

                    # Dynamic resource limits get/set + immutable/secret key rejection
                    lim0 = call("svc_limits_get", {"service": "demo"}, control)
                    assert lim0["ok"] is True and lim0["runtime_limits"]["api_concurrency"] == 4
                    lim1 = call("svc_limits_set", {"service": "demo", "ops_limits": {"max_file_bytes": 524288}, "runtime_limits": {"api_concurrency": 12, "cache_max_mb": 1536}}, control)
                    assert lim1["ops_limits"]["max_file_bytes"] == 524288 and lim1["runtime_limits"]["api_concurrency"] == 12
                    call("svc_limits_set", {"service": "demo", "runtime_limits": {"owner_uid": 123}}, control, error=True)
                    call("svc_limits_set", {"service": "demo", "ops_limits": {"source_dir": "/etc"}}, control, error=True)
            finally:
                trusted_project.authorized = orig_authorized
                if orig_svc_cfg is None:
                    os.environ.pop("LING_MANAGED_SERVICES_CONFIG", None)
                else:
                    os.environ["LING_MANAGED_SERVICES_CONFIG"] = orig_svc_cfg

            assert any(event["action"] == "shell.cancelled"
                       for event in call("v2_audit_export", {}, control)["events"])
            refresh = {"grant_type": "refresh_token", "client_id": client_id, "refresh_token": developer["refresh_token"]}
            renewed = auth.post("/token", data=refresh)
            assert renewed.status_code == 200, renewed.text
            assert auth.post("/token", data=refresh).status_code == 400
            assert rpc("tools/list", token=access).status_code == 401
            new_access = renewed.json()["access_token"]
            assert rpc("tools/list", token=new_access).status_code == 200
            revocation = auth.post("/revoke", data={"client_id": client_id, "token": new_access, "token_type_hint": "access_token"})
            assert revocation.status_code == 200, (revocation.status_code, revocation.text)
            assert rpc("tools/list", token=new_access).status_code == 401
            print("PASS: 60 MCP tools, OAuth L0-L3, workspace, release, backup, executor, Shell, shell_run, managed svc_* limits & auto-rollback.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as state:
        os.environ["LING_ORIGIN"] = "http://127.0.0.1:8765"
        os.environ["LING_REDIRECTS"] = "http://127.0.0.1:4173/oauth/callback"
        os.environ["LING_GEMINI_DCR"] = "1"
        os.environ["LING_OAUTH_DB"] = str(Path(state) / "oauth.sqlite3")
        os.environ["LING_WORKSPACE_DB"] = str(Path(state) / "workspace.sqlite3")
        exercise()
