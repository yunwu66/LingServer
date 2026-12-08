"""Exercise OAuth and MCP against disposable databases without external clients."""
import base64
import hashlib
import json
import logging
import os
import re
import secrets
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from starlette.testclient import TestClient

logging.getLogger("httpx").setLevel(logging.WARNING)


def exercise(state_dir: Path):
    import oauth
    import ops
    import server
    from workspace import transaction

    log_dir = state_dir / "logs"
    log_dir.mkdir(parents=True, exist_ok=True)
    (log_dir / "ling-mcp.err.log").write_text(
        "INFO booting ling-mcp\n"
        "WARN Authorization: Bearer super-secret-token-123456\n"
        "INFO access_token=tok_secret_999999 ready\n",
        encoding="utf-8",
    )
    executed_commands: list[list[str]] = []

    def fake_runner(argv: list[str], _timeout: int) -> ops.CommandOutput:
        executed_commands.append(argv)
        if argv[:2] == ["supervisorctl", "status"]:
            requested = set(argv[2:])
            lines = [
                "ling-mcp                         RUNNING   pid 101, uptime 0:10:00",
                "ling-oauth                       RUNNING   pid 102, uptime 0:10:00",
                "ling-caddy                       RUNNING   pid 103, uptime 0:10:00",
                "ling-tunnel                      RUNNING   pid 104, uptime 0:10:00",
            ]
            filtered = [line for line in lines if not requested or line.split()[0] in requested]
            return ops.CommandOutput(0, "\n".join(filtered) + "\n", "")
        if argv[:2] == ["supervisorctl", "restart"]:
            return ops.CommandOutput(0, f"{argv[2]}: stopped\n{argv[2]}: started\n", "")
        if argv[:2] == ["supervisorctl", "reread"]:
            return ops.CommandOutput(0, "No config updates to processes\n", "")
        if argv[:2] == ["supervisorctl", "update"]:
            return ops.CommandOutput(0, "", "")
        return ops.CommandOutput(1, "", f"unexpected command: {argv}")

    ops_manager = ops.OpsManager(
        database=state_dir / "ops.sqlite3",
        log_dir=log_dir,
        runner=fake_runner,
    )

    redirect_uri = "http://" + "127.0.0.1:4173/oauth/callback"
    origin = oauth.ORIGIN
    resource = oauth.RESOURCE
    verifier = secrets.token_urlsafe(45)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    with TestClient(oauth.build_app(), base_url=origin, follow_redirects=False) as auth:
        with TestClient(server.build_app(ops_manager=ops_manager), base_url=origin) as mcp:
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
            assert auth.post("/register", json={**registration, "redirect_uris": [google_callback]}).status_code == 201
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

            def authorize(role):
                authorization = auth.get("/authorize", params={
                    "client_id": client_id, "response_type": "code", "redirect_uri": redirect_uri,
                    "code_challenge": challenge, "code_challenge_method": "S256", "state": "trial-state",
                    "resource": resource, "scope": " ".join(oauth.SCOPES),
                })
                assert authorization.status_code in (302, 303, 307), authorization.text
                pair_url = authorization.headers["location"]
                assert auth.post(pair_url, headers={"Origin": origin}).status_code == 403
                page = auth.get(pair_url)
                req_id = re.search(r"<code>([a-f0-9]{16})</code>", page.text)[1]
                with transaction(oauth.DATABASE, write=True) as db:
                    db.execute("UPDATE pending SET role = ? WHERE id = ?", (role, req_id))
                assert auth.post(pair_url, headers={"Origin": "https://example.invalid"}).status_code == 403
                approval = auth.post(pair_url, headers={"Origin": origin})
                assert approval.status_code == 303, approval.text
                callbacks = parse_qs(urlsplit(approval.headers["location"]).query)
                assert callbacks["state"] == ["trial-state"]
                assert auth.post(pair_url, headers={"Origin": origin}).status_code == 404
                exchange = {"grant_type": "authorization_code", "client_id": client_id,
                            "redirect_uri": redirect_uri, "code_verifier": verifier, "code": callbacks["code"][0]}
                assert auth.post("/token", data={**exchange, "resource": resource + "/other"}).status_code == 400
                assert auth.post("/token", data={**exchange, "code_verifier": secrets.token_urlsafe(45)}).status_code == 400
                tokens = auth.post("/token", data={**exchange, "resource": resource})
                assert tokens.status_code == 200, tokens.text
                assert auth.post("/token", data=exchange).status_code == 400
                return tokens.json()

            observe = authorize("L0")["access_token"]
            developer = authorize("L1")
            access = developer["access_token"]
            operator = authorize("L2")["access_token"]
            admin = authorize("L3")["access_token"]

            listing = rpc("tools/list", token=access).json()["result"]["tools"]
            assert len(listing) == 16
            hints = {item["name"]: item["annotations"] for item in listing}
            assert hints["workspace_create"]["readOnlyHint"] is False
            assert hints["ops_status"]["readOnlyHint"] is True
            assert hints["ops_logs"]["readOnlyHint"] is True
            assert hints["admin_execute"]["destructiveHint"] is True

            # L0 / L1 workspace checks
            assert call("v2_health", {}, observe)["ok"]
            args = {"path": "demo/example.py", "content": "print('ok')"}
            call("workspace_create", args, observe, error=True)
            call("workspace_create", {**args, "path": "../not-allowed"}, access, error=True)
            initial = call("workspace_create", args, access)
            assert initial["revision"] == 1
            call("workspace_write", {**args, "content": "new text", "expected_revision": 0}, access, error=True)
            assert call("workspace_patch", {"path": args["path"], "original": "ok", "replacement": "edited", "expected_revision": 1}, access)["revision"] == 2
            assert call("workspace_rollback", {"path": args["path"], "revision": 1, "expected_revision": 2}, access)["revision"] == 3
            assert call("workspace_read", {"path": args["path"]}, observe)["content"] == args["content"]
            relocated = call("workspace_move", {"path": args["path"], "destination": "demo/renamed.py", "expected_revision": 3}, access)
            assert relocated["revision"] == 1
            call("workspace_read", {"path": args["path"]}, observe, error=True)
            assert call("workspace_read", {"path": "demo/renamed.py"}, observe)["content"] == args["content"]
            assert call("v2_audit", {}, access)

            # L2 controlled ops checks (status + redacted logs + audit)
            call("ops_status", {}, observe, error=True)
            call("ops_status", {}, access, error=True)
            call("ops_logs", {"service": "ling-mcp"}, access, error=True)
            status_all = call("ops_status", {}, operator)
            assert status_all["ok"] and len(status_all["services"]) == 4
            status_one = call("ops_status", {"service": "ling-mcp"}, operator)
            assert [item["service"] for item in status_one["services"]] == ["ling-mcp"]
            call("ops_status", {"service": "nginx"}, operator, error=True)

            logs = call("ops_logs", {"service": "ling-mcp", "stream": "stderr", "lines": 20}, operator)
            assert logs["lines_returned"] == 3
            assert "super-secret-token-123456" not in logs["content"]
            assert "tok_secret_999999" not in logs["content"]
            assert "[REDACTED]" in logs["content"]
            call("ops_logs", {"service": "../etc/passwd", "stream": "stderr"}, operator, error=True)
            call("ops_logs", {"service": "ling-mcp", "stream": "both"}, operator, error=True)

            # L3 per-operation owner-approved management checks
            call("admin_request", {"action": "restart_service", "target": "ling-mcp", "reason": "test"}, operator, error=True)
            call("admin_request", {"action": "shell_exec", "target": "id", "reason": "bad"}, admin, error=True)
            call("admin_request", {"action": "restart_service", "target": "sshd", "reason": "bad"}, admin, error=True)
            call("admin_request", {"action": "restart_service", "target": "ling-mcp", "reason": "   "}, admin, error=True)

            req = call("admin_request", {"action": "restart_service", "target": "ling-mcp", "reason": "restart check"}, admin)
            req_id = req["request_id"]
            assert req["status"] == "pending"
            call("admin_execute", {"request_id": req_id, "approval_token": "not-approved-yet"}, admin, error=True)

            approval = ops_manager.approve_request(req_id)
            assert call("admin_request_status", {"request_id": req_id}, admin)["status"] == "approved"
            call("admin_execute", {"request_id": req_id, "approval_token": "wrong-token"}, admin, error=True)
            executed = call("admin_execute", {"request_id": req_id, "approval_token": approval["approval_token"]}, admin)
            assert executed["status"] == "executed" and executed["result"]["ok"] is True
            assert ["supervisorctl", "restart", "ling-mcp"] in executed_commands
            # One-time approval token cannot be replayed
            call("admin_execute", {"request_id": req_id, "approval_token": approval["approval_token"]}, admin, error=True)

            # Denied L3 request cannot execute
            req2 = call("admin_request", {"action": "reload_caddy", "reason": "reload test"}, admin)
            ops_manager.deny_request(req2["request_id"])
            assert call("admin_request_status", {"request_id": req2["request_id"]}, admin)["status"] == "denied"
            call("admin_execute", {"request_id": req2["request_id"], "approval_token": "any"}, admin, error=True)

            ops_audit = call("ops_audit", {"limit": 50}, operator)
            assert ops_audit["count"] >= 6

            # Refresh & revocation checks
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
            print("PASS: OAuth discovery, callback whitelist, manual approval, PKCE, one-time codes, L0-L3 roles, 16 tools, workspace revisions, L2 ops, L3 per-operation approvals, refresh and revocation.")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as state:
        os.environ["LING_ORIGIN"] = "http://" + "127.0.0.1:8765"
        os.environ["LING_REDIRECTS"] = "http://" + "127.0.0.1:4173/oauth/callback"
        os.environ["LING_GEMINI_DCR"] = "1"
        os.environ["LING_OAUTH_DB"] = str(Path(state) / "oauth.sqlite3")
        os.environ["LING_WORKSPACE_DB"] = str(Path(state) / "workspace.sqlite3")
        os.environ["LING_OPS_DB"] = str(Path(state) / "ops.sqlite3")
        exercise(Path(state))
