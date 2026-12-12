"""End-to-end Phase 1 verification test suite (runs on disposable temp DBs & temp Git repo)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
import threading
from html import unescape
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from starlette.testclient import TestClient


def run_all():
    with tempfile.TemporaryDirectory(prefix="phase1-smoke-") as tmp:
        root = Path(tmp)
        os.environ["LING_OAUTH_DB"] = str(root / "oauth.sqlite3")
        os.environ["LING_WORKSPACE_DB"] = str(root / "workspace.sqlite3")
        os.environ["LING_ORIGIN"] = "https://t-eqf4pcxs.go.altare.global"
        os.environ["LING_REDIRECTS"] = "http://127.0.0.1:4173/oauth/callback"
        os.environ["LING_GEMINI_DCR"] = "1"
        os.environ["LING_OAUTH_ISSUERS_FILE"] = str(Path(__file__).resolve().with_name("oauth-issuers.json"))

        # Disposable local git repo with bare origin to test large GitHub backup + rollback
        bare_origin = root / "origin.git"
        git_repo = root / "github-backup-repo"
        subprocess.run(["git", "init", "--bare", str(bare_origin)], check=True, capture_output=True)
        subprocess.run(["git", "clone", str(bare_origin), str(git_repo)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(git_repo), "config", "user.name", "smoke"], check=True)
        subprocess.run(["git", "-C", str(git_repo), "config", "user.email", "smoke@local"], check=True)
        (git_repo / "README.md").write_text("init\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(git_repo), "add", "README.md"], check=True)
        subprocess.run(["git", "-C", str(git_repo), "commit", "-m", "init"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(git_repo), "push", "-u", "origin", "HEAD"], check=True, capture_output=True)
        os.environ["LING_GITHUB_BACKUP_REPO"] = str(git_repo)

        import oauth
        import server
        from backup_manager import BackupManager
        from control import Control
        from managed_services import ManagedServices
        from shell_ops import ShellQueue
        from shell_sandbox import probe_info
        from trust_policy import TrustPolicy, fingerprint_workspace_dir, is_credential_path
        from workspace import Workspace, transaction

        origin = oauth.ORIGIN
        resource = oauth.RESOURCE
        redirect_uri = "http://127.0.0.1:4173/oauth/callback"
        verifier = secrets.token_urlsafe(45)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")

        with TestClient(oauth.build_app(), base_url=origin, follow_redirects=False) as auth:
            with TestClient(server.build_app(), base_url=origin) as mcp:
                assert mcp.get("/v2/healthz").json()["ok"]
                headers = {"Accept": "application/json, text/event-stream"}

                def rpc(method, params=None, token=None):
                    req = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
                    ah = {"Authorization": f"Bearer {token}"} if token else {}
                    return mcp.post("/v2/mcp", json=req, headers={**headers, **ah})

                def call(name, arguments, token, *, error=False):
                    resp = rpc("tools/call", {"name": name, "arguments": arguments}, token)
                    assert resp.status_code == 200, (resp.status_code, resp.text)
                    res = resp.json()["result"]
                    assert res.get("isError", False) == error, (name, res)
                    sc = res.get("structuredContent")
                    if sc is None and not error:
                        blocks = res["content"]
                        if len(blocks) == 1 and blocks[0]["type"] == "text":
                            return json.loads(blocks[0]["text"])
                        return blocks
                    if sc is None:
                        return res
                    return sc.get("result", sc)

                # 1. Strict OAuth auth & owner pairing
                assert rpc("tools/list").status_code == 401
                reg = {
                    "client_name": "Phase1 Admin Client",
                    "redirect_uris": [redirect_uri],
                    "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                }
                assert auth.post("/register", json={**reg, "redirect_uris": ["https://evil.invalid/cb"]}).status_code == 400
                c_resp = auth.post("/register", json=reg)
                assert c_resp.status_code == 201, c_resp.text
                cid = c_resp.json()["client_id"]

                # Unapproved client goes to /pair/
                az = auth.get("/authorize", params={
                    "client_id": cid, "response_type": "code", "redirect_uri": redirect_uri,
                    "code_challenge": challenge, "code_challenge_method": "S256", "state": "s1",
                    "resource": resource, "scope": "ling:observe",  # legacy scope accepted smoothly
                })
                assert az.status_code in (302, 303, 307)
                pair_url = az.headers["location"]
                assert "/pair/" in pair_url
                page = auth.get(pair_url)
                req_id = re.search(r"<code>([a-f0-9]{16})</code>", page.text)[1]
                # Cannot proceed before owner approves
                assert auth.post(pair_url, headers={"Origin": origin}).status_code == 403
                with transaction(oauth.DATABASE, write=True) as db:
                    db.execute("UPDATE pending SET role = 'ADMIN' WHERE id = ?", (req_id,))
                approved = auth.post(pair_url, headers={"Origin": origin})
                assert approved.status_code == 303
                code = parse_qs(urlsplit(approved.headers["location"]).query)["code"][0]
                tok_resp = auth.post("/token", data={
                    "grant_type": "authorization_code", "client_id": cid,
                    "redirect_uri": redirect_uri, "code_verifier": verifier,
                    "code": code, "resource": resource,
                })
                assert tok_resp.status_code == 200, tok_resp.text
                tok_data = tok_resp.json()
                access = tok_data["access_token"]
                refresh = tok_data["refresh_token"]
                assert tok_data["scope"] == "ling:admin"

                # Legacy token compatibility check: inject an old-style token with only ["ling:observe"]
                legacy_tok = secrets.token_urlsafe(32)
                with transaction(oauth.DATABASE, write=True) as db:
                    oauth.store(
                        db, "access", legacy_tok, cid, int(__import__("time").time()) + 600,
                        {"scopes": ["ling:observe"], "resource": resource}, family="legfam", issuer_db="",
                    )
                assert call("v2_health", {}, legacy_tok)["ok"]
                # Legacy token now gets unified admin access (no L1-L3 denial!)
                assert call("v2_shell_policy", {}, legacy_tok)["max_seconds"] >= 5

                # Refresh token works with legacy scope request
                ref_resp = auth.post("/token", data={
                    "grant_type": "refresh_token", "client_id": cid,
                    "refresh_token": refresh, "resource": resource, "scope": "ling:observe",
                })
                assert ref_resp.status_code == 200, ref_resp.text
                access = ref_resp.json()["access_token"]

                # 2. Workspace + lightweight local backup (no independent history table)
                ws = Workspace(Path(os.environ["LING_WORKSPACE_DB"]))
                assert call("workspace_create", {"path": "demo/app.py", "content": "print('v1')\n"}, access)["revision"] == 1
                assert call("workspace_write", {"path": "demo/app.py", "content": "print('v2')\n", "expected_revision": 1}, access)["revision"] == 2
                vers = call("workspace_versions", {"path": "demo/app.py"}, access)
                assert len(vers) == 1 and vers[0]["tier"] == "local"
                rb = call("workspace_rollback", {"path": "demo/app.py", "revision": 1, "expected_revision": 2}, access)
                assert rb["revision"] == 3
                assert call("workspace_read", {"path": "demo/app.py"}, access)["content"] == "print('v1')\n"

                # 3. Trust Policy: unknown -> quarantined -> verify_and_admit -> trusted -> external drift -> quarantined
                trust = TrustPolicy(ws.database)
                sha1, _ = fingerprint_workspace_dir(ws.database, "demo")
                ev1 = trust.evaluate("workspace:demo", sha1)
                assert ev1["status"] == "quarantined" and ev1["requires_isolation"] is True

                chk = call("v2_project_check", {"directory": "demo", "admit": True}, access)
                assert chk["ok"] and chk["status"] == "trusted", chk
                ev2 = trust.evaluate("workspace:demo", sha1)
                assert ev2["status"] == "trusted" and ev2["requires_isolation"] is False

                # Simulate unverified external modification -> auto-demote to quarantined
                call("workspace_write", {"path": "demo/app.py", "content": "print('drifted')\n", "expected_revision": 3}, access)
                sha2, _ = fingerprint_workspace_dir(ws.database, "demo")
                ev3 = trust.evaluate("workspace:demo", sha2)
                assert ev3["status"] == "quarantined" and ev3["reason"] == "external_modification_detected", ev3

                # Secret leak blocks admission
                fake_tok = "ghp_" + "1234567890abcdefghij1234567890"
                secret_check = trust.verify_and_admit_files(
                    target_key="workspace:leaky",
                    target_type="workspace",
                    files={"leak.py": f"TOKEN = '{fake_tok}'\n"},
                    actor=cid,
                )
                assert not secret_check["ok"] and secret_check["stage"] == "secret_scan"

                # 4. Tiered BackupManager: small->local, large->GitHub, secret blocker, rollback
                bm = BackupManager(ws.database, git_repo=git_repo)
                small_bk = bm.create_backup(actor=cid, target="unit_small", files={"a.py": "x = 1\n"}, note="small")
                assert small_bk["ok"] and small_bk["tier"] == "local" and not small_bk["deduplicated"]
                small_dup = bm.create_backup(actor=cid, target="unit_small", files={"a.py": "x = 1\n"}, note="dup")
                assert small_dup["deduplicated"] is True

                large_files = {f"mod_{i}.py": f"VAL = {i}\n" for i in range(5)}
                large_bk = bm.create_backup(actor=cid, target="unit_large", files=large_files, note="large")
                assert large_bk["ok"] and large_bk["tier"] == "github" and large_bk["pushed"], large_bk
                loaded_large = bm.load_backup(large_bk["backup_id"])
                assert loaded_large["files"] == large_files

                # Secret blocker stops .env / oauth.sqlite3 from entering GitHub
                blocked_gh = bm._backup_github(actor=cid, target="bad", files={".env": "API_KEY=secret123456\n"})
                assert not blocked_gh["ok"] and blocked_gh["blocked"]

                # 5. Shell command whitelist removed + real kernel isolation verified
                ctrl = Control(ws, backups=bm)
                sq = ShellQueue(ctrl, trust=trust)
                stop = threading.Event()
                # Run one heartbeat & execute arbitrary command (previously rejected by 5-command DIAGNOSTICS whitelist!)
                ctrl.execute_next()
                probe = probe_info()
                with transaction(ws.database, write=True) as db:
                    db.execute(
                        "INSERT INTO shell_worker(id, sandbox_ready, heartbeat, sandbox_info) VALUES (1, ?, ?, ?) "
                        "ON CONFLICT(id) DO UPDATE SET sandbox_ready=excluded.sandbox_ready, heartbeat=excluded.heartbeat, sandbox_info=excluded.sandbox_info",
                        (int(bool(probe["ready"])), int(__import__("time").time()), json.dumps(probe)),
                    )
                if os.geteuid() != 0:
                    job = call("shell_submit", {"command": "echo ARBITRARY_CMD_OK; uname -s"}, access)
                    assert sq.execute_next(stop)
                    out = call("shell_output", {"job_id": job["id"]}, access)
                    assert out["state"] == "done" and "ARBITRARY_CMD_OK" in out["output"], out
                    # Verify real Landlock write isolation blocks writing outside staging dir
                    esc = call("shell_submit", {"command": "touch /opt/lingserver-v2/app/.should_fail"}, access)
                    assert sq.execute_next(stop)
                    esc_out = call("shell_output", {"job_id": esc["id"]}, access)
                    assert esc_out["state"] == "failed" and esc_out["exit_code"] != 0, esc_out

                # 6. ManagedServices: extension whitelist removed, credential files protected, auto-rollback preserved
                svc_dir = root / "dummy_svc" / "app"
                svc_rel = root / "dummy_svc" / "releases"
                svc_dir.mkdir(parents=True)
                (svc_dir / "main.py").write_text("VALUE = 1\n", encoding="utf-8")
                reg_file = root / "managed-services.json"
                reg_file.write_text(json.dumps({
                    "services": {
                        "dummy": {
                            "display_name": "Dummy",
                            "supervisor_name": "ling-dummy",
                            "source_dir": str(svc_dir),
                            "releases_dir": str(svc_rel),
                            "python_bin": "/usr/bin/python3" if probe["backend"] == "bwrap" else sys.executable,
                            "process_match": ["dummy_svc"],
                            "skip_restart_in_test": True,
                            "health_url": "",
                        }
                    }
                }), encoding="utf-8")
                ms = ManagedServices(ws, registry_path=reg_file, backups=bm, trust=trust)
                # Previously blocked extension (.sh / .yaml) now succeeds!
                assert ms.create_file(cid, "dummy", "deploy_helper.sh", "#!/bin/sh\necho hi\n")["ok"]
                assert ms.create_file(cid, "dummy", "settings.yaml", "enabled: true\n")["ok"]
                # Credential files remain strictly blocked!
                for bad_name in (".env", "oauth.sqlite3", "bili_credential.json", "priv.key"):
                    try:
                        ms.create_file(cid, "dummy", bad_name, "secret=1")
                        raise AssertionError(f"Expected credential file to be blocked: {bad_name}")
                    except ValueError:
                        pass
                assert is_credential_path("/opt/lingserver-v2/state/oauth.sqlite3")
                dep = ms.deploy_release(cid, "dummy", note="phase1 smoke deploy")
                assert dep["ok"] and dep["deployed"] and (svc_dir / "deploy_helper.sh").is_file()
                rb_svc = ms.rollback_release(cid, "dummy")
                assert rb_svc["ok"] and not (svc_dir / "deploy_helper.sh").exists()

                # 7. Revoked client immediately blocked (401)
                with transaction(oauth.DATABASE, write=True) as db:
                    db.execute("UPDATE client_approvals SET status = 'revoked' WHERE client_id = ?", (cid,))
                assert rpc("tools/list", token=access).status_code == 401

        print("PHASE1_SMOKE_ALL_PASSED")


if __name__ == "__main__":
    run_all()
