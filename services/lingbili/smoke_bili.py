"""LingBili v2 smoke test for unified OAuth admin auth, resource isolation, SSRF guard, and watch state."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from starlette.testclient import TestClient


def run_smoke(live: bool = False):
    with tempfile.TemporaryDirectory(prefix="lingbili-smoke-") as tmp:
        root = Path(tmp)
        os.environ["LING_OAUTH_DB"] = str(root / "oauth.sqlite3")
        os.environ["LING_ORIGIN"] = "https://t-eqf4pcxs.go.altare.global"
        os.environ["LING_REDIRECTS"] = "http://127.0.0.1:4173/oauth/callback"
        os.environ["LING_GEMINI_DCR"] = "1"
        os.environ["LING_BILI_STATE_DIR"] = str(root / "state")
        os.environ["LING_BILI_CACHE_DIR"] = str(root / "cache")
        os.environ["LING_BILI_DB"] = str(root / "state" / "lingbili.sqlite3")
        os.environ["LING_BILI_ENV"] = str(root / "state" / "lingbili.env")
        cred_src = os.environ.get("LING_BILI_SMOKE_CRED_FILE", "")
        os.environ["LING_BILI_CRED_FILE"] = cred_src if (live and cred_src and Path(cred_src).is_file()) else str(root / "state" / "cred.json")

        oauth_dir = os.environ.get("LING_OAUTH_APP_DIR", "/opt/lingserver-v2/app")
        if oauth_dir not in sys.path:
            sys.path.insert(0, oauth_dir)

        import oauth
        import lingbili_server
        from workspace import transaction

        origin = oauth.ORIGIN
        bili_res = oauth.BILI_RESOURCE
        ling_res = oauth.RESOURCE
        redirect_uri = "http://127.0.0.1:4173/oauth/callback"
        verifier = secrets.token_urlsafe(45)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")

        with TestClient(oauth.build_app(), base_url=origin, follow_redirects=False) as auth:
            with TestClient(lingbili_server.build_app(), base_url=origin) as bili_mcp:
                assert bili_mcp.get("/bili/healthz").json()["ok"]
                disc = bili_mcp.get("/.well-known/oauth-protected-resource/bili/mcp")
                assert disc.status_code == 200 and disc.json()["resource"] == bili_res
                assert disc.json()["scopes_supported"] == [oauth.ADMIN_SCOPE]

                headers = {"Accept": "application/json, text/event-stream"}

                def rpc(method, params=None, token=None):
                    ah = {"Authorization": f"Bearer {token}"} if token else {}
                    return bili_mcp.post("/bili/mcp", json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}, headers={**headers, **ah})

                assert rpc("tools/list").status_code == 401
                assert rpc("tools/list", token="bogus").status_code == 401

                c = auth.post("/register", json={
                    "client_name": "Bili Smoke", "redirect_uris": [redirect_uri],
                    "token_endpoint_auth_method": "none", "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                })
                assert c.status_code == 201
                cid = c.json()["client_id"]

                def mint_token(target_res):
                    az = auth.get("/authorize", params={
                        "client_id": cid, "response_type": "code", "redirect_uri": redirect_uri,
                        "code_challenge": challenge, "code_challenge_method": "S256", "state": "s",
                        "resource": target_res, "scope": oauth.ADMIN_SCOPE,
                    })
                    pair_url = az.headers["location"]
                    req_id = re.search(r"<code>([a-f0-9]{16})</code>", auth.get(pair_url).text)[1]
                    with transaction(oauth.DATABASE, write=True) as db:
                        db.execute("UPDATE pending SET role = 'ADMIN' WHERE id = ?", (req_id,))
                    ap = auth.post(pair_url, headers={"Origin": origin})
                    code = parse_qs(urlsplit(ap.headers["location"]).query)["code"][0]
                    t = auth.post("/token", data={
                        "grant_type": "authorization_code", "client_id": cid,
                        "redirect_uri": redirect_uri, "code_verifier": verifier,
                        "code": code, "resource": target_res,
                    })
                    assert t.status_code == 200, t.text
                    return t.json()["access_token"]

                bili_tok = mint_token(bili_res)
                ling_tok = mint_token(ling_res)

                # Cross-resource token rejected (401)
                assert rpc("tools/list", token=ling_tok).status_code == 401

                # All 23 tools available to unified admin token
                tools = rpc("tools/list", token=bili_tok).json()["result"]["tools"]
                assert len(tools) == 23, len(tools)

                # Local watch state read/write + diagnostics work cleanly
                def call(name, arguments):
                    r = rpc("tools/call", {"name": name, "arguments": arguments}, token=bili_tok).json()["result"]
                    assert not r.get("isError", False), (name, r)
                    return json.loads(r["content"][0]["text"])

                assert call("bili_diagnostics", {})["ok"]
                failed = call("bili_batch", {"bvids": ["invalid", "also-invalid"]})
                assert failed["ok"] is False and failed["failed"] == 2 and failed["succeeded"] == 0
                assert failed["error"] == "all_videos_failed" and len(failed["videos"]) == 2
                assert not call("bili_watch_state", {"action": "invalid"})["ok"]
                for name in ("bili_batch", "bili_watch_state"):
                    assert not call("bili_diagnostics", {"tool": name})["recent_calls"][0]["ok"]
                acc = call("bili_account", {"action": "overview"})
                assert acc["ok"] and acc["action"] == "overview" and "status" in acc, acc
                zones = call("bili_discover", {"mode": "zones"})
                assert zones["mode"] == "zones" and zones["count"] > 0, zones
                bad_search = call("bili_discover", {"mode": "search", "keyword": ""})
                assert not bad_search["ok"]
                assert call("bili_watch_state", {"action": "mark", "bvid": "BV1QjkDzQEoq", "status": "seen"})["ok"]
                assert call("bili_watch_state", {"action": "get", "bvid": "BV1QjkDzQEoq"})["item"]["status"] == "seen"
                assert call("bili_watch_state", {"action": "clear", "bvid": "BV1QjkDzQEoq"})["deleted"]

                # SSRF guard still blocks non-bilibili URL
                bad = call("bili_resolve_url", {"share_text": "http://127.0.0.1:18773/token"})
                assert not bad["ok"]

        print("LINGBILI_SMOKE_PASSED")


if __name__ == "__main__":
    run_smoke(live="--live" in sys.argv)
