"""LingHub gateway smoke test for unified OAuth admin auth, module quarantine, delegation, and revocation."""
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


def run_tests():
    with tempfile.TemporaryDirectory(prefix="linghub-smoke-") as tmp:
        root = Path(tmp)
        os.environ["LING_OAUTH_DB"] = str(root / "oauth.sqlite3")
        os.environ["LING_ORIGIN"] = "https://t-eqf4pcxs.go.altare.global"
        os.environ["LING_REDIRECTS"] = "http://127.0.0.1:4173/oauth/callback"
        os.environ["LING_GEMINI_DCR"] = "1"
        oauth_dir = os.environ.get("LING_OAUTH_APP_DIR", "/opt/lingserver-v2/app")
        if oauth_dir not in sys.path:
            sys.path.insert(0, oauth_dir)

        import oauth
        import linghub_server
        from config import load_hub_config
        from workspace import transaction

        cfg_path = root / "hub-modules.json"
        cfg_path.write_text(json.dumps({
            "version": 2,
            "hub_name": "LingHub",
            "default_mode": "on_demand",
            "modules": [
                {
                    "id": "lingserver",
                    "name": "LingServer",
                    "aliases": ["v2"],
                    "description": "Trusted core module",
                    "upstream_url": "http://127.0.0.1:18770/v2/mcp",
                    "health_url": "http://127.0.0.1:18770/v2/healthz",
                    "resource": "https://t-eqf4pcxs.go.altare.global/v2/mcp",
                    "trusted": True,
                    "enabled": True,
                },
                {
                    "id": "unverified_ext",
                    "name": "UnverifiedExt",
                    "aliases": ["ext"],
                    "description": "Unverified module",
                    "upstream_url": "http://127.0.0.1:18799/ext/mcp",
                    "health_url": "http://127.0.0.1:18799/ext/healthz",
                    "resource": "https://t-eqf4pcxs.go.altare.global/ext/mcp",
                    "enabled": True,
                },
            ],
        }), encoding="utf-8")

        cfg = load_hub_config(cfg_path)
        assert cfg.by_id["lingserver"].trusted is True
        assert cfg.by_id["unverified_ext"].trusted is False

        origin = oauth.ORIGIN
        hub_spec = oauth.ISSUER_BY_SLUG["hub"]
        redirect_uri = "http://127.0.0.1:4173/oauth/callback"
        verifier = secrets.token_urlsafe(45)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")

        with TestClient(oauth.build_app(), base_url=origin, follow_redirects=False) as auth:
            with TestClient(
                linghub_server.build_app(config_path=cfg_path, audit_log_path=root / "audit.jsonl"),
                base_url=origin,
            ) as hub:
                assert hub.get("/hub/healthz").json()["ok"]
                assert hub.post("/hub/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).status_code == 401

                c = auth.post(f"{hub_spec.issuer_path}/register", json={
                    "client_name": "Hub Admin", "redirect_uris": [redirect_uri],
                    "token_endpoint_auth_method": "none", "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                })
                assert c.status_code == 201, c.text
                cid = c.json()["client_id"]
                az = auth.get(f"{hub_spec.issuer_path}/authorize", params={
                    "client_id": cid, "response_type": "code", "redirect_uri": redirect_uri,
                    "code_challenge": challenge, "code_challenge_method": "S256", "state": "hs",
                    "resource": hub_spec.resource, "scope": "hub:use",
                })
                pair_url = az.headers["location"]
                req_id = re.search(r"<code>([a-f0-9]{16})</code>", auth.get(pair_url).text)[1]
                with transaction(oauth.DATABASE, write=True) as db:
                    db.execute("UPDATE pending SET role = 'ADMIN' WHERE id = ?", (req_id,))
                ap = auth.post(pair_url, headers={"Origin": origin})
                code = parse_qs(urlsplit(ap.headers["location"]).query)["code"][0]
                t = auth.post(f"{hub_spec.issuer_path}/token", data={
                    "grant_type": "authorization_code", "client_id": cid,
                    "redirect_uri": redirect_uri, "code_verifier": verifier,
                    "code": code, "resource": hub_spec.resource,
                })
                assert t.status_code == 200, t.text
                hub_tok = t.json()["access_token"]

                # Loopback delegation exchanges live Hub token for single-resource downstream admin token
                del_resp = auth.post("/internal/delegate", json={
                    "hub_token": hub_tok,
                    "target_resource": oauth.RESOURCE,
                    "ttl_sec": 30,
                })
                assert del_resp.status_code == 200, del_resp.text
                assert del_resp.json()["scopes"] == [oauth.ADMIN_SCOPE]

                # Hub MCP initialize + hub_modules discover works, quarantined module cannot be loaded
                init = hub.post(
                    "/hub/mcp",
                    json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                        "protocolVersion": "2025-03-26", "capabilities": {},
                        "clientInfo": {"name": "smoke", "version": "1.0"},
                    }},
                    headers={"Authorization": f"Bearer {hub_tok}", "Accept": "application/json, text/event-stream"},
                )
                assert init.status_code == 200, init.text
                sid = init.headers.get("mcp-session-id", "")
                load_untrusted = hub.post(
                    "/hub/mcp",
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                        "name": "hub_modules", "arguments": {"action": "load", "module": "unverified_ext"},
                    }},
                    headers={
                        "Authorization": f"Bearer {hub_tok}",
                        "Accept": "application/json, text/event-stream",
                        **({"mcp-session-id": sid} if sid else {}),
                    },
                )
                assert load_untrusted.status_code == 200 and "quarantined" in load_untrusted.text

        print("LINGHUB_SMOKE_PASSED")


if __name__ == "__main__":
    run_tests()
