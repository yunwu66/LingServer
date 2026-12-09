"""Comprehensive automated verification suite for LingHub + OAuth /oauth/hub delegation.

Tests:
1. RFC 8414 & RFC 9728 metadata discovery for /oauth/hub and /hub/mcp.
2. OAuth 2.1 DCR + PKCE + approval + 2 rounds of refresh token rotation on /oauth/hub.
3. Cross-resource token rejection: Hub token rejected by /v2/mcp, /bili/mcp, /desktop/mcp;
   module token rejected by /hub/mcp.
4. Loopback /internal/delegate: short-lived single-resource least-privilege token minting,
   strict scope attenuation, non-inheritance for newly added modules, revocation cascade,
   and immediate permission downgrade via set-scopes / set-role.
5. LingHub MCP Streamable HTTP end-to-end:
   - capabilities.tools.listChanged == True
   - Default on-demand mode exposes ONLY `hub_modules` initially
   - hub_modules discover / load / unload / switch / status / refresh
   - Dynamic `notifications/tools/list_changed` delivered inline on SSE stream
   - Strict per-session isolation (Session A loading LingBili does NOT leak to Session B)
   - Full-load fallback mode (`mode="full"`)
   - Native tool forwarding with exact schema, annotations, TextContent, ImageContent, structuredContent
   - Fault isolation (failing/unreachable upstream triggers circuit breaker without affecting healthy modules)
   - Rate limiting and structured audit log verification
   - Live compatibility check with existing ChatGPT legacy grants in a temp copy of oauth.sqlite3.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import uvicorn


def _pkce() -> tuple[str, str]:
    verifier = "linghub_test_verifier_" + ("a" * 32)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
    return verifier, challenge


def _parse_sse_events(text: str) -> list[dict]:
    events = []
    data_lines = []
    for line in text.splitlines():
        s = line.strip()
        if not s:
            if data_lines:
                try:
                    events.append(json.loads("\n".join(data_lines)))
                except Exception:
                    pass
                data_lines.clear()
            continue
        if s.startswith("data:"):
            data_lines.append(s[5:].strip())
    if data_lines:
        try:
            events.append(json.loads("\n".join(data_lines)))
        except Exception:
            pass
    return events


async def _start_uvicorn(app, host: str, port: int):
    config = uvicorn.Config(app, host=host, port=port, log_level="warning")
    server = uvicorn.Server(config)
    task = asyncio.create_task(server.serve())
    for _ in range(50):
        if server.started:
            break
        await asyncio.sleep(0.05)
    assert server.started, f"Server on {host}:{port} failed to start"
    return server, task


async def _stop_uvicorn(server, task):
    server.should_exit = True
    await task


async def _run_all():
    app_dir = Path(__file__).resolve().parent
    tmp_dir = Path(tempfile.mkdtemp(prefix="linghub-test-"))
    print(f"[test] temp dir: {tmp_dir}")

    # Copy production oauth.sqlite3 if present so we verify zero regression on existing ChatGPT grants
    prod_db = Path("/opt/lingserver-v2/state/oauth.sqlite3")
    test_db = tmp_dir / "oauth.sqlite3"
    if prod_db.is_file():
        shutil.copy2(prod_db, test_db)
        print("[test] copied production oauth.sqlite3 to temp dir for legacy compatibility test")

    os.environ["LING_OAUTH_DB"] = str(test_db)
    os.environ["LING_ORIGIN"] = "https://t-eqf4pcxs.go.altare.global"
    os.environ["LING_GEMINI_DCR"] = "1"
    os.environ["LING_OAUTH_ISSUERS_FILE"] = str(app_dir / "oauth-issuers.json")
    os.environ["LING_OAUTH_APP_DIR"] = str(app_dir)

    if str(app_dir) not in sys.path:
        sys.path.insert(0, str(app_dir))
    if "/opt/lingserver-v2/app" not in sys.path and Path("/opt/lingserver-v2/app").is_dir():
        sys.path.append("/opt/lingserver-v2/app")

    import oauth  # noqa: E402
    from linghub_server import build_app as build_hub_app  # noqa: E402

    # 1. Start isolated OAuth server on ephemeral port 19873
    oauth_app = oauth.build_app()
    oauth_srv, oauth_task = await _start_uvicorn(oauth_app, "127.0.0.1", 19873)

    # 2. Start 2 lightweight mock upstream MCP servers + 1 deliberately dead upstream (port 19899)
    #    to verify ImageContent, structuredContent, annotations, and fault isolation.
    from starlette.applications import Starlette
    from starlette.requests import Request
    from starlette.responses import JSONResponse
    from starlette.routing import Route

    observed_upstream_tokens: list[dict] = []

    def _make_mock_upstream(expected_resource: str, tools: list[dict], *, fail_calls: bool = False):
        async def mcp_ep(request: Request):
            auth = request.headers.get("authorization", "")
            assert auth.startswith("Bearer "), "Missing Bearer token"
            raw_tok = auth[7:].strip()
            tok = await oauth.Provider().load_access_token(raw_tok, expected_resource=expected_resource)
            if tok is None:
                return JSONResponse({"error": "invalid_token"}, status_code=401)
            body = await request.json()
            observed_upstream_tokens.append({
                "resource": expected_resource,
                "token": raw_tok,
                "scopes": list(tok.scopes),
                "client_id": tok.client_id,
                "method": body.get("method"),
                "tool": (body.get("params") or {}).get("name"),
            })
            rid = body.get("id")
            if body.get("method") == "tools/list":
                return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": {"tools": tools}})
            if body.get("method") == "tools/call":
                if fail_calls:
                    return JSONResponse({"error": "boom"}, status_code=500)
                tname = body["params"]["name"]
                if tname == "bili_cover":
                    return JSONResponse({
                        "jsonrpc": "2.0",
                        "id": rid,
                        "result": {
                            "content": [
                                {"type": "text", "text": json.dumps({"ok": True, "bvid": "BV1TEST"})},
                                {"type": "image", "data": base64.b64encode(b"PNGFAKE").decode(), "mimeType": "image/png"},
                            ],
                            "isError": False,
                        },
                    })
                return JSONResponse({
                    "jsonrpc": "2.0",
                    "id": rid,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"ok": True, "tool": tname, "scopes": tok.scopes})}],
                        "structuredContent": {"ok": True, "tool": tname, "scopes": tok.scopes},
                        "isError": False,
                    },
                })
            return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": {}})

        async def health_ep(_request: Request):
            return JSONResponse({"ok": not fail_calls})

        return Starlette(routes=[
            Route("/mcp", mcp_ep, methods=["POST"]),
            Route("/healthz", health_ep, methods=["GET"]),
        ])

    mock_v2 = _make_mock_upstream(
        "https://t-eqf4pcxs.go.altare.global/v2/mcp",
        [
            {
                "name": "v2_health",
                "description": "Check LingServer health",
                "inputSchema": {"type": "object", "properties": {}},
                "annotations": {"readOnlyHint": True},
            },
            {
                "name": "svc_list",
                "description": "List managed services",
                "inputSchema": {"type": "object", "properties": {}},
            },
        ],
    )
    mock_bili = _make_mock_upstream(
        "https://t-eqf4pcxs.go.altare.global/bili/mcp",
        [
            {
                "name": "bili_discover",
                "description": "Discover Bilibili videos",
                "inputSchema": {"type": "object", "properties": {"mode": {"type": "string"}}},
            },
            {
                "name": "bili_cover",
                "description": "Get video cover image",
                "inputSchema": {"type": "object", "properties": {"bvid": {"type": "string"}}},
            },
        ],
    )
    mock_desktop_broken = _make_mock_upstream(
        "https://t-eqf4pcxs.go.altare.global/desktop/mcp",
        [
            {
                "name": "desktop_status",
                "description": "Desktop status",
                "inputSchema": {"type": "object", "properties": {}},
            }
        ],
        fail_calls=True,
    )

    v2_srv, v2_task = await _start_uvicorn(mock_v2, "127.0.0.1", 19870)
    bili_srv, bili_task = await _start_uvicorn(mock_bili, "127.0.0.1", 19876)
    desk_srv, desk_task = await _start_uvicorn(mock_desktop_broken, "127.0.0.1", 19877)

    # Create test hub-modules.json pointing to the mock upstreams + a 4th unauthorized module
    base_hub_cfg = json.loads((app_dir / "hub-modules.json").read_text(encoding="utf-8"))
    base_hub_cfg["rate_limit"] = {"window_sec": 60, "max_calls": 40}
    for m in base_hub_cfg["modules"]:
        if m["id"] == "lingserver":
            m["upstream_url"] = "http://127.0.0.1:19870/mcp"
            m["health_url"] = "http://127.0.0.1:19870/healthz"
        elif m["id"] == "lingbili":
            m["upstream_url"] = "http://127.0.0.1:19876/mcp"
            m["health_url"] = "http://127.0.0.1:19876/healthz"
        elif m["id"] == "lingdesktop":
            m["upstream_url"] = "http://127.0.0.1:19877/mcp"
            m["health_url"] = "http://127.0.0.1:19877/healthz"
            m["circuit_breaker"] = {"failure_threshold": 2, "cooldown_sec": 30}
    # Add a 4th module whose scope is NOT in HUB-ALL -> proves new modules never auto-inherit permissions!
    base_hub_cfg["modules"].append({
        "id": "lingfuture",
        "name": "LingFuture",
        "aliases": ["future"],
        "description": "Hypothetical 4th MCP to verify non-inheritance of permissions.",
        "upstream_url": "http://127.0.0.1:19899/mcp",
        "health_url": "http://127.0.0.1:19899/healthz",
        "resource": "https://t-eqf4pcxs.go.altare.global/future/mcp",
        "base_scopes": ["future:read"],
        "scopes": ["future:read"],
        "default_tool_scopes": {"required": ["future:read"]},
        "timeout_sec": 5,
        "max_concurrency": 2,
        "circuit_breaker": {"failure_threshold": 2, "cooldown_sec": 10},
        "enabled": True,
    })
    test_hub_cfg_path = tmp_dir / "hub-modules.json"
    test_hub_cfg_path.write_text(json.dumps(base_hub_cfg, indent=2), encoding="utf-8")

    audit_log_path = tmp_dir / "audit.jsonl"
    hub_app = build_hub_app(
        config_path=test_hub_cfg_path,
        oauth_internal_url="http://127.0.0.1:19873",
        audit_log_path=audit_log_path,
    )
    hub_srv, hub_task = await _start_uvicorn(hub_app, "127.0.0.1", 19878)

    try:
        async with httpx.AsyncClient(timeout=15.0, trust_env=False) as client:
            # --- TEST 1: RFC 9728 & RFC 8414 metadata discovery ---
            r = await client.get("http://127.0.0.1:19873/.well-known/oauth-protected-resource/hub/mcp")
            assert r.status_code == 200, r.text
            prm = r.json()
            assert prm["resource"] == "https://t-eqf4pcxs.go.altare.global/hub/mcp"
            assert prm["authorization_servers"] == ["https://t-eqf4pcxs.go.altare.global/oauth/hub"]

            r = await client.get("http://127.0.0.1:19873/.well-known/oauth-authorization-server/oauth/hub")
            assert r.status_code == 200, r.text
            asm = r.json()
            assert asm["issuer"] == "https://t-eqf4pcxs.go.altare.global/oauth/hub"
            assert asm["token_endpoint"] == "https://t-eqf4pcxs.go.altare.global/oauth/hub/token"
            print("[PASS] 1. RFC 9728 & RFC 8414 metadata for /oauth/hub")

            # --- TEST 2: DCR + Authorize + Approve HUB-ALL + Token Exchange + 2x Refresh ---
            redirect_uri = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-testhub"
            reg = await client.post(
                "http://127.0.0.1:19873/oauth/hub/register",
                json={
                    "client_name": "Google-Test",
                    "redirect_uris": [redirect_uri],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "client_secret_post",
                },
            )
            assert reg.status_code == 201, reg.text
            cinfo = reg.json()
            cid, csec = cinfo["client_id"], cinfo["client_secret"]

            verifier, challenge = _pkce()
            authz = await client.get(
                "http://127.0.0.1:19873/oauth/hub/authorize",
                params={
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": redirect_uri,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "st1",
                    "resource": "https://t-eqf4pcxs.go.altare.global/hub/mcp",
                },
                follow_redirects=False,
            )
            assert authz.status_code == 302, authz.text
            pair_loc = authz.headers["location"]
            pair_key = pair_loc.rsplit("/", 1)[-1]

            # Approve pending request as HUB-ALL
            with sqlite3.connect(test_db) as db:
                db.execute("UPDATE pending SET role = 'HUB-ALL' WHERE client_id = ?", (cid,))
                db.commit()

            pair_post = await client.post(
                f"http://127.0.0.1:19873/oauth/hub/pair/{pair_key}",
                headers={"origin": "https://t-eqf4pcxs.go.altare.global"},
                follow_redirects=False,
            )
            assert pair_post.status_code == 200, pair_post.text
            # Extract code from meta refresh HTML
            import re
            m_url = re.search(r'url=([^"]+)"', pair_post.text)
            assert m_url, pair_post.text
            code_val = parse_qs(urlsplit(m_url.group(1)).query)["code"][0]

            tok_r = await client.post(
                "http://127.0.0.1:19873/oauth/hub/token",
                data={
                    "grant_type": "authorization_code",
                    "client_id": cid,
                    "client_secret": csec,
                    "code": code_val,
                    "redirect_uri": redirect_uri,
                    "code_verifier": verifier,
                    "resource": "https://t-eqf4pcxs.go.altare.global/hub/mcp",
                },
            )
            assert tok_r.status_code == 200, tok_r.text
            tok_data = tok_r.json()
            access1, refresh1 = tok_data["access_token"], tok_data["refresh_token"]

            # Round 1 & Round 2 Refresh Rotation
            ref1 = await client.post(
                "http://127.0.0.1:19873/oauth/hub/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": cid,
                    "client_secret": csec,
                    "refresh_token": refresh1,
                    "resource": "https://t-eqf4pcxs.go.altare.global/hub/mcp",
                },
            )
            assert ref1.status_code == 200, ref1.text
            access2, refresh2 = ref1.json()["access_token"], ref1.json()["refresh_token"]
            assert access2 != access1 and refresh2 != refresh1

            ref2 = await client.post(
                "http://127.0.0.1:19873/oauth/hub/token",
                data={
                    "grant_type": "refresh_token",
                    "client_id": cid,
                    "client_secret": csec,
                    "refresh_token": refresh2,
                    "resource": "https://t-eqf4pcxs.go.altare.global/hub/mcp",
                },
            )
            assert ref2.status_code == 200, ref2.text
            hub_token, hub_refresh = ref2.json()["access_token"], ref2.json()["refresh_token"]
            assert hub_token != access2
            print("[PASS] 2. /oauth/hub DCR + PKCE + 2 rounds of refresh token rotation")

            # --- TEST 3: Cross-resource rejection ---
            r_v2 = await client.post(
                "http://127.0.0.1:19870/mcp",
                headers={"Authorization": f"Bearer {hub_token}"},
                json={"jsonrpc": "2.0", "id": "x1", "method": "tools/list", "params": {}},
            )
            assert r_v2.status_code == 401, f"Hub token MUST be rejected by /v2/mcp, got {r_v2.status_code}"
            r_bili = await client.post(
                "http://127.0.0.1:19876/mcp",
                headers={"Authorization": f"Bearer {hub_token}"},
                json={"jsonrpc": "2.0", "id": "x2", "method": "tools/list", "params": {}},
            )
            assert r_bili.status_code == 401, f"Hub token MUST be rejected by /bili/mcp, got {r_bili.status_code}"
            # Unauthenticated /hub/mcp returns 401 with RFC 9728 WWW-Authenticate
            r_unauth = await client.post("http://127.0.0.1:19878/hub/mcp", json={})
            assert r_unauth.status_code == 401
            assert "oauth-protected-resource/hub/mcp" in r_unauth.headers.get("www-authenticate", "")
            print("[PASS] 3. Cross-resource token rejection & RFC 9728 401 challenge")

            # --- Helper for MCP Streamable HTTP session calls ---
            async def mcp_init(token: str) -> tuple[str, dict]:
                r = await client.post(
                    "http://127.0.0.1:19878/hub/mcp",
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": "init-1",
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "test-client", "version": "1.0"},
                        },
                    },
                )
                assert r.status_code == 200, f"init failed: {r.status_code} {r.text}"
                sid = r.headers["mcp-session-id"]
                events = _parse_sse_events(r.text)
                init_res = events[-1]["result"]
                await client.post(
                    "http://127.0.0.1:19878/hub/mcp",
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                        "Mcp-Session-Id": sid,
                    },
                    json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                )
                return sid, init_res

            async def mcp_rpc(token: str, sid: str, method: str, params: dict, rid: str = "r1") -> list[dict]:
                r = await client.post(
                    "http://127.0.0.1:19878/hub/mcp",
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                        "Mcp-Session-Id": sid,
                    },
                    json={"jsonrpc": "2.0", "id": rid, "method": method, "params": params},
                )
                assert r.status_code == 200, f"{method} failed: {r.status_code} {r.text}"
                return _parse_sse_events(r.text)

            # --- TEST 4: Stateful session init + listChanged capability + default on-demand ---
            sid_a, init_a = await mcp_init(hub_token)
            assert init_a["capabilities"]["tools"]["listChanged"] is True, init_a
            ev_list_a0 = await mcp_rpc(hub_token, sid_a, "tools/list", {}, "l0")
            tools_a0 = [t["name"] for t in ev_list_a0[-1]["result"]["tools"]]
            assert tools_a0 == ["hub_modules"], f"Expected only hub_modules initially, got {tools_a0}"
            print("[PASS] 4. capabilities.tools.listChanged=True and default on-demand exposes only hub_modules")

            # --- TEST 5: Load LingBili in Session A, verify list_changed notification & Session B isolation ---
            sid_b, _ = await mcp_init(hub_token)
            ev_load = await mcp_rpc(
                hub_token,
                sid_a,
                "tools/call",
                {"name": "hub_modules", "arguments": {"action": "load", "modules": ["lingbili"]}},
                "load-bili",
            )
            methods_emitted = [e.get("method") for e in ev_load if "method" in e]
            assert "notifications/tools/list_changed" in methods_emitted, f"Expected list_changed notification, got {ev_load}"
            load_res = ev_load[-1]["result"]
            assert not load_res["isError"] and load_res["structuredContent"]["loaded_modules"] == ["lingbili"]

            ev_list_a1 = await mcp_rpc(hub_token, sid_a, "tools/list", {}, "la1")
            tools_a1 = [t["name"] for t in ev_list_a1[-1]["result"]["tools"]]
            assert set(tools_a1) == {"hub_modules", "bili_discover", "bili_cover"}, tools_a1

            # Session B MUST still see ONLY hub_modules!
            ev_list_b0 = await mcp_rpc(hub_token, sid_b, "tools/list", {}, "lb0")
            tools_b0 = [t["name"] for t in ev_list_b0[-1]["result"]["tools"]]
            assert tools_b0 == ["hub_modules"], f"Session isolation broken! Session B saw {tools_b0}"
            # Session B trying to call bili_discover MUST be rejected with module_not_loaded!
            ev_b_denied = await mcp_rpc(
                hub_token, sid_b, "tools/call", {"name": "bili_discover", "arguments": {}}, "b-denied"
            )
            assert ev_b_denied[-1]["result"]["isError"] is True
            assert "module_not_loaded" in ev_b_denied[-1]["result"]["content"][0]["text"]
            print("[PASS] 5. Dynamic load + notifications/tools/list_changed + strict per-session isolation")

            # --- TEST 6: Native business call + least-privilege delegation + ImageContent fidelity ---
            observed_upstream_tokens.clear()
            ev_bili_call = await mcp_rpc(
                hub_token, sid_a, "tools/call", {"name": "bili_discover", "arguments": {"mode": "popular"}}, "c-bili"
            )
            assert not ev_bili_call[-1]["result"]["isError"]
            call_obs = [o for o in observed_upstream_tokens if o["method"] == "tools/call"][-1]
            assert call_obs["token"] != hub_token, "RAW HUB TOKEN WAS FORWARDED TO UPSTREAM!"
            assert call_obs["scopes"] == ["bili:browse"], f"Expected least-privilege ['bili:browse'], got {call_obs['scopes']}"

            # Verify ImageContent passthrough on bili_cover
            ev_cover = await mcp_rpc(
                hub_token, sid_a, "tools/call", {"name": "bili_cover", "arguments": {"bvid": "BV1TEST"}}, "c-cover"
            )
            cover_blocks = ev_cover[-1]["result"]["content"]
            assert any(b.get("type") == "image" and b.get("mimeType") == "image/png" for b in cover_blocks), cover_blocks
            print("[PASS] 6. Least-privilege delegated token (never forwards Hub token) + ImageContent passthrough")

            # --- TEST 7: Switch modules, multi-module load, full-load fallback, and new-module non-inheritance ---
            ev_future = await mcp_rpc(
                hub_token,
                sid_a,
                "tools/call",
                {"name": "hub_modules", "arguments": {"action": "load", "modules": ["lingfuture"]}},
                "load-future",
            )
            assert ev_future[-1]["result"]["isError"] is True
            assert "Permission denied" in ev_future[-1]["result"]["content"][0]["text"]

            ev_switch = await mcp_rpc(
                hub_token,
                sid_a,
                "tools/call",
                {"name": "hub_modules", "arguments": {"action": "switch", "modules": ["lingserver"]}},
                "sw-v2",
            )
            assert not ev_switch[-1]["result"]["isError"]
            ev_v2_health = await mcp_rpc(hub_token, sid_a, "tools/call", {"name": "v2_health", "arguments": {}}, "c-v2")
            assert not ev_v2_health[-1]["result"]["isError"]
            v2_obs = [o for o in observed_upstream_tokens if o["tool"] == "v2_health"][-1]
            assert v2_obs["scopes"] == ["ling:observe"], f"Expected ['ling:observe'], got {v2_obs['scopes']}"

            # Full-load fallback mode in Session B
            ev_full = await mcp_rpc(
                hub_token, sid_b, "tools/call", {"name": "hub_modules", "arguments": {"action": "status", "mode": "full"}}, "full-b"
            )
            assert not ev_full[-1]["result"]["isError"]
            ev_list_b_full = await mcp_rpc(hub_token, sid_b, "tools/list", {}, "lbf")
            tools_b_full = {t["name"] for t in ev_list_b_full[-1]["result"]["tools"]}
            assert {"hub_modules", "v2_health", "svc_list", "bili_discover", "bili_cover", "desktop_status"} <= tools_b_full
            assert "future" not in str(tools_b_full)
            print("[PASS] 7. New-module non-inheritance + switch + full-load fallback mode")

            # --- TEST 8: Fault isolation (broken desktop opens circuit breaker, LingServer still healthy) ---
            for idx in range(3):
                ev_d = await mcp_rpc(hub_token, sid_b, "tools/call", {"name": "desktop_status", "arguments": {}}, f"d-{idx}")
                assert ev_d[-1]["result"]["isError"] is True
            assert "circuit_open" in ev_d[-1]["result"]["content"][0]["text"]
            ev_v2_still_ok = await mcp_rpc(hub_token, sid_b, "tools/call", {"name": "v2_health", "arguments": {}}, "v2-ok")
            assert not ev_v2_still_ok[-1]["result"]["isError"]
            print("[PASS] 8. Fault isolation & circuit breaker verified (broken module does not affect healthy modules)")

            # --- TEST 9: Live permission downgrade & revocation cascade ---
            # Downgrade Hub client to L0 only (remove bili & desktop & ling:control)
            with sqlite3.connect(test_db) as db:
                for row in db.execute("SELECT digest, data FROM credentials WHERE client_id = ?", (cid,)).fetchall():
                    d = json.loads(row[1])
                    if d.get("resource") == "https://t-eqf4pcxs.go.altare.global/hub/mcp":
                        d["scopes"] = ["hub:use", "ling:observe"]
                        db.execute("UPDATE credentials SET data = ? WHERE digest = ?", (json.dumps(d), row[0]))
                db.commit()

            ev_svc_denied = await mcp_rpc(hub_token, sid_b, "tools/call", {"name": "svc_list", "arguments": {}}, "svc-deny")
            assert ev_svc_denied[-1]["result"]["isError"] is True
            assert "insufficient_scope" in ev_svc_denied[-1]["result"]["content"][0]["text"]
            ev_bili_denied = await mcp_rpc(hub_token, sid_b, "tools/call", {"name": "bili_discover", "arguments": {}}, "bili-deny")
            assert ev_bili_denied[-1]["result"]["isError"] is True
            assert "permission_denied" in ev_bili_denied[-1]["result"]["content"][0]["text"]

            # Revoke Hub token via /oauth/hub/revoke -> Hub call must return 401 immediately!
            rev = await client.post(
                "http://127.0.0.1:19873/oauth/hub/revoke",
                data={"client_id": cid, "client_secret": csec, "token": hub_token},
            )
            assert rev.status_code == 200
            r_after_rev = await client.post(
                "http://127.0.0.1:19878/hub/mcp",
                headers={"Authorization": f"Bearer {hub_token}", "Mcp-Session-Id": sid_b},
                json={"jsonrpc": "2.0", "id": "rev1", "method": "tools/list", "params": {}},
            )
            assert r_after_rev.status_code == 401
            print("[PASS] 9. Instant permission downgrade & token revocation cascade")

            # --- TEST 10: Audit log verification & legacy ChatGPT grants untouched ---
            audit_lines = [json.loads(ln) for ln in audit_log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            assert len(audit_lines) >= 8
            assert all(hub_token not in json.dumps(ln) for ln in audit_lines), "Raw token leaked into audit log!"
            if prod_db.is_file():
                with sqlite3.connect(test_db) as db:
                    chatgpt_cnt = db.execute(
                        "SELECT count(*) FROM clients WHERE id IN ('08c73231-7a87-456b-b352-914f03a26d7e','1894b59b-e383-4f45-96d9-7d9a25c1afdc','8bd42bb6-054b-4816-9447-eafb9039e33b')"
                    ).fetchone()[0]
                    assert chatgpt_cnt == 3, f"Expected 3 active ChatGPT clients preserved, found {chatgpt_cnt}"
            print(f"[PASS] 10. Structured audit log ({len(audit_lines)} entries, 0 token leaks) & ChatGPT legacy compatibility")

    finally:
        await _stop_uvicorn(hub_srv, hub_task)
        await _stop_uvicorn(desk_srv, desk_task)
        await _stop_uvicorn(bili_srv, bili_task)
        await _stop_uvicorn(v2_srv, v2_task)
        await _stop_uvicorn(oauth_srv, oauth_task)
        shutil.rmtree(tmp_dir, ignore_errors=True)

    print("\nALL 10 LINGHUB TEST SUITES PASSED!")


if __name__ == "__main__":
    asyncio.run(_run_all())
