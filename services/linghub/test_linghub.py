"""LingHub gateway smoke test for unified OAuth admin auth, module quarantine, delegation, and revocation."""
from __future__ import annotations

import asyncio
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
                from unittest.mock import AsyncMock, patch
                with patch.object(hub.app.state.gateway.upstreams, "check_module_health", new_callable=AsyncMock) as probe:
                    live = hub.get("/hub/healthz").json()
                    assert live["ok"] and all(m["healthy"] is None for m in live["modules"])
                    probe.assert_not_awaited()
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

                # Phase 2 Step 2 checks: dynamic client family detection, schema sanitization,
                # ChatGPT top-level "content" wrapping, ImageContent preservation, and catalog fingerprint
                from mcp import types as mcp_types
                from delegation import DelegatedToken

                def mint_hub_client(client_name: str, client_redirect: str) -> str:
                    rc = auth.post(f"{hub_spec.issuer_path}/register", json={
                        "client_name": client_name,
                        "redirect_uris": [client_redirect],
                        "token_endpoint_auth_method": "none",
                        "grant_types": ["authorization_code", "refresh_token"],
                        "response_types": ["code"],
                    })
                    assert rc.status_code == 201, rc.text
                    c_id = rc.json()["client_id"]
                    az2 = auth.get(f"{hub_spec.issuer_path}/authorize", params={
                        "client_id": c_id, "response_type": "code", "redirect_uri": client_redirect,
                        "code_challenge": challenge, "code_challenge_method": "S256", "state": "hs2",
                        "resource": hub_spec.resource, "scope": oauth.ADMIN_SCOPE,
                    })
                    p2 = az2.headers["location"]
                    rid2 = re.search(r"<code>([a-f0-9]{16})</code>", auth.get(p2).text)[1]
                    with transaction(oauth.DATABASE, write=True) as db:
                        db.execute("UPDATE pending SET role = 'ADMIN' WHERE id = ?", (rid2,))
                    ap2 = auth.post(p2, headers={"Origin": origin})
                    if ap2.status_code == 303:
                        loc2 = ap2.headers["location"]
                    else:
                        import html as _html
                        m_loc = re.search(r'href="([^"]+)"', ap2.text)
                        assert m_loc, f"No redirect link in pair response: {ap2.status_code} {ap2.text}"
                        loc2 = _html.unescape(m_loc.group(1))
                    cd2 = parse_qs(urlsplit(loc2).query)["code"][0]
                    tk2 = auth.post(f"{hub_spec.issuer_path}/token", data={
                        "grant_type": "authorization_code", "client_id": c_id,
                        "redirect_uri": client_redirect, "code_verifier": verifier,
                        "code": cd2, "resource": hub_spec.resource,
                    })
                    assert tk2.status_code == 200, tk2.text
                    return tk2.json()["access_token"]

                cg_tok = mint_hub_client("ChatGPT Work", "https://chatgpt.com/connector_platform_oauth_redirect")
                gm_tok = mint_hub_client("Google", "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test")

                gw = hub.app.state.gateway
                sample_tools = [
                    mcp_types.Tool(
                        name="workspace_read",
                        description="Read file",
                        inputSchema={"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
                        outputSchema={"properties": {"result": {"type": "string"}}, "required": ["result"], "type": "object"},
                        annotations=mcp_types.ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
                    ),
                    mcp_types.Tool(
                        name="custom_content_tool",
                        description="Any tool returning content key",
                        inputSchema={"type": "object", "properties": {}},
                        annotations=mcp_types.ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
                    ),
                    mcp_types.Tool(
                        name="desktop_screenshot",
                        description="Capture screenshot",
                        inputSchema={"type": "object", "properties": {}},
                        outputSchema={"properties": {"result": {"items": {}, "type": "array"}}, "required": ["result"], "type": "object"},
                        annotations=mcp_types.ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False),
                    ),
                ]

                delegated_targets = []

                async def fake_delegate(*, hub_token, target_resource, ttl_sec=45):
                    delegated_targets.append(target_resource)
                    await asyncio.sleep(0.01)
                    return DelegatedToken(access_token="stub-del", expires_in=30, resource=target_resource, scopes=(oauth.ADMIN_SCOPE,), client_id="stub")

                async def fake_discover(mod, delegated_token, *, force=False):
                    st = gw.upstreams._states[mod.id]
                    st.cached_tools = list(sample_tools)
                    st.cached_at = 1e18
                    from upstream import compute_tools_fingerprint
                    st.catalog_fingerprint = compute_tools_fingerprint(st.cached_tools)
                    gw.upstreams._rebuild_tool_index()
                    return list(sample_tools)

                async def fake_call(*, mod, delegated_token, tool_name, arguments, client_id, session_id):
                    if tool_name == "desktop_screenshot":
                        return mcp_types.CallToolResult(
                            content=[
                                mcp_types.TextContent(type="text", text='{"ok":true,"width":1280}'),
                                mcp_types.ImageContent(type="image", data="AA==", mimeType="image/jpeg"),
                            ],
                            structuredContent={"ok": True, "width": 1280},
                            isError=False,
                        )
                    return mcp_types.CallToolResult(
                        content=[mcp_types.TextContent(type="text", text='{"ok":true,"content":"hello"}')],
                        structuredContent={"ok": True, "content": "hello"},
                        isError=False,
                    )

                gw.delegation.delegate = fake_delegate
                gw.upstreams.discover_module_tools = fake_discover
                gw.upstreams.call_module_tool = fake_call

                def hub_rpc(token: str, method: str, params: dict | None = None, session_id: str = ""):
                    hdrs = {"Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream"}
                    if session_id:
                        hdrs["mcp-session-id"] = session_id
                    return hub.post("/hub/mcp", json={"jsonrpc": "2.0", "id": 10, "method": method, "params": params or {}}, headers=hdrs)

                def extract_sse_json(resp) -> dict:
                    if "application/json" in (resp.headers.get("content-type") or ""):
                        return resp.json()
                    last_obj = None
                    for line in resp.text.splitlines():
                        if line.startswith("data:"):
                            obj = json.loads(line[5:].strip())
                            last_obj = obj
                            if isinstance(obj, dict) and ("result" in obj or "error" in obj):
                                return obj
                    if last_obj is not None:
                        return last_obj
                    raise AssertionError(f"No JSON in response: {resp.text}")

                cg_init = hub_rpc(cg_tok, "initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "ChatGPT", "version": "1.0"}})
                cg_sid = cg_init.headers.get("mcp-session-id", "")
                hub_rpc(cg_tok, "tools/call", {"name": "hub_modules", "arguments": {"action": "load", "module": "lingserver"}}, cg_sid)
                cg_list = extract_sse_json(hub_rpc(cg_tok, "tools/list", {}, cg_sid))["result"]["tools"]
                for t in cg_list:
                    assert t.get("outputSchema") is None, f"Broken outputSchema leaked to ChatGPT on {t['name']}: {t.get('outputSchema')}"

                # Any tool returning top-level 'content' is wrapped for ChatGPT (even custom_content_tool)
                cg_call = extract_sse_json(hub_rpc(cg_tok, "tools/call", {"name": "custom_content_tool", "arguments": {}}, cg_sid))["result"]
                assert cg_call["structuredContent"] == {"result": {"ok": True, "content": "hello"}}, cg_call
                assert json.loads(cg_call["content"][0]["text"]) == {"result": {"ok": True, "content": "hello"}}

                # ImageContent preserved in content, never duplicated in structuredContent
                cg_img = extract_sse_json(hub_rpc(cg_tok, "tools/call", {"name": "desktop_screenshot", "arguments": {}}, cg_sid))["result"]
                assert len(cg_img["content"]) == 2 and cg_img["content"][1]["type"] == "image"
                assert cg_img["structuredContent"] == {"ok": True, "width": 1280}

                # Gemini gets unwrapped response and catalog_fingerprint in hub_modules
                gm_init = hub_rpc(gm_tok, "initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "Gemini", "version": "1.0"}})
                gm_sid = gm_init.headers.get("mcp-session-id", "")
                gm_load = extract_sse_json(hub_rpc(gm_tok, "tools/call", {"name": "hub_modules", "arguments": {"action": "load", "module": "lingserver"}}, gm_sid))["result"]
                assert gm_load["structuredContent"]["client_family"] == "gemini"
                assert len(gm_load["structuredContent"]["catalog_fingerprint"]) == 16
                gm_call = extract_sse_json(hub_rpc(gm_tok, "tools/call", {"name": "custom_content_tool", "arguments": {}}, gm_sid))["result"]
                assert gm_call["structuredContent"] == {"ok": True, "content": "hello"}, gm_call

                def collaborate(token, session, **args):
                    call = {"name": "hub_collab", "arguments": args}
                    return extract_sse_json(hub_rpc(token, "tools/call", call, session))["result"]["structuredContent"]

                actor = collaborate(gm_tok, gm_sid, action="events")["actor"]
                common = {"key":"review", "channel":"dev"}
                assert collaborate(cg_tok, cg_sid, action="create", text="Review diff", **common)["ok"]
                assert collaborate(cg_tok, cg_sid, action="claim", version=1, **common)["ok"]
                assert collaborate(cg_tok, cg_sid, action="handoff", version=2, target=actor, **common)["ok"]
                assert collaborate(gm_tok, gm_sid, action="finish", version=3, **common)["ok"]
                events = collaborate(cg_tok, cg_sid, action="events", channel="dev")["events"]
                assert [e["version"] for e in events] == [1,2,3,4]

                # Step 4 checks: hub_batch (DAG + template passing + condition skip + partial fail + high-impact block + async/pagination + hub_job isolation)
                async def fake_batch_call(*, mod, delegated_token, tool_name, arguments, client_id, session_id):
                    if tool_name == "workspace_read":
                        return mcp_types.CallToolResult(
                            content=[mcp_types.TextContent(type="text", text=json.dumps({"ok": True, "path": arguments.get("path", ""), "revision": 7, "content": "x" * 900}))],
                            structuredContent={"ok": True, "path": arguments.get("path", ""), "revision": 7, "content": "x" * 900},
                            isError=False,
                        )
                    if tool_name == "custom_content_tool":
                        if arguments.get("fail"):
                            return mcp_types.CallToolResult(
                                content=[mcp_types.TextContent(type="text", text='{"ok":false,"error":"forced_fail"}')],
                                structuredContent={"ok": False, "error": "forced_fail"},
                                isError=False,
                            )
                        return mcp_types.CallToolResult(
                            content=[mcp_types.TextContent(type="text", text=json.dumps({"ok": True, "echo": arguments}))],
                            structuredContent={"ok": True, "echo": arguments},
                            isError=False,
                        )
                    return await fake_call(mod=mod, delegated_token=delegated_token, tool_name=tool_name, arguments=arguments, client_id=client_id, session_id=session_id)

                gw.upstreams.call_module_tool = fake_batch_call

                # 1) DAG: s1 & s2 concurrent, s3 depends on s1 with template passing, s4 skipped by when condition
                delegated_targets.clear()
                b_dag = extract_sse_json(hub_rpc(gm_tok, "tools/call", {
                    "name": "hub_batch",
                    "arguments": {
                        "steps": [
                            {"id": "s1", "tool": "workspace_read", "args": {"path": "a.py"}},
                            {"id": "s2", "tool": "workspace_read", "args": {"path": "b.py"}},
                            {"id": "s3", "tool": "custom_content_tool", "depends_on": ["s1"], "args": {"rev": "${steps.s1.result.revision}", "tag": "file:${steps.s1.result.path}"}},
                            {"id": "s4", "tool": "custom_content_tool", "depends_on": ["s1"], "when": {"ref": "steps.s1.result.revision", "eq": 999}, "args": {}},
                        ],
                        "max_concurrency": 4,
                    },
                }, gm_sid))["result"]["structuredContent"]
                assert b_dag["ok"] is True and b_dag["status"] == "done", b_dag
                assert delegated_targets == [cfg.by_id["lingserver"].resource], delegated_targets
                assert b_dag["counts"]["ok"] == 3 and b_dag["counts"]["skipped"] == 1
                s3_out = next(s for s in b_dag["steps"] if s["id"] == "s3")
                assert s3_out["result"]["echo"] == {"rev": 7, "tag": "file:a.py"}, s3_out
                s4_out = next(s for s in b_dag["steps"] if s["id"] == "s4")
                assert s4_out["status"] == "skipped"

                # 2) Partial failure continuation + hub_job pagination & cross-client isolation
                b_pf = extract_sse_json(hub_rpc(gm_tok, "tools/call", {
                    "name": "hub_batch",
                    "arguments": {
                        "steps": [
                            {"id": "p1", "tool": "custom_content_tool", "args": {"fail": True}},
                            {"id": "p2", "tool": "workspace_read", "args": {"path": "c.py"}},
                            {"id": "p3", "tool": "workspace_read", "args": {"path": "d.py"}},
                        ],
                        "stop_on_error": False,
                        "max_bytes": 1500,
                    },
                }, gm_sid))["result"]["structuredContent"]
                assert b_pf["status"] == "partial_failed" and b_pf["counts"]["ok"] == 2 and b_pf["counts"]["error"] == 1
                assert b_pf["truncated"] is True and "next_cursor" in b_pf
                jid = b_pf["job_id"]
                page2 = extract_sse_json(hub_rpc(gm_tok, "tools/call", {
                    "name": "hub_job",
                    "arguments": {"action": "result", "job_id": jid, "cursor": b_pf["next_cursor"], "max_bytes": 32000},
                }, gm_sid))["result"]["structuredContent"]
                assert page2["job_id"] == jid and len(page2["steps"]) >= 1
                # Different client cannot read Gemini's batch job
                other_job = extract_sse_json(hub_rpc(cg_tok, "tools/call", {
                    "name": "hub_job",
                    "arguments": {"action": "status", "job_id": jid},
                }, cg_sid))["result"]
                assert other_job.get("isError") is True and other_job["structuredContent"]["error"] == "job_not_found"

                # 3) High-impact operation blocked by default inside hub_batch
                b_hi = extract_sse_json(hub_rpc(gm_tok, "tools/call", {
                    "name": "hub_batch",
                    "arguments": {"steps": [{"tool": "svc_deploy", "args": {"service": "lingbili"}}]},
                }, gm_sid))["result"]
                assert b_hi.get("isError") is True and b_hi["structuredContent"]["error"] == "high_impact_blocked"

                # 4) hub_job list works
                jlist = extract_sse_json(hub_rpc(gm_tok, "tools/call", {
                    "name": "hub_job",
                    "arguments": {"action": "list"},
                }, gm_sid))["result"]["structuredContent"]
                assert jlist["ok"] is True and jlist["count"] >= 2

                def modules(**args):
                    return extract_sse_json(hub_rpc(gm_tok, "tools/call", {
                        "name": "hub_modules", "arguments": args,
                    }, gm_sid))["result"]["structuredContent"]

                assert modules(action="switch", mode="full")["mode"] == "full"
                denied = modules(action="switch", module="unverified_ext")
                assert denied["ok"] is False and denied["loaded_modules"] == ["lingserver"]
                assert modules(action="unload", module="lingserver")["loaded_modules"] == []
                assert modules(action="switch", mode="full")["loaded_modules"] == ["lingserver"]

        print("LINGHUB_SMOKE_PASSED")


if __name__ == "__main__":
    run_tests()
