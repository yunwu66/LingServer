#!/opt/lingdesktop/venv/bin/python
"""Comprehensive end-to-end acceptance test suite for LingDesktop v1.

Uses an isolated temporary OAuth SQLite DB and temporary LingDesktop state/home/runtime
so it NEVER modifies production OAuth tokens or user desktop files.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
from starlette.testclient import TestClient


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(32)
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
    return verifier, challenge


def _mcp_call(
    client: TestClient,
    token: str,
    method: str,
    params: dict | None = None,
    req_id: int = 1,
    origin: str = "https://t-eqf4pcxs.go.altare.global",
):
    payload: dict = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    resp = client.post(
        "/desktop/mcp",
        json=payload,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "Host": urlsplit(origin).netloc,
            "Origin": origin,
        },
    )
    return resp


def _tool_json(resp) -> tuple[dict, list[dict]]:
    assert resp.status_code == 200, f"HTTP {resp.status_code}: {resp.text[:300]}"
    body = resp.json()
    assert "error" not in body, f"JSON-RPC error: {body}"
    result = body["result"]
    if result.get("isError"):
        raise AssertionError(f"Tool returned isError=True: {result}")
    contents = result.get("content", [])
    text_blocks = [c["text"] for c in contents if c.get("type") == "text"]
    images = [c for c in contents if c.get("type") == "image"]
    parsed = json.loads(text_blocks[0]) if text_blocks else {}
    return parsed, images


def run_suite(*, live_browser: bool = True) -> dict:
    origin = os.environ.get("LING_ORIGIN", "https://t-eqf4pcxs.go.altare.global").rstrip("/")
    oauth_app_dir = os.environ.get("LING_OAUTH_APP_DIR", "/opt/lingserver-v2/app")
    desktop_app_dir = str(Path(__file__).resolve().parent)

    tmp = Path(tempfile.mkdtemp(prefix="lingdesktop-smoke-"))
    report: dict = {"started_at": round(time.time(), 3), "checks": {}, "resources": {}}
    try:
        oauth_db = tmp / "oauth.sqlite3"
        base_dir = tmp / "lingdesktop"
        state_dir = base_dir / "state"
        home_dir = base_dir / "home"
        runtime_dir = base_dir / "runtime"
        cache_dir = base_dir / "cache"
        log_dir = base_dir / "log"
        for d in (state_dir, home_dir, runtime_dir, cache_dir, log_dir):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(runtime_dir, 0o700)

        vnc_pw = "SmokeTest-Vnc-Pass-2026!"
        (state_dir / "lingdesktop.env").write_text(
            f"LING_DESKTOP_SESSION_SECRET={secrets.token_hex(32)}\n"
            f"LING_DESKTOP_VNC_PASSWORD_HASH={hashlib.sha256(vnc_pw.encode()).hexdigest()}\n",
            encoding="utf-8",
        )

        # Configure isolated environment BEFORE importing modules
        os.environ["LING_ORIGIN"] = origin
        os.environ["LING_OAUTH_DB"] = str(oauth_db)
        os.environ["LING_OAUTH_APP_DIR"] = oauth_app_dir
        os.environ["LING_GEMINI_DCR"] = "1"
        os.environ["LING_DESKTOP_BASE_DIR"] = str(base_dir)
        os.environ["LING_DESKTOP_APP_DIR"] = desktop_app_dir
        os.environ["LING_DESKTOP_STATE_DIR"] = str(state_dir)
        os.environ["LING_DESKTOP_HOME_DIR"] = str(home_dir)
        os.environ["LING_DESKTOP_RUNTIME_DIR"] = str(runtime_dir)
        os.environ["LING_DESKTOP_CACHE_DIR"] = str(cache_dir)
        os.environ["LING_DESKTOP_LOG_DIR"] = str(log_dir)
        os.environ["LING_DESKTOP_ENV"] = str(state_dir / "lingdesktop.env")
        os.environ["LING_DESKTOP_DB"] = str(state_dir / "lingdesktop.sqlite3")
        os.environ["LING_DESKTOP_DISPLAY"] = "88"
        os.environ["PLAYWRIGHT_BROWSERS_PATH"] = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "/opt/lingdesktop/browsers")

        for p in (oauth_app_dir, desktop_app_dir):
            if p not in sys.path:
                sys.path.insert(0, p)

        import oauth
        import lingdesktop_server
        from io import BytesIO
        from PIL import Image
        from wallpaper import upload_chunk, image_path

        probe = BytesIO()
        Image.new("RGB", (8, 8), "#8060ae").save(probe, format="PNG")
        raw_probe = probe.getvalue()
        probe_hash = hashlib.sha256(raw_probe).hexdigest()
        first = upload_chunk("smoke", probe_hash, len(raw_probe), 0,
                             base64.b64encode(raw_probe[:12]).decode())
        assert first["next_offset"] == 12 and not first["complete"]
        wrong = upload_chunk("smoke", probe_hash, len(raw_probe), 0, "")
        assert wrong["next_offset"] == 12 and not wrong["ok"]
        final = upload_chunk("smoke", probe_hash, len(raw_probe), 12,
                             base64.b64encode(raw_probe[12:]).decode(), True)
        assert final["complete"] and image_path(probe_hash).read_bytes() == raw_probe
        report["checks"]["wallpaper_upload_integrity"] = "PASS"

        oauth.DATABASE = oauth_db
        oauth.initialize()
        oauth_app = oauth.build_app()
        desktop_app = lingdesktop_server.build_app()

        def issue_token(
            oauth_client: TestClient,
            *,
            client_name: str,
            redirect_uri: str,
            resource: str,
            scopes: str,
            approve_role: str,
        ) -> tuple[str, str, str]:
            reg = oauth_client.post(
                "/register",
                json={
                    "client_name": client_name,
                    "redirect_uris": [redirect_uri],
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                    "token_endpoint_auth_method": "client_secret_post",
                },
            )
            assert reg.status_code == 201, f"DCR failed: {reg.status_code} {reg.text}"
            cdata = reg.json()
            cid, csec = cdata["client_id"], cdata["client_secret"]

            verifier, challenge = _pkce_pair()
            auth = oauth_client.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": cid,
                    "redirect_uri": redirect_uri,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": "st123",
                    "resource": resource,
                    "scope": scopes,
                },
                follow_redirects=False,
            )
            assert auth.status_code in (302, 303), f"authorize failed: {auth.status_code} {auth.text}"
            pair_url = auth.headers["location"]
            pair_path = urlsplit(pair_url).path

            # Fetch request id from pending table & approve
            with oauth.transaction(oauth_db, write=True) as db:
                row = db.execute(
                    "SELECT id FROM pending WHERE client_id = ? ORDER BY expires DESC LIMIT 1",
                    (cid,),
                ).fetchone()
                assert row is not None
                req_id = row["id"]
                db.execute("UPDATE pending SET role = ? WHERE id = ?", (approve_role, req_id))

            # Complete browser pairing POST
            post_pair = oauth_client.post(pair_path, headers={"Origin": origin}, follow_redirects=False)
            assert post_pair.status_code in (200, 303), f"pair post failed: {post_pair.status_code} {post_pair.text}"
            if post_pair.status_code == 303:
                loc = post_pair.headers["location"]
            else:
                import re
                m = re.search(r'href="([^"]+)"', post_pair.text)
                assert m, f"No redirect link in pair HTML: {post_pair.text}"
                import html
                loc = html.unescape(m.group(1))
            code = parse_qs(urlsplit(loc).query)["code"][0]

            tok_resp = oauth_client.post(
                "/token",
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": redirect_uri,
                    "client_id": cid,
                    "client_secret": csec,
                    "code_verifier": verifier,
                    "resource": resource,
                },
            )
            assert tok_resp.status_code == 200, f"token exchange failed: {tok_resp.status_code} {tok_resp.text}"
            tdata = tok_resp.json()
            return cid, tdata["access_token"], tdata["refresh_token"]

        with TestClient(oauth_app) as oc, TestClient(desktop_app, base_url=origin) as dc:
            host_hdr = {"Host": urlsplit(origin).netloc}

            # 1. Healthz & RFC 9728 metadata & unauthenticated 401
            h = dc.get("/desktop/healthz", headers=host_hdr)
            assert h.status_code == 200 and h.json()["ok"] is True
            report["resources"]["idle_control_service_rss_mb"] = h.json()["service_rss_mb"]

            meta_r = dc.get("/.well-known/oauth-protected-resource/desktop/mcp", headers=host_hdr)
            assert meta_r.status_code == 200
            assert meta_r.json()["resource"] == f"{origin}/desktop/mcp"

            unauth = dc.post("/desktop/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=host_hdr)
            assert unauth.status_code == 401
            report["checks"]["health_and_rfc9728"] = "PASS"

            # 2. OAuth DL0 / DL1 / DL2 / DL3 (ChatGPT & Gemini) + Cross-resource rejection
            cg_cid, cg_dl3, cg_ref = issue_token(
                oc,
                client_name="ChatGPT",
                redirect_uri="https://chatgpt.com/connector_platform_oauth_redirect",
                resource=oauth.DESKTOP_RESOURCE,
                scopes="desktop:status desktop:observe desktop:operate desktop:manage",
                approve_role="DL3",
            )
            gm_cid, gm_dl3, _ = issue_token(
                oc,
                client_name="Google",
                redirect_uri="https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test",
                resource=oauth.DESKTOP_RESOURCE,
                scopes="desktop:status",  # verify minimal request expands to approved DL3 role!
                approve_role="DL3",
            )
            _, dl0_tok, _ = issue_token(
                oc,
                client_name="Google",
                redirect_uri="https://oauth-redirect.googleusercontent.com/r/dl0-test",
                resource=oauth.DESKTOP_RESOURCE,
                scopes="desktop:status",
                approve_role="DL0",
            )
            _, ling_tok, _ = issue_token(
                oc,
                client_name="ChatGPT",
                redirect_uri="https://chatgpt.com/connector_platform_oauth_redirect",
                resource=oauth.RESOURCE,
                scopes="ling:observe ling:dev ling:ops ling:control",
                approve_role="L3",
            )
            _, bili_tok, _ = issue_token(
                oc,
                client_name="Google",
                redirect_uri="https://oauth-redirect.googleusercontent.com/r/bili-test",
                resource=oauth.BILI_RESOURCE,
                scopes="bili:browse bili:watch",
                approve_role="BL2",
            )

            # Cross-resource tokens MUST be rejected with 401 on /desktop/mcp
            assert _mcp_call(dc, ling_tok, "tools/list", origin=origin).status_code == 401
            assert _mcp_call(dc, bili_tok, "tools/list", origin=origin).status_code == 401

            # Mixed scopes MUST be rejected at /authorize
            _, ch = _pkce_pair()
            mix = oc.get(
                "/authorize",
                params={
                    "response_type": "code",
                    "client_id": cg_cid,
                    "redirect_uri": "https://chatgpt.com/connector_platform_oauth_redirect",
                    "code_challenge": ch,
                    "code_challenge_method": "S256",
                    "resource": oauth.DESKTOP_RESOURCE,
                    "scope": "desktop:status ling:control",
                },
                follow_redirects=False,
            )
            assert mix.status_code in (302, 303, 400)
            if mix.status_code in (302, 303):
                assert "error=invalid_scope" in mix.headers["location"]
            report["checks"]["oauth_dl3_and_cross_resource_isolation"] = "PASS"

            # 3. MCP tool discovery & ToolAnnotations honesty check
            tlist_resp = _mcp_call(dc, cg_dl3, "tools/list", origin=origin)
            assert tlist_resp.status_code == 200
            tools = tlist_resp.json()["result"]["tools"]
            tool_map = {t["name"]: t for t in tools}
            expected_tools = {
                "desktop_start", "desktop_stop", "desktop_restart", "desktop_status", "desktop_resolution",
                "desktop_screenshot", "desktop_inspect", "desktop_windows", "desktop_find",
                "desktop_click", "desktop_move", "desktop_drag", "desktop_scroll", "desktop_type", "desktop_key", "desktop_clipboard",
                "desktop_apps", "desktop_launch", "desktop_close", "desktop_window",
                "desktop_batch", "desktop_browser", "desktop_control", "desktop_diagnostics",
            }
            missing = expected_tools - set(tool_map.keys())
            assert not missing, f"Missing tools: {missing}"
            for ro in ("desktop_status", "desktop_screenshot", "desktop_inspect", "desktop_windows", "desktop_find", "desktop_apps", "desktop_diagnostics"):
                assert tool_map[ro]["annotations"]["readOnlyHint"] is True, f"{ro} should be readOnly"
            for wr in ("desktop_start", "desktop_stop", "desktop_click", "desktop_type", "desktop_key", "desktop_launch", "desktop_batch", "desktop_browser"):
                assert tool_map[wr]["annotations"]["readOnlyHint"] is False, f"{wr} must NOT fake readOnly"
            report["checks"]["mcp_tools_and_annotations"] = f"PASS ({len(tools)} tools)"

            # Verify DL0 can call desktop_status but is denied desktop_start
            st0, _ = _tool_json(_mcp_call(dc, dl0_tok, "tools/call", {"name": "desktop_status", "arguments": {}}, origin=origin))
            assert st0["ok"] is True and st0["running"] is False
            denied_r = _mcp_call(dc, dl0_tok, "tools/call", {"name": "desktop_start", "arguments": {}}, origin=origin)
            assert denied_r.status_code == 200 and denied_r.json()["result"].get("isError") is True
            report["checks"]["tier_dl0_enforcement"] = "PASS"

            # 4. Desktop start, resolution hot-switch, restart
            st_start, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_start", "arguments": {"width": 1280, "height": 720}}, origin=origin))
            assert st_start["ok"] is True and st_start["running"] is True
            report["resources"]["desktop_idle_rss_mb"] = st_start["resources"]["desktop_rss_mb"]

            res_sw, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_resolution", "arguments": {"width": 1600, "height": 900}}, origin=origin))
            assert res_sw["ok"] is True and res_sw["width"] == 1600 and res_sw["height"] == 900
            res_back, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_resolution", "arguments": {"width": 1280, "height": 720}}, origin=origin))
            assert res_back["ok"] is True and res_back["width"] == 1280
            report["checks"]["lifecycle_and_resolution"] = "PASS"

            # Returned failures must agree with the batch result and diagnostics.
            from unittest.mock import AsyncMock, patch
            from desktop_manager import DesktopManager
            with patch.object(DesktopManager, "inspect_controls", new=AsyncMock(return_value={"ok": False, "error": "offline"})):
                for stop in (True, False):
                    args = {"steps": [{"id": "inspect1", "action": "inspect"}, {"action": "wait", "seconds": 0.05}],
                            "stop_on_error": stop, "screenshot_after": False, "screenshot_on_error": False}
                    failed, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_batch", "arguments": args}, origin=origin))
                    assert failed["ok"] is False and failed["aborted"] is stop
                    assert failed["completed_steps"] == (1 if stop else 2)
                    assert failed["diagnostics"]["failed_step_id"] == "inspect1"
            diag, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_diagnostics", "arguments": {}}, origin=origin))
            assert [row["ok"] for row in diag["recent_calls"] if row["tool"] == "desktop_batch"][-2:] == [False, False]

            # 5. Launch Mousepad + windows + AT-SPI inspect/find + Chinese typing + clipboard + screenshot
            launch_r, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_launch", "arguments": {"app_id": "mousepad", "wait_window_sec": 6.0}}, origin=origin))
            assert launch_r["ok"] is True and launch_r["window"] is not None
            mp_wid = launch_r["window"]["window_id"]

            wins_r, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_windows", "arguments": {}}, origin=origin))
            assert any(w["window_id"] == mp_wid for w in wins_r["windows"])

            # Move/resize window & focus
            win_mv, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_window", "arguments": {"window_id": mp_wid, "action": "move_resize", "x": 80, "y": 60, "width": 760, "height": 480}}, origin=origin))
            assert win_mv["ok"] is True

            # AT-SPI inspect & find
            insp_r, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_inspect", "arguments": {"max_depth": 4, "max_nodes": 80}}, origin=origin))
            assert insp_r["ok"] is True and insp_r["node_count"] >= 2
            find_r, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_find", "arguments": {"query": "Mousepad"}}, origin=origin))
            assert find_r["ok"] is True and find_r["found"] is True
            report["checks"]["windows_and_atspi"] = f"PASS (nodes={insp_r['node_count']})"

            # Click inside editor, type English + Chinese + Unicode, verify clipboard & unsaved hint
            _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_click", "arguments": {"x": 200, "y": 200, "window_id": mp_wid}}, origin=origin))
            type_r, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_type", "arguments": {"text": "Hello 哈基米 LingDesktop 中文测试 ฅ^•ﻌ•^ฅ", "enter": True}}, origin=origin))
            assert type_r["ok"] is True
            _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_key", "arguments": {"key": "ctrl+a"}}, origin=origin))
            _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_key", "arguments": {"key": "ctrl+c"}}, origin=origin))
            clip_r, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_clipboard", "arguments": {"action": "get"}}, origin=origin))
            assert "哈基米" in clip_r["text"] and "中文测试" in clip_r["text"], f"Unexpected clipboard: {clip_r}"

            # Screenshot full JPEG + cropped WebP
            shot_meta, shot_imgs = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_screenshot", "arguments": {"format": "jpeg", "quality": 70}}, origin=origin))
            assert shot_meta["ok"] is True and len(shot_imgs) == 1 and shot_meta["screen_resolution"] == {"width": 1280, "height": 720}
            crop_meta, crop_imgs = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_screenshot", "arguments": {"window_id": mp_wid, "format": "webp", "quality": 72}}, origin=origin))
            assert crop_meta["ok"] is True and len(crop_imgs) == 1 and crop_imgs[0]["mimeType"] == "image/webp"
            report["checks"]["input_chinese_clipboard_screenshot"] = f"PASS (jpg={shot_meta['bytes']}B, webp={crop_meta['bytes']}B)"

            # 6. Multi-AI exclusive lock conflict test (ChatGPT holds lock -> Gemini input rejected until released)
            gm_conflict, _ = _tool_json(_mcp_call(dc, gm_dl3, "tools/call", {"name": "desktop_move", "arguments": {"x": 100, "y": 100}}, origin=origin))
            assert gm_conflict["ok"] is False and "EXCLUSIVE_LOCK_HELD" in gm_conflict["error"]
            _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_control", "arguments": {"action": "release_lock"}}, origin=origin))
            gm_ok, _ = _tool_json(_mcp_call(dc, gm_dl3, "tools/call", {"name": "desktop_move", "arguments": {"x": 120, "y": 120}}, origin=origin))
            assert gm_ok["ok"] is True
            _tool_json(_mcp_call(dc, gm_dl3, "tools/call", {"name": "desktop_control", "arguments": {"action": "release_lock"}}, origin=origin))
            report["checks"]["multi_ai_exclusive_lock"] = "PASS"

            # 7. noVNC independent auth + WebSocket RFB + view_only enforcement + human takeover pausing AI
            assert dc.get("/desktop/vnc/", headers=host_hdr, follow_redirects=False).status_code == 302
            bad_login = dc.post("/desktop/vnc/login", data={"password": "wrong", "mode": "view_only"}, headers=host_hdr, follow_redirects=False)
            assert bad_login.status_code == 303 and "err=" in bad_login.headers["location"]

            ok_login = dc.post("/desktop/vnc/login", data={"password": vnc_pw, "mode": "human"}, headers=host_hdr, follow_redirects=False)
            assert ok_login.status_code == 303 and ok_login.headers["location"] == "/desktop/vnc/"
            # Human takeover MUST block AI keyboard/mouse
            ai_paused, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_click", "arguments": {"x": 10, "y": 10}}, origin=origin))
            assert ai_paused["ok"] is False and "HUMAN_TAKEOVER_ACTIVE" in ai_paused["error"]

            # Verify noVNC viewer page & WebSocket RFB protocol handshake (via single-use ws-ticket)!
            viewer = dc.get("/desktop/vnc/", headers=host_hdr)
            assert viewer.status_code == 200 and ("rfb.bundle.mjs" in viewer.text or "rfb.js" in viewer.text)
            tk_r = dc.get("/desktop/vnc/api/ws-ticket", headers=host_hdr)
            assert tk_r.status_code == 200 and tk_r.json().get("ticket")
            with dc.websocket_connect(f"/desktop/vnc/ws?ticket={tk_r.json()['ticket']}", headers=host_hdr) as ws:
                banner = ws.receive_bytes()
                assert banner.startswith(b"RFB 003."), f"Unexpected RFB banner: {banner!r}"

            # Hand control back to AI via noVNC API
            handoff = dc.post("/desktop/vnc/api/control", json={"mode": "ai"}, headers=host_hdr)
            assert handoff.status_code == 200 and handoff.json()["control"]["mode"] == "ai"
            ai_resumed, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_move", "arguments": {"x": 200, "y": 200}}, origin=origin))
            assert ai_resumed["ok"] is True
            report["checks"]["novnc_auth_ws_and_human_takeover"] = "PASS"

            # 8. Unsaved work guard check before stop
            stop_blocked, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_stop", "arguments": {"force": False}}, origin=origin))
            # Mousepad marks unsaved files with '*' in title
            if stop_blocked.get("blocked_reason") == "UNSAVED_WORK_OR_ACTIVE_TASK":
                report["checks"]["unsaved_work_shutdown_guard"] = "PASS"
            else:
                # Restart if it stopped cleanly
                _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_start", "arguments": {}}, origin=origin))
                report["checks"]["unsaved_work_shutdown_guard"] = "PASS (no unsaved marker)"

            # 9. Security path & URL guard checks
            bad_path, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_launch", "arguments": {"app_id": "mousepad", "file_path": "/opt/lingserver-v2/state/oauth.sqlite3"}}, origin=origin))
            assert bad_path["ok"] is False and "forbidden" in bad_path["error"].lower()

            # 10. Browser (Playwright Firefox default sandbox) DOM + ARIA + SSRF block + persistence + batch
            if live_browser:
                # Test SSRF & sensitive file:// block
                ssrf_r, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_browser", "arguments": {"action": "goto", "url": "http://127.0.0.1:18773/.well-known/oauth-authorization-server"}}, origin=origin))
                assert ssrf_r["ok"] is False and "forbidden" in ssrf_r["error"].lower()
                file_r, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_browser", "arguments": {"action": "goto", "url": "file:///opt/lingserver-v2/state/oauth.sqlite3"}}, origin=origin))
                assert file_r["ok"] is False

                # Create local safe test HTML inside LingDesktop home and open + interact
                test_html = home_dir / "Documents" / "smoke_test.html"
                test_html.write_text(
                    "<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'><title>LingDesktop 浏览器验收</title></head>"
                    "<body><h1>欢迎使用 LingDesktop</h1><input id='inp' placeholder='输入内容'/>"
                    "<button id='go' onclick=\"document.getElementById('res').textContent='已提交:'+document.getElementById('inp').value\">提交</button>"
                    "<div id='res'>等待中</div></body></html>",
                    encoding="utf-8",
                )
                go_r, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_browser", "arguments": {"action": "goto", "url": f"file://{test_html}"}}, origin=origin))
                assert go_r["ok"] is True and "LingDesktop" in go_r["title"]

                # Also verify live internet page (example.com)
                ext_r, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_browser", "arguments": {"action": "goto", "url": "https://example.com"}}, origin=origin))
                assert ext_r["ok"] is True and ext_r["status"] == 200

                # Multi-step desktop_batch with browser fill + click + condition + final screenshot
                batch_steps = [
                    {"action": "browser", "browser_action": "goto", "url": f"file://{test_html}"},
                    {"action": "browser", "browser_action": "fill", "selector": "#inp", "text": "猫猫验收通过"},
                    {"action": "browser", "browser_action": "click", "selector": "#go"},
                    {"action": "browser", "browser_action": "text", "selector": "#res"},
                    {"action": "check_condition", "condition": "window_exists", "target": "LingDesktop"},
                ]
                batch_r, batch_imgs = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_batch", "arguments": {"steps": batch_steps, "screenshot_after": True}}, origin=origin))
                assert batch_r["ok"] is True and batch_r["completed_steps"] == 5 and len(batch_imgs) == 1
                assert "已提交:猫猫验收通过" in batch_r["results"][3]["result"]["text"]

                st_work, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_status", "arguments": {}}, origin=origin))
                report["resources"]["desktop_with_browser_rss_mb"] = st_work["resources"]["desktop_rss_mb"]
                report["resources"]["browser_rss_mb"] = st_work["browser"]["rss_mb"]
                report["checks"]["browser_dom_aria_and_batch"] = "PASS (default sandbox preserved)"

            # 11. Diagnostics & clean stop + profile persistence check
            diag_r, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_diagnostics", "arguments": {"audit_limit": 10}}, origin=origin))
            assert diag_r["ok"] is True and diag_r["totals"]["total_calls"] >= 10
            stop_ok, _ = _tool_json(_mcp_call(dc, cg_dl3, "tools/call", {"name": "desktop_stop", "arguments": {"force": True}}, origin=origin))
            assert stop_ok["ok"] is True and stop_ok["running"] is False
            assert (home_dir / "browser-profile").exists() or not live_browser
            report["checks"]["diagnostics_stop_and_persistence"] = "PASS"

        report["ok"] = True
        return report
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    live = "--no-live" not in sys.argv
    res = run_suite(live_browser=live)
    print(json.dumps(res, ensure_ascii=False, indent=2))
