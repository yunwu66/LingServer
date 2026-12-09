"""End-to-end isolated smoke & regression tests for LingBili v2 MCP + multi-resource OAuth tiering."""
from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re
import secrets
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from starlette.testclient import TestClient

logging.getLogger("httpx").setLevel(logging.WARNING)


def exercise(live_bili: bool = False):
    import oauth
    import server as ling_server
    import lingbili_server
    from workspace import transaction

    redirect_uri = "http://127.0.0.1:4173/oauth/callback"
    origin = oauth.ORIGIN
    ling_res = oauth.RESOURCE
    bili_res = oauth.BILI_RESOURCE

    verifier = secrets.token_urlsafe(45)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")

    with TestClient(oauth.build_app(), base_url=origin, follow_redirects=False) as auth:
        with TestClient(ling_server.build_app(), base_url=origin) as ling_mcp:
            with TestClient(lingbili_server.build_app(), base_url=origin) as bili_mcp:
                # 1. Health & RFC 9728 Protected Resource Metadata
                hz = bili_mcp.get("/bili/healthz")
                assert hz.status_code == 200 and hz.json()["ok"] is True and hz.json()["version"] == "2.0", hz.text
                disc = bili_mcp.get("/.well-known/oauth-protected-resource/bili/mcp")
                assert disc.status_code == 200, disc.text
                assert disc.json()["resource"] == bili_res, disc.json()
                assert set(disc.json()["scopes_supported"]) == set(oauth.BILI_SCOPES), disc.json()

                headers = {"Accept": "application/json, text/event-stream"}

                def rpc(client, path, method, params=None, token=None):
                    req = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}
                    ah = {"Authorization": f"Bearer {token}"} if token else {}
                    return client.post(path, json=req, headers={**headers, **ah})

                # Unauthenticated rejected & recorded in diagnostics
                assert rpc(bili_mcp, "/bili/mcp", "tools/list").status_code == 401
                assert rpc(bili_mcp, "/bili/mcp", "tools/list", token="bogus-invalid-token").status_code == 401

                # Register client
                reg = {
                    "client_name": "LingBili v2 Smoke Client",
                    "redirect_uris": [redirect_uri],
                    "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                }
                c_resp = auth.post("/register", json=reg)
                assert c_resp.status_code == 201, c_resp.text
                client_id = c_resp.json()["client_id"]

                # Mixed scope rejected
                mixed = auth.get("/authorize", params={
                    "client_id": client_id, "response_type": "code", "redirect_uri": redirect_uri,
                    "code_challenge": challenge, "code_challenge_method": "S256",
                    "resource": bili_res, "scope": "bili:browse ling:observe",
                })
                assert mixed.status_code in (302, 303, 400), mixed.text
                if mixed.status_code in (302, 303):
                    assert "error=invalid_scope" in mixed.headers.get("location", ""), mixed.headers

                # Wrong resource + scope combo rejected
                mismatch = auth.get("/authorize", params={
                    "client_id": client_id, "response_type": "code", "redirect_uri": redirect_uri,
                    "code_challenge": challenge, "code_challenge_method": "S256",
                    "resource": bili_res, "scope": "ling:observe",
                })
                assert mismatch.status_code in (302, 303, 400), mismatch.text
                if mismatch.status_code in (302, 303):
                    assert "error=invalid_scope" in mismatch.headers.get("location", ""), mismatch.headers

                def do_auth(role, target_resource, scopes, wrong_role_check=None):
                    params = {
                        "client_id": client_id, "response_type": "code", "redirect_uri": redirect_uri,
                        "code_challenge": challenge, "code_challenge_method": "S256",
                        "state": "s1", "resource": target_resource,
                    }
                    if scopes is not None:
                        params["scope"] = " ".join(scopes)
                    a = auth.get("/authorize", params=params)
                    assert a.status_code in (302, 303, 307), a.text
                    pair_url = a.headers["location"]
                    page = auth.get(pair_url)
                    assert page.status_code == 200
                    req_id = re.search(r"<code>([a-f0-9]{16})</code>", page.text)[1]

                    if wrong_role_check:
                        with transaction(oauth.DATABASE, write=True) as db:
                            db.execute("UPDATE pending SET role = ? WHERE id = ?", (wrong_role_check, req_id))
                        bad = auth.post(pair_url, headers={"Origin": origin})
                        assert bad.status_code == 403, f"Expected 403 for wrong role {wrong_role_check}, got {bad.status_code}"

                    with transaction(oauth.DATABASE, write=True) as db:
                        db.execute("UPDATE pending SET role = ? WHERE id = ?", (role, req_id))
                    done = auth.post(pair_url, headers={"Origin": origin})
                    assert done.status_code == 303, done.text
                    qs = parse_qs(urlsplit(done.headers["location"]).query)
                    code = qs["code"][0]
                    exchange = {
                        "grant_type": "authorization_code",
                        "client_id": client_id,
                        "redirect_uri": redirect_uri,
                        "code_verifier": verifier,
                        "code": code,
                    }
                    other_res = ling_res if target_resource == bili_res else bili_res
                    bad_ex = auth.post("/token", data={**exchange, "resource": other_res})
                    assert bad_ex.status_code == 400, bad_ex.text

                    tok = auth.post("/token", data={**exchange, "resource": target_resource})
                    assert tok.status_code == 200, tok.text
                    return tok.json()

                # 2. Mint tiered LingBili tokens + LingServer L3 token
                bl1 = do_auth("BL1", bili_res, oauth.BILI_SCOPES, wrong_role_check="L3")
                assert set(bl1["scope"].split()) == {oauth.BILI_BROWSE}, bl1

                bl2 = do_auth("BL2", bili_res, oauth.BILI_SCOPES)
                assert set(bl2["scope"].split()) == {oauth.BILI_BROWSE, oauth.BILI_WATCH}, bl2

                b0 = do_auth("B0", bili_res, [oauth.BILI_READ])
                assert oauth.BILI_STATE not in b0["scope"].split() and oauth.BILI_DM not in b0["scope"].split(), b0

                bl3_state = do_auth("BL3-state", bili_res, oauth.BILI_SCOPES)
                assert oauth.BILI_STATE in bl3_state["scope"].split() and oauth.BILI_DM not in bl3_state["scope"].split(), bl3_state

                # Simulate ChatGPT requesting only legacy `bili:read` while owner approves `BL3`
                bl3 = do_auth("BL3", bili_res, [oauth.BILI_READ])
                assert set(bl3["scope"].split()) == set(oauth.BILI_SCOPES), bl3

                l3 = do_auth("L3", ling_res, oauth.SCOPES, wrong_role_check="BL3")

                # 3. Cross-resource isolation checks
                for tk in (bl1, bl2, b0, bl3_state, bl3):
                    assert rpc(ling_mcp, "/v2/mcp", "tools/list", token=tk["access_token"]).status_code == 401
                assert rpc(bili_mcp, "/bili/mcp", "tools/list", token=l3["access_token"]).status_code == 401

                # Refresh cannot cross resources and cannot self-escalate
                assert auth.post("/token", data={
                    "grant_type": "refresh_token", "client_id": client_id,
                    "refresh_token": bl1["refresh_token"], "resource": ling_res,
                }).status_code == 400
                assert auth.post("/token", data={
                    "grant_type": "refresh_token", "client_id": client_id,
                    "refresh_token": bl1["refresh_token"], "resource": bili_res,
                    "scope": f"{oauth.BILI_BROWSE} {oauth.BILI_DM}",
                }).status_code == 400
                ref_bl1 = auth.post("/token", data={
                    "grant_type": "refresh_token", "client_id": client_id,
                    "refresh_token": bl1["refresh_token"], "resource": bili_res,
                })
                assert ref_bl1.status_code == 200, ref_bl1.text
                bl1_tok = ref_bl1.json()["access_token"]

                # 4. Tools list + Behavior Annotations verification (22 tools)
                tools = rpc(bili_mcp, "/bili/mcp", "tools/list", token=bl3["access_token"]).json()["result"]["tools"]
                by_name = {t["name"]: t for t in tools}
                expected_read_only = {
                    "bili_resolve_url",
                    "bili_recommend", "bili_discover", "bili_search", "bili_user_videos", "bili_video_info",
                    "bili_watch", "bili_batch", "bili_subtitle", "bili_subtitle_full", "bili_frames", "bili_cover",
                    "bili_comments", "bili_replies", "bili_danmaku",
                    "bili_followings", "bili_favorites", "bili_history", "bili_status", "bili_diagnostics",
                }
                expected_write = {"bili_watch_state", "bili_notify_owner"}
                assert set(by_name) == (expected_read_only | expected_write), f"Mismatch tools: {set(by_name) ^ (expected_read_only | expected_write)}"

                for name in expected_read_only:
                    ann = by_name[name].get("annotations") or {}
                    assert ann.get("readOnlyHint") is True, f"{name} must be readOnlyHint=True: {ann}"
                    assert ann.get("destructiveHint") is False, f"{name} must be destructiveHint=False: {ann}"
                    assert ann.get("idempotentHint") is True, f"{name} idempotentHint: {ann}"
                    expected_ow = (name != "bili_diagnostics")
                    assert ann.get("openWorldHint") is expected_ow, f"{name} openWorldHint: {ann}"

                for name in expected_write:
                    ann = by_name[name].get("annotations") or {}
                    assert ann.get("readOnlyHint") is False, f"{name} must NEVER masquerade as read-only: {ann}"
                    assert ann.get("destructiveHint") is False, f"{name} destructiveHint: {ann}"

                # 5. Tiered Permission Enforcement Matrix
                def call_tool(name, arguments, tok):
                    return rpc(bili_mcp, "/bili/mcp", "tools/call", {"name": name, "arguments": arguments}, token=tok).json()["result"]

                # BL1 denied L2 & L3
                for denied_call in (
                    ("bili_watch", {"bvid": "BV1xx411c7mD"}),
                    ("bili_batch", {"bvids": ["BV1xx411c7mD"]}),
                    ("bili_subtitle_full", {"bvid": "BV1xx411c7mD"}),
                    ("bili_replies", {"bvid": "BV1xx411c7mD", "rpid": 1}),
                    ("bili_status", {}),
                    ("bili_diagnostics", {}),
                    ("bili_watch_state", {"action": "list"}),
                    ("bili_notify_owner", {"message": "hi"}),
                ):
                    r = call_tool(denied_call[0], denied_call[1], bl1_tok)
                    assert r.get("isError") is True, f"BL1 should be denied {denied_call[0]}: {r}"

                # BL2 denied L3
                for denied_call in (
                    ("bili_status", {}),
                    ("bili_diagnostics", {}),
                    ("bili_watch_state", {"action": "list"}),
                    ("bili_notify_owner", {"message": "hi"}),
                ):
                    r = call_tool(denied_call[0], denied_call[1], bl2["access_token"])
                    assert r.get("isError") is True, f"BL2 should be denied {denied_call[0]}: {r}"

                # B0 / BL3-ro allowed L3 read-only, denied watch_state write & DM
                st_b0 = json.loads(call_tool("bili_status", {}, b0["access_token"])["content"][0]["text"])
                assert st_b0["ok"] is True, st_b0
                ws_list = json.loads(call_tool("bili_watch_state", {"action": "list"}, b0["access_token"])["content"][0]["text"])
                assert ws_list["ok"] is True, ws_list
                assert call_tool("bili_watch_state", {"action": "mark", "bvid": "BV1xx411c7mD"}, b0["access_token"]).get("isError") is True
                assert call_tool("bili_notify_owner", {"message": "hi"}, b0["access_token"]).get("isError") is True

                # BL3-state allowed watch_state write, denied DM
                r_mark = json.loads(call_tool(
                    "bili_watch_state",
                    {"action": "mark", "bvid": "BV1xx411c7mD", "status": "watching", "progress_sec": 42.5, "title": "test", "note": "good"},
                    bl3_state["access_token"],
                )["content"][0]["text"])
                assert r_mark["ok"] is True
                r_get = json.loads(call_tool("bili_watch_state", {"action": "get", "bvid": "BV1xx411c7mD"}, b0["access_token"])["content"][0]["text"])
                assert r_get["item"]["progress_sec"] == 42.5
                r_clr = json.loads(call_tool("bili_watch_state", {"action": "clear", "bvid": "BV1xx411c7mD"}, bl3_state["access_token"])["content"][0]["text"])
                assert r_clr["deleted"] is True
                assert call_tool("bili_notify_owner", {"message": "hi"}, bl3_state["access_token"]).get("isError") is True

                # BL3 reaches notify_owner cleanly (fails only because OWNER_UID=0 in test env)
                dm_no_owner = json.loads(call_tool("bili_notify_owner", {"message": "hi"}, bl3["access_token"])["content"][0]["text"])
                assert dm_no_owner["ok"] is False and "LING_BILI_OWNER_UID" in dm_no_owner["error"], dm_no_owner

                # 5b. bili_resolve_url L1 offline parsing & security boundary checks
                res_direct = json.loads(call_tool("bili_resolve_url", {"share_text": "【分享】https://www.bilibili.com/video/BV1xx411c7mD?p=2&t=45"}, bl1_tok)["content"][0]["text"])
                assert res_direct["ok"] is True and res_direct["bvid"] == "BV1xx411c7mD" and res_direct.get("page") == 2 and res_direct.get("start_sec") == 45.0, res_direct
                res_av = json.loads(call_tool("bili_resolve_url", {"share_text": "https://www.bilibili.com/video/av170001"}, bl1_tok)["content"][0]["text"])
                assert res_av["ok"] is True and res_av["bvid"].startswith("BV1"), res_av
                for bad_input in (
                    "https://127.0.0.1:18776/bili/healthz",
                    "https://example.com/video/foo",
                    "https://user:pass@b23.tv/NblXKhA",
                    "https://b23.tv:8443/NblXKhA",
                    "a" * 5000,
                ):
                    r_bad = json.loads(call_tool("bili_resolve_url", {"share_text": bad_input}, bl1_tok)["content"][0]["text"])
                    assert r_bad["ok"] is False, f"Should reject unsafe URL {bad_input}: {r_bad}"

                # 6. Legacy `["bili:read"]`-only token compatibility check
                legacy_secret = secrets.token_urlsafe(32)
                with transaction(oauth.DATABASE, write=True) as db:
                    oauth.store(
                        db, "access", legacy_secret, client_id, int(time.time()) + 300,
                        {"scopes": [oauth.BILI_READ], "resource": bili_res},
                        family="legacy-fam",
                    )
                assert json.loads(call_tool("bili_status", {}, legacy_secret)["content"][0]["text"])["ok"] is True
                assert call_tool("bili_watch_state", {"action": "mark", "bvid": "BV1xx411c7mD"}, legacy_secret).get("isError") is True
                assert call_tool("bili_notify_owner", {"message": "hi"}, legacy_secret).get("isError") is True

                # Revocation check
                revoke_resp = auth.post("/revoke", data={"client_id": client_id, "token": legacy_secret})
                assert revoke_resp.status_code == 200, revoke_resp.text
                assert rpc(bili_mcp, "/bili/mcp", "tools/list", token=legacy_secret).status_code == 401

                # 6b. Owner-trusted reconnect auto-approval (without weakening unknown clients or cross-resource boundary)
                with transaction(oauth.DATABASE, write=True) as db:
                    db.execute(
                        "INSERT INTO auto_approve_rules VALUES (?, 'client_id', ?, ?, 'BL3', ?, 'smoke')",
                        ("smoke-bili-rule", client_id, bili_res, int(time.time())),
                    )
                auto_a = auth.get("/authorize", params={
                    "client_id": client_id, "response_type": "code", "redirect_uri": redirect_uri,
                    "code_challenge": challenge, "code_challenge_method": "S256",
                    "state": "auto1", "resource": bili_res, "scope": oauth.BILI_READ,
                })
                assert auto_a.status_code == 302, auto_a.text
                auto_loc = auto_a.headers["location"]
                assert auto_loc.startswith(redirect_uri) and "code=" in auto_loc and "/pair/" not in auto_loc, auto_loc
                auto_code = parse_qs(urlsplit(auto_loc).query)["code"][0]
                auto_tok = auth.post("/token", data={
                    "grant_type": "authorization_code", "client_id": client_id,
                    "redirect_uri": redirect_uri, "code_verifier": verifier,
                    "code": auto_code, "resource": bili_res,
                })
                assert auto_tok.status_code == 200 and set(auto_tok.json()["scope"].split()) == set(oauth.BILI_SCOPES), auto_tok.text

                # Trusted /bili/mcp rule MUST NOT auto-approve /v2/mcp (must still require /pair/)
                cross_a = auth.get("/authorize", params={
                    "client_id": client_id, "response_type": "code", "redirect_uri": redirect_uri,
                    "code_challenge": challenge, "code_challenge_method": "S256",
                    "state": "cross1", "resource": ling_res, "scope": oauth.OBSERVE,
                })
                assert cross_a.status_code == 302 and "/pair/" in cross_a.headers["location"], cross_a.headers

                # 7. Diagnostics check (records recent calls, P50/P95, OAuth failures, scope mismatches, no secrets)
                diag = json.loads(call_tool("bili_diagnostics", {"recent_limit": 20}, bl3["access_token"])["content"][0]["text"])
                assert diag["ok"] is True, diag
                assert diag["summary"]["oauth_failures_total"] >= 2, diag["summary"]
                assert diag["summary"]["scope_mismatches_total"] >= 10, diag["summary"]
                assert diag["recent_calls_count"] >= 10, diag
                diag_raw = json.dumps(diag, ensure_ascii=False).lower()
                assert "sessdata" not in diag_raw and "bili_jct" not in diag_raw

                # 8. Optional Live Bilibili v2 Regression & Performance Check
                if live_bili:
                    # 0. Real b23.tv short link end-to-end test: resolve -> info -> watch (sub + comments)
                    r_short = json.loads(call_tool("bili_resolve_url", {"share_text": "【测试分享】 https://b23.tv/NblXKhA"}, bl3["access_token"])["content"][0]["text"])
                    assert r_short["ok"] is True and r_short["bvid"].startswith("BV1"), r_short
                    short_bv = r_short["bvid"]
                    short_info = json.loads(call_tool("bili_video_info", {"bvid": short_bv}, bl3["access_token"])["content"][0]["text"])
                    assert short_info["bvid"] == short_bv and short_info.get("title"), short_info
                    short_watch = json.loads(call_tool("bili_watch", {"bvid": short_bv, "mode": "normal"}, bl3["access_token"])["content"][0]["text"])
                    assert short_watch["ok"] is True and "subtitle" in short_watch and "comments" in short_watch, short_watch
                    print(
                        f"LIVE_SHORTLINK_OK url=https://b23.tv/NblXKhA bvid={short_bv} "
                        f"title={short_info['title'][:40]!r} "
                        f"sub_status={short_watch['subtitle'].get('subtitle_status')} "
                        f"comments={short_watch['comments'].get('returned', 0)}"
                    )

                    t0 = time.perf_counter()
                    # A. Single-call 3-video batch from popular (default no frames, <= 20KB)
                    b3_res = call_tool("bili_batch", {"source": "popular", "count": 3, "mode": "quick"}, bl3["access_token"])
                    t_b3 = round(time.perf_counter() - t0, 2)
                    assert len(b3_res["content"]) == 1, "Default bili_batch must not return images"
                    b3_text = b3_res["content"][0]["text"]
                    b3_data = json.loads(b3_text)
                    assert b3_data["ok"] is True and b3_data["succeeded"] >= 2, b3_data
                    assert len(b3_text.encode("utf-8")) <= 22000, f"bili_batch text too large: {len(b3_text.encode('utf-8'))}"

                    # B. 6-video batch with 1 intentionally invalid BV -> partial success + partial failure
                    pop_list = json.loads(call_tool("bili_discover", {"mode": "popular", "count": 6}, bl3["access_token"])["content"][0]["text"])
                    real_bvids = [v["bvid"] for v in pop_list["videos"][:5]]
                    mixed_bvids = [real_bvids[0], "NOT_A_VALID_BV", *real_bvids[1:5]]
                    t1 = time.perf_counter()
                    b6_res = call_tool("bili_batch", {"bvids": mixed_bvids, "count": 6, "mode": "quick", "max_bytes": 20000}, bl3["access_token"])
                    t_b6 = round(time.perf_counter() - t1, 2)
                    b6_text = b6_res["content"][0]["text"]
                    b6_data = json.loads(b6_text)
                    assert b6_data["succeeded"] >= 4 and b6_data["failed"] >= 1, b6_data
                    assert len(b6_text.encode("utf-8")) <= 24000, f"6-video batch too large: {len(b6_text.encode('utf-8'))}"

                    # C. One-stop bili_watch (normal, no frames) + frames on demand
                    first_bv = real_bvids[0]
                    t2 = time.perf_counter()
                    w_res = call_tool("bili_watch", {"bvid": first_bv, "mode": "normal"}, bl3["access_token"])
                    t_w = round(time.perf_counter() - t2, 2)
                    assert len(w_res["content"]) == 1, "Default bili_watch must not include images"
                    w_data = json.loads(w_res["content"][0]["text"])
                    assert w_data["ok"] is True and w_data["video"]["bvid"] == first_bv, w_data
                    assert "comments" in w_data and len(w_data["comments"]["items"]) >= 1, w_data

                    # D. bili_replies on a comment with reply_count > 0
                    target_rpid = 0
                    for c in w_data["comments"]["items"]:
                        if int(c.get("reply_count") or 0) > 0:
                            target_rpid = int(c["rpid"])
                            break
                    replies_ok = False
                    if target_rpid:
                        rep_data = json.loads(call_tool("bili_replies", {"bvid": first_bv, "rpid": target_rpid, "sort": "hot", "limit": 5}, bl3["access_token"])["content"][0]["text"])
                        assert rep_data.get("rpid") == target_rpid and "replies" in rep_data, rep_data
                        replies_ok = True

                    # E. bili_subtitle_full continuation test on any video with subtitles
                    sub_tested = False
                    for bv in real_bvids:
                        s1 = json.loads(call_tool("bili_subtitle_full", {"bvid": bv, "max_bytes": 1200}, bl3["access_token"])["content"][0]["text"])
                        if s1.get("has_subtitle"):
                            assert s1["subtitle_status"] in {"complete", "excerpt"}, s1
                            if s1.get("next_cursor") is not None:
                                s2 = json.loads(call_tool("bili_subtitle_full", {"bvid": bv, "cursor": s1["next_cursor"], "max_bytes": 1200}, bl3["access_token"])["content"][0]["text"])
                                assert s2["returned_lines"] >= 1, s2
                            sub_tested = True
                            break

                    # F. On-demand frames: storyboard dedup + budget cursor + FFmpeg decode mode
                    wf_res = call_tool("bili_frames", {"bvid": first_bv, "mode": "storyboard", "count": 24, "payload_budget_kb": 64}, bl3["access_token"])
                    assert len(wf_res["content"]) >= 2 and wf_res["content"][1]["type"] == "image", wf_res["content"][0]
                    wf_meta = json.loads(wf_res["content"][0]["text"])
                    assert wf_meta["mode"] == "storyboard" and wf_meta["returned_frames"] >= 1, wf_meta
                    if wf_meta.get("next_cursor") is not None:
                        wf2 = call_tool("bili_frames", {"bvid": first_bv, "mode": "storyboard", "count": 24, "cursor": wf_meta["next_cursor"], "payload_budget_kb": 64}, bl3["access_token"])
                        wf2_meta = json.loads(wf2["content"][0]["text"])
                        assert wf2_meta["returned_frames"] >= 1 and wf2_meta["cursor"] == wf_meta["next_cursor"], wf2_meta
                    dec_res = call_tool("bili_frames", {"bvid": short_bv, "mode": "decode", "times": [5.0, 25.0], "max_width": 480, "quality": 72}, bl3["access_token"])
                    dec_meta = json.loads(dec_res["content"][0]["text"])
                    assert dec_meta["mode"] == "decode" and dec_meta["returned_frames"] == 2 and len(dec_res["content"]) == 3, dec_meta
                    print(f"LIVE_DECODE_OK bvid={short_bv} frames={dec_meta['returned_frames']} kb={dec_meta['total_image_kb']} size={dec_meta['frames'][0]['size']}")

                    diag_live = json.loads(call_tool("bili_diagnostics", {"recent_limit": 20}, bl3["access_token"])["content"][0]["text"])
                    print(
                        f"LIVE_BILI_V2_OK batch3={t_b3}s({len(b3_text.encode())}B) "
                        f"batch6_partial={t_b6}s({len(b6_text.encode())}B,ok={b6_data['succeeded']},fail={b6_data['failed']}) "
                        f"watch={t_w}s replies={replies_ok} sub_full={sub_tested} "
                        f"cache_hit_rate={diag_live['summary']['cache_hit_rate']}"
                    )

                print("LINGBILI_V2_SMOKE_ALL_PASSED")


def main():
    live = "--live" in sys.argv
    cred_override = os.environ.get("LING_BILI_SMOKE_CRED_FILE", "")
    with tempfile.TemporaryDirectory(prefix="lingbili-smoke-") as tmp:
        root = Path(tmp)
        os.environ["LING_ORIGIN"] = "http://127.0.0.1:8765"
        os.environ["LING_OAUTH_DB"] = str(root / "oauth.sqlite3")
        os.environ["LING_WORKSPACE_DB"] = str(root / "workspace.sqlite3")
        os.environ["LING_REDIRECTS"] = "http://127.0.0.1:4173/oauth/callback"
        os.environ["LING_GEMINI_DCR"] = "1"
        os.environ["LING_BILI_STATE_DIR"] = str(root / "bili-state")
        os.environ["LING_BILI_CACHE_DIR"] = str(root / "bili-cache")
        os.environ["LING_BILI_DB"] = str(root / "bili-state" / "lingbili.sqlite3")
        os.environ["LING_BILI_CRED_FILE"] = cred_override or str(root / "bili-state" / "none.json")
        os.environ["LING_BILI_OWNER_UID"] = "0"
        os.environ["LING_BILI_ENV"] = str(root / "nonexistent.env")
        exercise(live_bili=live)


if __name__ == "__main__":
    main()
