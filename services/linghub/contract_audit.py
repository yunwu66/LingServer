"""Automated MCP contract & compatibility audit for LingHub + LingServer + LingBili + LingDesktop.

Verifies:
- Authoritative tool counts and zero cross-module name collisions
- Removal of legacy Phase 0 tools (v2_extension_call, v2_release_*)
- Presence of desktop_upload, desktop_wallpaper, v2_status, and Phase 1 backup_id/tier params
- Valid inputSchema, absence of broken legacy outputSchema, and explicit ToolAnnotations
- Runtime CallToolResult contracts (structuredContent, ImageContent separation, isError=True on faults,
  ChatGPT top-level 'content' envelope wrapping vs Gemini/Claude unwrapped responses)
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from mcp import types as mcp_types
from starlette.testclient import TestClient

REMOVED_LEGACY_TOOLS = frozenset({
    "v2_extension_call",
    "v2_release_build",
    "v2_release_status",
    "v2_release_deploy",
    "v2_release_rollback",
})
EXPECTED_COUNTS = {
    "linghub": 4,
    "lingserver": 60,
    "lingbili": 23,
    "lingdesktop": 26,
}

_INSPECT_SNIPPET = r"""
import asyncio, json, os, sys, tempfile
from pathlib import Path
from mcp.server.fastmcp import FastMCP
from mcp.types import TextContent, ImageContent

mode = sys.argv[1]
app_dir = sys.argv[2]
oauth_dir = sys.argv[3]
for p in (oauth_dir, app_dir):
    if p and p not in sys.path:
        sys.path.insert(0, p)

captured = []
orig_init = FastMCP.__init__
def hook(self, *a, **kw):
    orig_init(self, *a, **kw)
    captured.append(self)
FastMCP.__init__ = hook

with tempfile.TemporaryDirectory(prefix="contract-mod-") as td:
    root = Path(td)
    os.environ["LING_OAUTH_DB"] = str(root / "oauth.sqlite3")
    os.environ["LING_ORIGIN"] = "https://t-eqf4pcxs.go.altare.global"
    os.environ["LING_OAUTH_APP_DIR"] = oauth_dir
    if mode == "lingserver":
        os.environ["LING_WORKSPACE_DB"] = str(root / "workspace.sqlite3")
        os.environ["LING_MANAGED_SERVICES_CONFIG"] = str(root / "empty-registry.json")
        os.environ["LING_GITHUB_BACKUP_REPO"] = str(root / "empty-repo")
        os.environ["LING_OAUTH_ISSUERS_FILE"] = str(Path(oauth_dir) / "oauth-issuers.json")
        import server
        server.build_app()
    elif mode == "lingbili":
        os.environ["LING_BILI_STATE_DIR"] = str(root / "state")
        os.environ["LING_BILI_CACHE_DIR"] = str(root / "cache")
        os.environ["LING_BILI_DB"] = str(root / "state" / "bili.sqlite3")
        os.environ["LING_BILI_ENV"] = str(root / "state" / "bili.env")
        os.environ["LING_BILI_CRED_FILE"] = str(root / "state" / "cred.json")
        import lingbili_server
        lingbili_server.build_app()
    elif mode == "lingdesktop":
        sd = root / "state"
        sd.mkdir(parents=True, exist_ok=True)
        (sd / "lingdesktop.env").write_text(
            "LING_DESKTOP_SESSION_SECRET=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n"
            "LING_DESKTOP_VNC_PASSWORD_HASH=00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n",
            encoding="utf-8",
        )
        os.environ["LING_DESKTOP_BASE_DIR"] = str(root)
        os.environ["LING_DESKTOP_APP_DIR"] = app_dir
        os.environ["LING_DESKTOP_STATE_DIR"] = str(sd)
        os.environ["LING_DESKTOP_HOME_DIR"] = str(root / "home")
        os.environ["LING_DESKTOP_RUNTIME_DIR"] = str(root / "runtime")
        os.environ["LING_DESKTOP_CACHE_DIR"] = str(root / "cache")
        os.environ["LING_DESKTOP_LOG_DIR"] = str(root / "log")
        os.environ["LING_DESKTOP_ENV"] = str(sd / "lingdesktop.env")
        os.environ["LING_DESKTOP_DB"] = str(sd / "desktop.sqlite3")
        import lingdesktop_server
        lingdesktop_server.build_app()
    else:
        raise ValueError(mode)

    m = captured[-1]
    tools = asyncio.run(m.list_tools())
    print(json.dumps([t.model_dump(mode="json", exclude_none=False) for t in tools], ensure_ascii=False))
"""


def _validate_tool_dict(mod_name: str, td: dict[str, Any]) -> None:
    name = td["name"]
    in_schema = td.get("inputSchema")
    assert isinstance(in_schema, dict) and in_schema.get("type") == "object", f"{mod_name}.{name}: bad inputSchema"
    assert isinstance(in_schema.get("properties"), dict), f"{mod_name}.{name}: missing inputSchema.properties"

    out_schema = td.get("outputSchema")
    if isinstance(out_schema, dict):
        props = out_schema.get("properties") or {}
        if set(props.keys()) == {"result"}:
            rs = props["result"]
            assert rs.get("type") != "string", f"{mod_name}.{name}: legacy string outputSchema"
            assert not (rs.get("type") == "array" and rs.get("items") == {}), (
                f"{mod_name}.{name}: untyped array outputSchema"
            )

    ann = td.get("annotations")
    assert isinstance(ann, dict), f"{mod_name}.{name}: missing annotations"
    for flag in ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint"):
        assert isinstance(ann.get(flag), bool), f"{mod_name}.{name}: annotation {flag} is {ann.get(flag)!r}"


def _inspect_module_tools(mode: str, py_bin: str, app_dir: Path, oauth_dir: Path) -> list[dict[str, Any]]:
    proc = subprocess.run(
        [py_bin, "-B", "-c", _INSPECT_SNIPPET, mode, str(app_dir), str(oauth_dir)],
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )
    return json.loads(proc.stdout)


def run_audit(stage_root: Path | None = None, *, live: bool = False) -> dict[str, Any]:
    if stage_root is not None:
        hub_dir = stage_root / "linghub" / "app"
        srv_dir = stage_root / "lingserver-v2" / "app"
        bili_dir = stage_root / "lingbili" / "app"
        desk_dir = stage_root / "lingdesktop" / "app"
    else:
        hub_dir = Path("/opt/linghub/app")
        srv_dir = Path("/opt/lingserver-v2/app")
        bili_dir = Path("/opt/lingbili/app")
        desk_dir = Path("/opt/lingdesktop/app")

    srv_py = "/opt/lingserver-v2/venv/bin/python"
    bili_py = "/opt/lingbili/venv/bin/python"
    desk_py = "/opt/lingdesktop/venv/bin/python"

    if stage_root and (stage_root / "linghub" / "linghub_server.py").exists():
        hub_dir, srv_dir, bili_dir, desk_dir = (stage_root / n for n in ("linghub","lingserver-v2","lingbili","lingdesktop"))
        srv_py = bili_py = desk_py = sys.executable
    for p in (srv_dir, hub_dir):
        sp = str(p)
        if sp not in sys.path:
            sys.path.insert(0, sp)

    from mcp_compat import make_error_result, make_tool_result, normalize_call_result, sanitize_tool_schema

    srv_tools = _inspect_module_tools("lingserver", srv_py, srv_dir, srv_dir)
    bili_tools = _inspect_module_tools("lingbili", bili_py, bili_dir, srv_dir)
    desk_tools = _inspect_module_tools("lingdesktop", desk_py, desk_dir, srv_dir)

    # Also build LingHub tool list and run runtime checks inside an isolated temp environment
    # BEFORE importing oauth / linghub_server / server so env vars bind cleanly.
    with tempfile.TemporaryDirectory(prefix="contract-run-") as td:
        root = Path(td)
        os.environ["LING_OAUTH_APP_DIR"] = str(srv_dir)
        os.environ["LING_OAUTH_DB"] = str(root / "oauth.sqlite3")
        os.environ["LING_WORKSPACE_DB"] = str(root / "workspace.sqlite3")
        os.environ["LING_MANAGED_SERVICES_CONFIG"] = str(root / "empty-registry.json")
        os.environ["LING_GITHUB_BACKUP_REPO"] = str(root / "empty-repo")
        os.environ["LING_ORIGIN"] = "https://t-eqf4pcxs.go.altare.global"
        os.environ["LING_REDIRECTS"] = "http://127.0.0.1:4173/oauth/callback"
        os.environ["LING_GEMINI_DCR"] = "1"
        os.environ["LING_OAUTH_ISSUERS_FILE"] = str(srv_dir / "oauth-issuers.json")

        from config import load_hub_config
        import linghub_server
        import oauth
        import server
        from workspace import transaction

        cfg = load_hub_config(hub_dir / "hub-modules.json")
        hub_tools = [
            linghub_server.collaboration.tool().model_dump(mode="json", exclude_none=False),
            linghub_server._build_hub_modules_tool(cfg).model_dump(mode="json", exclude_none=False),
            linghub_server._build_hub_batch_tool().model_dump(mode="json", exclude_none=False),
            linghub_server._build_hub_job_tool().model_dump(mode="json", exclude_none=False),
        ]

        by_mod = {
            "linghub": hub_tools,
            "lingserver": srv_tools,
            "lingbili": bili_tools,
            "lingdesktop": desk_tools,
        }

        seen: dict[str, str] = {}
        for mod_name, tools in by_mod.items():
            assert len(tools) == EXPECTED_COUNTS[mod_name], (
                f"{mod_name} expected {EXPECTED_COUNTS[mod_name]} tools, got {len(tools)}"
            )
            for td_item in tools:
                name = td_item["name"]
                assert name not in REMOVED_LEGACY_TOOLS, f"Legacy tool leaked: {name}"
                assert name not in seen, f"Duplicate tool '{name}' in {seen[name]} and {mod_name}"
                seen[name] = mod_name
                _validate_tool_dict(mod_name, td_item)
                # Also verify ChatGPT sanitization drops outputSchema cleanly
                san = sanitize_tool_schema(mcp_types.Tool.model_validate(td_item), client_family="chatgpt")
                assert san.outputSchema is None, f"ChatGPT outputSchema not stripped for {name}"

        srv_map = {t["name"]: t for t in srv_tools}
        desk_map = {t["name"]: t for t in desk_tools}
        bili_map = {t["name"]: t for t in bili_tools}

        assert "v2_status" in srv_map
        for step5_tool in ("v2_files_read", "v2_files_edit", "v2_task", "v2_dev_flow"):
            assert step5_tool in srv_map, f"Step 5 tool missing: {step5_tool}"
        for legacy_ro in ("v2_health", "v2_executor_status", "v2_service_status", "v2_shell_policy"):
            assert legacy_ro in srv_map, f"Legacy status tool missing: {legacy_ro}"
        for tname in ("v2_snapshot_preview", "v2_snapshot_restore", "workspace_rollback", "svc_rollback"):
            assert "backup_id" in srv_map[tname]["inputSchema"]["properties"], f"{tname} missing backup_id"
        for tname in ("v2_backup_create", "svc_deploy"):
            assert "tier" in srv_map[tname]["inputSchema"]["properties"], f"{tname} missing tier"
        assert "desktop_upload" in desk_map and "desktop_wallpaper" in desk_map
        assert "screenshot_on_error" in desk_map["desktop_batch"]["inputSchema"]["properties"]
        assert "bili_watch" in bili_map and "bili_batch" in bili_map and "bili_account" in bili_map
        assert "keyword" in bili_map["bili_discover"]["inputSchema"]["properties"]

        # Runtime helper checks (content wrapping, ImageContent separation, error flags)
        read_ctr = make_tool_result({"ok": True, "path": "a.py", "content": "print(1)", "revision": 1})
        cg_wrapped = normalize_call_result(read_ctr, wrap_top_level_content=True)
        gm_unwrapped = normalize_call_result(read_ctr, wrap_top_level_content=False)
        assert cg_wrapped.structuredContent == {"result": {"ok": True, "path": "a.py", "content": "print(1)", "revision": 1}}
        assert json.loads(cg_wrapped.content[0].text) == cg_wrapped.structuredContent
        assert gm_unwrapped.structuredContent == {"ok": True, "path": "a.py", "content": "print(1)", "revision": 1}

        media_ctr = make_tool_result({"ok": True, "count": 1}, images=[(b"\xff\xd8\xff\xd9", "image/jpeg")])
        media_norm = normalize_call_result(media_ctr, wrap_top_level_content=True)
        assert len(media_norm.content) == 2 and isinstance(media_norm.content[1], mcp_types.ImageContent)
        assert media_norm.structuredContent == {"ok": True, "count": 1}

        err_ctr = make_error_result("bad_input", "failed")
        assert err_ctr.isError is True and err_ctr.structuredContent == {"ok": False, "error": "bad_input", "message": "failed"}

        # Runtime check for v2_status + LingServer structuredContent
        oauth.DATABASE = Path(os.environ["LING_OAUTH_DB"])
        oauth.initialize()
        origin = oauth.ORIGIN
        redirect_uri = "http://127.0.0.1:4173/oauth/callback"
        verifier = secrets.token_urlsafe(32)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")

        with TestClient(oauth.build_app(), base_url=origin, follow_redirects=False) as auth:
            with TestClient(server.build_app(), base_url=origin) as mcp_c:
                c = auth.post("/register", json={
                    "client_name": "Contract Audit",
                    "redirect_uris": [redirect_uri],
                    "token_endpoint_auth_method": "none",
                    "grant_types": ["authorization_code", "refresh_token"],
                    "response_types": ["code"],
                })
                assert c.status_code == 201, c.text
                cid = c.json()["client_id"]
                az = auth.get("/authorize", params={
                    "client_id": cid, "response_type": "code", "redirect_uri": redirect_uri,
                    "code_challenge": challenge, "code_challenge_method": "S256",
                    "state": "ca", "resource": oauth.RESOURCE, "scope": oauth.ADMIN_SCOPE,
                })
                pair_url = az.headers["location"]
                req_id = re.search(r"<code>([a-f0-9]{16})</code>", auth.get(pair_url).text)[1]
                with transaction(oauth.DATABASE, write=True) as db:
                    db.execute("UPDATE pending SET role = 'ADMIN' WHERE id = ?", (req_id,))
                ap = auth.post(pair_url, headers={"Origin": origin})
                code = parse_qs(urlsplit(ap.headers["location"]).query)["code"][0]
                tok = auth.post("/token", data={
                    "grant_type": "authorization_code", "client_id": cid,
                    "redirect_uri": redirect_uri, "code_verifier": verifier,
                    "code": code, "resource": oauth.RESOURCE,
                }).json()["access_token"]

                hdrs = {"Authorization": f"Bearer {tok}", "Accept": "application/json, text/event-stream"}
                r_st = mcp_c.post("/v2/mcp", json={
                    "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "v2_status", "arguments": {"include_processes": True, "include_services": True}},
                }, headers=hdrs).json()["result"]
                assert not r_st.get("isError"), r_st
                sc_st = r_st.get("structuredContent")
                assert isinstance(sc_st, dict) and sc_st.get("ok") is True
                assert set(["health", "executor", "service_status", "shell_policy", "processes", "services"]).issubset(sc_st.keys())

                r_list = mcp_c.post("/v2/mcp", json={
                    "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "workspace_list", "arguments": {}},
                }, headers=hdrs).json()["result"]
                assert not r_list.get("isError") and isinstance(r_list.get("structuredContent"), dict)

                r_bad = mcp_c.post("/v2/mcp", json={
                    "jsonrpc": "2.0", "id": 3, "method": "tools/call",
                    "params": {"name": "v2_status", "arguments": {"sections": ["bogus"]}},
                }, headers=hdrs).json()["result"]
                assert r_bad.get("isError") is True

    live_summary: dict[str, Any] = {}
    if live:
        import httpx
        with httpx.Client(timeout=5.0, trust_env=False) as hc:
            for label, url in (
                ("hub", "http://127.0.0.1:18778/hub/healthz"),
                ("v2", "http://127.0.0.1:18770/v2/healthz"),
                ("bili", "http://127.0.0.1:18776/bili/healthz"),
                ("desktop", "http://127.0.0.1:18777/desktop/healthz"),
            ):
                resp = hc.get(url)
                assert resp.status_code == 200 and resp.json().get("ok") is True, (label, resp.status_code)
                live_summary[label] = resp.json()

    return {
        "ok": True,
        "counts": {k: len(v) for k, v in by_mod.items()},
        "total_tools": sum(len(v) for v in by_mod.values()),
        "live": live_summary,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=None, help="Staged root containing linghub/lingserver-v2/lingbili/lingdesktop")
    parser.add_argument("--live", action="store_true", help="Also verify local live health endpoints")
    args = parser.parse_args()
    res = run_audit(stage_root=args.root, live=args.live)
    print(json.dumps(res, ensure_ascii=False))
    print("CONTRACT_AUDIT_ALL_PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
