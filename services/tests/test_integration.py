"""Offline gateway-to-handler regression cases. No OAuth, network, GUI or live state."""

import asyncio
import importlib
import inspect
import json
import sys
import time
from contextlib import AsyncExitStack
from pathlib import Path
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest
from mcp import types as mt
from mcp.server.auth.provider import AccessToken

ROOT = Path(__file__).resolve().parents[1]
pytestmark = pytest.mark.asyncio


def result(body, images=None, is_error=False):
    return mt.CallToolResult(
        structuredContent=body,
        isError=is_error,
        content=[mt.TextContent(type="text", text=json.dumps(body))],
    )


def module(name, **mods):
    with (
        patch.dict(sys.modules, mods),
        patch.object(sys, "path", [str(ROOT / name), *sys.path]),
    ):
        return importlib.import_module(name + "_server")


def fake_steps(raw, **kwargs):
    return [
        NS(id=str(i), op=s["tool"], args=s.get("args", {})) for i, s in enumerate(raw)
    ]


class Parallel:
    async def submit(self, *, specs, executor, **kwargs):
        data = await asyncio.gather(*(executor(s, s.args) for s in specs))
        return NS(job_id="offline", status="done", error="", data=data)


@pytest.fixture
def shared():
    return {
        "auth_guard": NS(
            UnifiedTokenVerifier=MagicMock(),
            require_admin=lambda *a, **kw: "test",
            AuthorizationDeniedError=PermissionError,
        ),
        "oauth": NS(
            ADMIN_SCOPE="admin",
            ORIGIN="https://example.org",
            ISSUER_BY_SLUG={
                "hub": NS(
                    internal_resource="hub",
                    resource="https://example.org/hub/mcp",
                    issuer="https://example.org/oauth/hub",
                    public_origin="https://example.org",
                    resource_path="/hub/mcp",
                    label="Hub",
                )
            },
            BILI_RESOURCE="https://example.org/bili/mcp",
            DESKTOP_RESOURCE="https://example.org/desktop/mcp",
        ),
        "batch_engine": NS(
            BatchJobManager=Parallel,
            BatchStepSpec=NS,
            BatchValidationError=ValueError,
            DEFAULT_MAX_BYTES=30000,
            DEFAULT_WAIT_SEC=10,
            format_job_payload=lambda j, **kw: {"counts": {}, "items": j.data},
            parse_and_validate_steps=fake_steps,
            evaluate_condition=lambda c, v: (True, ""),
            resolve_templates=lambda s, v: s,
        ),
        "mcp_compat": NS(
            compact_json=json.dumps,
            normalize_call_result=lambda x, **kw: x,
            make_tool_result=result,
            make_error_result=lambda c, m, **kw: result(
                {"ok": False, "error": c}, is_error=True
            ),
            sanitize_tool_schema=lambda x, **kw: x,
        ),
    }


@pytest.fixture
def app(tmp_path, shared):
    server = module("linghub", **shared)
    path = tmp_path / "modules.json"
    path.write_text(
        json.dumps(
            {
                "modules": [
                    {
                        "id": n,
                        "resource": n,
                        "upstream_url": "https://example.org/"
                        + n.removeprefix("ling")
                        + "/mcp",
                        "health_url": "http://" + n + "/health",
                        "trusted": True,
                    }
                    for n in ["lingbili", "lingdesktop", "lingserver"]
                ]
            }
        )
    )
    return server.build_app(config_path=path, audit_log_path=tmp_path / "log")


TOKEN = NS(client_id="test", token="test")


def ready(app):
    g = app.state.gateway
    for mid, st in g.upstreams._states.items():
        st.cached_tools = [
            mt.Tool(name=n, inputSchema={"type": "object"})
            for n in {
                "lingbili": ["bili_batch", "bili_watch_state"],
                "lingdesktop": ["desktop_batch", "desktop_wallpaper"],
                "lingserver": ["v2_health"],
            }[mid]
        ]
        st.cached_at = time.monotonic()
    g.upstreams._rebuild_tool_index()

    async def delegate(**kw):
        await asyncio.sleep(0)
        return NS(access_token=kw["target_resource"], expires_in=45)

    g.delegation.delegate = AsyncMock(side_effect=delegate)
    return g, g.sessions.get_or_create("test", "s")


async def batch(g, state, steps):
    return (
        await g._handle_hub_batch({"steps": steps}, TOKEN, state)
    ).structuredContent["items"]


async def test_parallel(app):
    g, s = ready(app)

    async def rpc(mod, token, *args):
        assert mod.resource == token
        return result({"ok": True}).model_dump()

    g.upstreams._rpc_call = rpc
    for repeat in (1, 2):
        out = await batch(
            g, s, [{"tool": name} for name in ["v2_health"] * 5 + ["bili_batch"] * 3]
        )
        assert all(ok for ok, *_ in out)
        assert g.delegation.delegate.await_count == repeat * 2


async def test_healthz_local(app):
    g, _s = ready(app)
    g.upstreams._client.get = AsyncMock(
        return_value=httpx.Response(200, json={"ok": True})
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        body = (await client.get("/hub/healthz")).json()
        assert body["ok"]
        assert not g.upstreams._client.get.called
        assert all(m["healthy"] is None for m in body["modules"])


async def test_health_contract(app):
    g, s = ready(app)

    async def probe(url, **kwargs):
        return httpx.Response(200, json={"ok": "lingbili" not in url})

    g.upstreams._client.get = probe
    r = await g._build_status_payload(TOKEN, s, include_health=True)
    assert [m["healthy"] for m in r["modules"]] == [False, True, True]


async def test_cancelled_call(app):
    g, _s = ready(app)
    g.upstreams._rpc_call = AsyncMock(side_effect=asyncio.CancelledError())
    with pytest.raises(asyncio.CancelledError):
        await g.upstreams.call_module_tool(
            mod=g.config.modules[0],
            delegated_token="test",
            tool_name="bili_batch",
            arguments={},
            client_id="test",
            session_id="s",
        )
    tasks = g.upstreams.task_snapshot()
    assert not tasks["active"] and tasks["recent"][-1]["status"] == "cancelled"


async def test_switch(app):
    g, s = ready(app)
    other = g.sessions.get_or_create("test", "other")

    async def change(**kw):
        return (await g._handle_hub_modules(kw, TOKEN, s)).structuredContent

    await change(action="switch", module="lingbili")
    r = await change(action="switch", mode="full")
    assert r["mode"] == "full" and len(r["loaded_modules"]) == 3
    r = await change(action="unload", module="lingdesktop")
    assert r["loaded_modules"] == ["lingbili", "lingserver"]
    assert other.mode == "full"
    assert not (await change(action="switch", mode="full", module="unknown"))["ok"]
    assert s.mode == "on_demand"


def handlers(m):
    """Register with real FastMCP while substituting only external infrastructure."""
    server = None
    factory = m.FastMCP

    def build(*args, **kwargs):
        nonlocal server
        server = factory(*args, **kwargs)
        return server

    m.FastMCP = build
    verifier = m.UnifiedTokenVerifier.return_value
    verifier.verify_token = AsyncMock(
        return_value=AccessToken(token="test", client_id="test", scopes=["admin"])
    )
    app = m.build_app()
    registry = {k: tool.fn for k, tool in server._tool_manager._tools.items()}
    registry["asgi"] = app
    return registry


@pytest.fixture
def bili(shared):
    m = module(
        "lingbili",
        **shared,
        bilibili_api=MagicMock(),
        bili_media=MagicMock(),
        bili_store=MagicMock(),
        resolve_url=MagicMock(),
    )
    c = m.BiliClient.__new__(m.BiliClient)
    c._maybe_reload_limits = lambda: None
    c.limits = {"max_batch_count": 8, "max_max_bytes": 50000}
    c.watch_video = AsyncMock(side_effect=lambda **kw: ({"ok": True}, []))
    m.BiliClient = lambda *a, **kw: c
    diagnostics = m.BiliDiagnostics()
    m.BiliDiagnostics = lambda **kw: diagnostics
    return handlers(m), diagnostics


@pytest.fixture
def desktop(shared, tmp_path):
    cfg = MagicMock(DB_PATH=tmp_path / "audit.db", AUTO_START_DESKTOP=False)
    security = MagicMock(redact_text=lambda x, **kw: x, redact_obj=lambda x, **kw: x)
    m = module(
        "lingdesktop",
        **shared,
        config=cfg,
        security=security,
        browser_manager=MagicMock(),
        desktop_manager=MagicMock(),
        vnc_proxy=MagicMock(),
    )
    m._ensure_vnc_secrets = lambda: ("", "")
    m.VncPortalManager.return_value.routes.return_value = []
    desk = m.DesktopManager.return_value
    desk._active_batch_cancel = asyncio.Event()
    desk.get_control_state.return_value = {}
    desk.start_background_tasks = AsyncMock()
    desk.shutdown = AsyncMock()
    desk.is_running.return_value = False
    desk.inspect_controls = AsyncMock(
        return_value={"ok": False, "error": "AT-SPI failed"}
    )
    m.BrowserManager.return_value.status_snapshot.return_value = {}
    d = m.DesktopAuditDiagnostics(cfg.DB_PATH)
    m.DesktopAuditDiagnostics = lambda *a, **kw: d
    with patch.dict(sys.modules, config=cfg):
        yield handlers(m), d


async def test_bili_partial_empty(bili):
    tools, _ = bili
    for cursor, expected in [(0, 1), (2, 0)]:
        r = await tools["bili_batch"](bvids=["invalid", "BV1QjkDzQEoq"], cursor=cursor)
        assert (
            r.structuredContent["ok"] and r.structuredContent["succeeded"] == expected
        )


async def test_end_to_end(app, bili, desktop):
    g, s = ready(app)

    async def rpc(mod, token, method, params):
        handlers = {"lingdesktop": desktop[0], "lingbili": bili[0]}[mod.id]
        r = await handlers[params["name"]](**params["arguments"])
        assert not r.isError
        return r.model_dump()

    g.upstreams._rpc_call = rpc
    out = await batch(
        g,
        s,
        [
            {"tool": "bili_batch", "args": {"bvids": ["invalid"]}},
            {
                "tool": "desktop_batch",
                "args": {
                    "steps": [{"id": "bad", "action": "inspect"}, {"action": "wait"}]
                },
            },
        ],
    )
    assert [x[0] for x in out] == [False, False]
    assert out[0][1]["failed"] == 1
    assert (
        out[1][1]["completed_steps"] == 1
        and out[1][1]["diagnostics"]["failed_step_id"] == "bad"
    )
    assert all(
        t["status"] == "biz_error" for t in g.upstreams.task_snapshot()["recent"]
    )
    assert (
        bili[1].snapshot()["summary"]["total_errors"] == desktop[1]._total_errors == 1
    )


async def test_desktop_continue(desktop):
    tools, d = desktop
    r = await tools["desktop_batch"](
        steps=[
            {"action": "inspect", "on_error": "continue"},
            {"action": "wait", "seconds": 0.05},
        ]
    )
    sc = r.structuredContent
    assert not sc["ok"] and not sc["aborted"]
    assert [step["status"] for step in sc["results"]] == ["error", "ok"]
    assert d._total_errors == 1


async def test_text_diagnostics(bili, desktop):
    x = await bili[0]["bili_watch_state"](action="unknown")
    y = await desktop[0]["desktop_wallpaper"](action="unknown")
    assert not x.structuredContent["ok"] and not y.structuredContent["ok"]
    assert (
        bili[1].snapshot()["summary"]["total_errors"] == desktop[1]._total_errors == 1
    )


async def test_wire(app, bili, desktop):
    g, s = ready(app)
    async with AsyncExitStack() as stack:
        routes = {}
        for name, fixture in [("bili", bili), ("desktop", desktop)]:
            asgi = fixture[0]["asgi"]
            inner = inspect.getclosurevars(asgi).nonlocals["inner_app"]
            await stack.enter_async_context(inner.router.lifespan_context(inner))
            routes["/" + name + "/mcp"] = httpx.ASGITransport(app=asgi)

        async def send(req):
            return await routes[req.url.path].handle_async_request(req)

        await g.upstreams._client.aclose()
        g.upstreams._client = await stack.enter_async_context(
            httpx.AsyncClient(transport=httpx.MockTransport(send))
        )
        for mod, expected in zip(g.config.modules[:2], [23, 26]):
            tools = await g.upstreams.discover_module_tools(mod, "test", force=True)
            assert len(tools) == expected
        out = await batch(
            g,
            s,
            [
                {"tool": "bili_batch", "args": {"bvids": ["invalid"]}},
                {"tool": "desktop_batch", "args": {"steps": [{"action": "inspect"}]}},
                {"tool": "bili_batch", "args": {"bvids": ["BV1QjkDzQEoq", "invalid"]}},
            ],
        )
        assert [x[0] for x in out] == [False, False, True], out
        assert out[0][2] == "all_videos_failed" and out[1][2] == "STEP_0_FAILED"
        assert out[2][1]["succeeded"] == out[2][1]["failed"] == 1


async def test_client_audit_before_wrapping(app):
    g, s = ready(app)
    s.client_family = "chatgpt"
    g._require_live_hub_token = AsyncMock(return_value=TOKEN)
    g._bind_session_context = lambda *_: s
    failure = {"ok": False, "content": "", "error": "missing"}
    g.upstreams.call_module_tool = AsyncMock(return_value=result(failure))
    handler = g.mcp_server.request_handlers[mt.CallToolRequest]

    def normalize(r, *, wrap_top_level_content):
        assert wrap_top_level_content
        return result({"result": r.structuredContent})

    with patch.dict(handler.__globals__, normalize_call_result=normalize):
        res = await handler(
            mt.CallToolRequest(
                params=mt.CallToolRequestParams(name="v2_health", arguments={})
            )
        )
    assert res.root.structuredContent == {"result": failure}
    assert not g.audit._recent[-1]["ok"] and g.audit._recent[-1]["error"] == "missing"


async def test_expired_health(app):
    g, _s = ready(app)
    mod = g.config.modules[0]
    g.upstreams._client.get = AsyncMock(
        return_value=httpx.Response(200, json={"ok": True})
    )
    assert (await g.upstreams.check_module_health(mod))["healthy"]
    g.upstreams._states[mod.id].last_health_at -= 61
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://testserver"
    ) as client:
        body = (await client.get("/hub/healthz")).json()
        assert body["modules"][0]["healthy"] is None


async def test_short_ttl(app):
    g, s = ready(app)
    g.delegation.delegate = AsyncMock(
        return_value=NS(access_token="short", expires_in=2)
    )
    g.upstreams._rpc_call = AsyncMock(return_value=result({"ok": True}).model_dump())
    out = await batch(g, s, [{"tool": "v2_health"}] * 2)
    assert all(r[0] for r in out)
    assert g.delegation.delegate.await_count == 2


@pytest.mark.parametrize("sse", [False, True])
async def test_unrelated_result(app, sse):
    g, s = ready(app)

    def respond(request):
        payload = {
            "jsonrpc": "2.0",
            "id": "some-other-request",
            "result": result({"ok": True}).model_dump(),
        }
        if sse:
            return httpx.Response(
                200,
                headers={"content-type": "text/event-stream"},
                text="data: " + json.dumps(payload) + "\n\n",
            )
        return httpx.Response(200, json=payload)

    await g.upstreams._client.aclose()
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as c:
        g.upstreams._client = c
        calls = await batch(g, s, [{"tool": "v2_health"}])
        assert not calls[0][0] and "mismatch" in calls[0][2]


async def test_sse_events(app):
    g, s = ready(app)

    def respond(request):
        req = json.loads(request.content)
        payload = {
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": result({"ok": True, "matched": True}).model_dump(),
        }
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            text='data: {"id":"other","result":{}}\n\ndata: ' + json.dumps(payload),
        )

    await g.upstreams._client.aclose()
    async with httpx.AsyncClient(transport=httpx.MockTransport(respond)) as c:
        g.upstreams._client = c
        calls = await batch(g, s, [{"tool": "v2_health"}])
        assert calls[0][0] and calls[0][1]["matched"]
