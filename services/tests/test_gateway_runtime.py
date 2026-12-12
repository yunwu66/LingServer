"""Offline reload, catalogue, delegation and bounded-state tests."""

import asyncio
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
import pytest
import pytest_asyncio

# Service entry points normally run in distinct processes and have local module names.
with (
    patch.dict(sys.modules),
    patch.object(
        sys, "path", [str(Path(__file__).resolve().parents[1] / "linghub"), *sys.path]
    ),
):
    for _name in ("config", "sessions", "audit", "delegation", "upstream"):
        sys.modules.pop(_name, None)
    import audit
    import sessions
    from config import load_hub_config
    from delegation import DelegationError, OAuthDelegationClient
    from upstream import UpstreamError, UpstreamManager


@pytest.fixture
def config(tmp_path):
    def load(**overrides):
        spec = {
            "id": "worker",
            "resource": "https://hub.local/worker",
            "trusted": True,
            "upstream_url": "http://w/mcp",
            "health_url": "http://w/health",
            **overrides,
        }
        path = tmp_path / "hub.json"
        path.write_text(json.dumps({"modules": [spec]}))
        return load_hub_config(path)

    return load


@pytest_asyncio.fixture
async def manager(config):
    upstream = UpstreamManager(config())
    try:
        yield upstream
    finally:
        await upstream.aclose()


@pytest.mark.parametrize(
    "invalid",
    [
        {"trusted": "false"},
        {"enabled": "false"},
        {"timeout_sec": "Infinity"},
        {"resource": None},
    ],
)
def test_reload_validates_before_publication(config, invalid):
    with pytest.raises((TypeError, ValueError)):
        config(**invalid)


def test_inactive_prefix_eviction(monkeypatch):
    clock = SimpleNamespace(monotonic=lambda: 0)
    monkeypatch.setattr(audit, "time", clock)
    monkeypatch.setattr(sessions, "time", clock)
    pool = sessions.SessionManager(idle_timeout_sec=60)
    limiter = audit.SlidingWindowRateLimiter(max_calls=2)
    for name in ("a", "b"):
        pool.get_or_create(name, "session")
        limiter.check_and_record(name)
    clock.monotonic = lambda: 50
    pool.get_or_create("a", "session")
    assert limiter.check_and_record("a") == (True, 0)
    assert limiter.check_and_record("a") == (False, 0)
    clock.monotonic = lambda: 61
    assert limiter.check_and_record("c") == (True, 1)
    assert set(limiter._buckets) == {"a", "c"}
    assert [s.client_id for s in pool.iter_sessions()] == ["a"]


@pytest.mark.asyncio
async def test_delegation_canonical_resource():
    client = OAuthDelegationClient(resource_aliases={"public": "internal"})

    async def request(body):
        client._client.post = AsyncMock(return_value=httpx.Response(200, json=body))
        return await client.delegate(hub_token="test", target_resource="public")

    try:
        valid = {"access_token": "test-value", "resource": "internal", "expires_in": 45}
        assert (await request(valid)).resource == "internal"
        for invalid in (
            [],
            {},
            dict(valid, resource="foreign"),
            dict(valid, expires_in=0),
            dict(valid, access_token="a b"),
        ):
            with pytest.raises(DelegationError, match="failed validation"):
                await request(invalid)
    finally:
        await client.aclose()


@pytest.mark.asyncio
async def test_parallel_catalog_publication(manager, config):
    mod = config().modules[0]
    manager._rpc_call = AsyncMock(
        side_effect=[
            {"tools": [{"name": "a", "inputSchema": {}}], "nextCursor": "more"},
            {"tools": [{"name": "b", "inputSchema": {}}]},
        ]
    )
    delegate = AsyncMock(return_value="opaque")

    async def load():
        async with manager.catalog_guard(mod):
            if manager.is_catalog_fresh(mod.id):
                return manager.get_cached_tools(mod.id)
            return await manager.discover_module_tools(mod, await delegate())

    results = await asyncio.gather(*(load() for _ in range(32)))
    assert all([t.name for t in r] == ["a", "b"] for r in results)
    assert delegate.await_count == 1
    assert manager._rpc_call.await_count == 2
    assert manager._rpc_call.await_args.args[-1] == {"cursor": "more"}
    manager._rpc_call = AsyncMock(return_value={"tools": [], "nextCursor": "repeat"})
    with pytest.raises(UpstreamError, match="pagination"):
        await manager.discover_module_tools(mod, "test", force=True)
    assert manager.find_tool_module("a") == "worker"
    manager.update_config(config(max_concurrency=1, upstream_url="http://changed/mcp"))
    assert manager.find_tool_module("a") is None
    with pytest.raises(UpstreamError, match="changed"):
        await manager.discover_module_tools(mod, "test")


@pytest.mark.asyncio
async def test_delayed_catalog_after_quarantine(manager, config):
    mod = config().modules[0]

    async def reload(*args):
        manager.update_config(config(trusted=False))
        return {"tools": [{"name": "stale", "inputSchema": {}}]}

    manager._rpc_call = reload
    with pytest.raises(UpstreamError, match="changed"):
        await manager.discover_module_tools(mod, "test")
    assert manager.find_tool_module("stale") is None
    assert manager._states["worker"].consecutive_failures == 0
    manager._client.get = AsyncMock()
    assert (await manager.check_module_health(config(trusted=False).modules[0]))[
        "healthy"
    ] is None
    manager._client.get.assert_not_called()


@pytest.mark.asyncio
async def test_waiting_call_after_reload(manager, config):
    mod = config().modules[0]
    manager._rpc_call = AsyncMock()
    state = manager._states["worker"]
    state.semaphore = asyncio.Semaphore(0)
    task = asyncio.create_task(
        manager.call_module_tool(
            mod=mod,
            delegated_token="test",
            client_id="test",
            session_id="s",
            tool_name="tool",
            arguments={},
        )
    )
    await asyncio.sleep(0)
    assert manager.task_snapshot()["active"]
    manager.update_config(config(trusted=False))
    state.semaphore.release()
    with pytest.raises(UpstreamError, match="changed"):
        await task
    manager._rpc_call.assert_not_called()
    assert not manager.task_snapshot()["active"]


@pytest.mark.asyncio
async def test_protocol_errors_do_not_replace_last_catalog(manager, config):
    mod = config().modules[0]
    manager._rpc_call = AsyncMock(
        side_effect=[
            {"tools": [{"name": "valid", "inputSchema": {}}]},
            {"tools": [{"name": "missing_schema"}]},
            {"content": "wrong_type"},
        ]
    )
    await manager.discover_module_tools(mod, "test")
    manager.update_config(config())
    with pytest.raises(UpstreamError) as malformed:
        await manager.discover_module_tools(mod, "test", force=True)
    assert malformed.value.code == "invalid_catalog"
    assert manager.find_tool_module("valid") == mod.id
    with pytest.raises(UpstreamError) as invalid_call:
        await manager.call_module_tool(
            mod=mod,
            delegated_token="test",
            client_id="test",
            session_id="s",
            tool_name="valid",
            arguments={},
        )
    assert invalid_call.value.code == "invalid_tool_result"
    assert manager.task_snapshot()["recent"][-1]["status"] == "error"


@pytest.mark.asyncio
async def test_cancellation_releases_module_lock(manager, config):
    mod = config().modules[0]
    entered = asyncio.Event()

    async def block():
        async with manager.catalog_guard(mod):
            entered.set()
            await asyncio.Event().wait()

    job = asyncio.create_task(block())
    await asyncio.wait_for(entered.wait(), 1)
    job.cancel()
    with pytest.raises(asyncio.CancelledError):
        await job
    async with manager.catalog_guard(mod):
        manager._rpc_call = AsyncMock(return_value={"tools": []})
        assert not await manager.discover_module_tools(mod, "test")
        assert manager.is_catalog_fresh(mod.id)
