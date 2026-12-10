"""Upstream MCP Streamable HTTP client with catalog discovery, fault isolation,
circuit breaker, concurrency control, timeout enforcement, and task status tracking.
"""
from __future__ import annotations

import asyncio
import json
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import Any

import httpx
from mcp import types as mcp_types

from audit import redact_text
from config import HubConfig, ModuleConfig


class UpstreamError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class ModuleRuntimeState:
    semaphore: asyncio.Semaphore
    consecutive_failures: int = 0
    circuit_open_until: float = 0.0
    last_error: str = ""
    last_ok_at: float = 0.0
    cached_tools: list[mcp_types.Tool] = field(default_factory=list)
    cached_at: float = 0.0
    last_health_ok: bool | None = None
    last_health_at: float = 0.0


@dataclass
class ActiveTask:
    task_id: str
    client_id: str
    session_id: str
    module_id: str
    tool_name: str
    started_at: float


def _parse_mcp_http_response(resp: httpx.Response, expected_id: str) -> dict[str, Any]:
    """Parse either application/json or text/event-stream (SSE) JSON-RPC response."""
    ctype = (resp.headers.get("content-type") or "").lower()
    if "text/event-stream" in ctype:
        last_msg: dict[str, Any] | None = None
        data_lines: list[str] = []
        for raw_line in resp.text.splitlines():
            line = raw_line.strip()
            if not line:
                if data_lines:
                    payload = "\n".join(data_lines)
                    data_lines.clear()
                    try:
                        obj = json.loads(payload)
                    except Exception:
                        continue
                    if isinstance(obj, dict):
                        last_msg = obj
                        if str(obj.get("id")) == expected_id and ("result" in obj or "error" in obj):
                            return obj
                continue
            if line.startswith("data:"):
                data_lines.append(line[5:].strip())
        if data_lines:
            try:
                obj = json.loads("\n".join(data_lines))
                if isinstance(obj, dict):
                    last_msg = obj
                    if str(obj.get("id")) == expected_id and ("result" in obj or "error" in obj):
                        return obj
            except Exception:
                pass
        if last_msg is not None:
            return last_msg
        raise UpstreamError("invalid_sse_response", "Upstream SSE stream ended without a JSON-RPC result.")

    try:
        data = resp.json()
    except Exception as exc:
        raise UpstreamError("invalid_json_response", f"Upstream returned non-JSON body: HTTP {resp.status_code}") from exc
    if not isinstance(data, dict):
        raise UpstreamError("invalid_json_response", "Upstream JSON-RPC payload must be an object.")
    return data


class UpstreamManager:
    """Manages isolated upstream MCP modules, dynamic tool discovery, and resilient forwarding."""

    def __init__(self, config: HubConfig):
        self._config = config
        self._client = httpx.AsyncClient(trust_env=False, follow_redirects=False)
        self._states: dict[str, ModuleRuntimeState] = {}
        self._tool_to_module: dict[str, str] = {}
        self._active_tasks: dict[str, ActiveTask] = {}
        self._recent_tasks: deque[dict[str, Any]] = deque(maxlen=60)
        self._sync_states()

    def _sync_states(self) -> None:
        current_ids = set(self._config.by_id.keys())
        for old_id in list(self._states.keys()):
            if old_id not in current_ids:
                self._states.pop(old_id, None)
        for mod in self._config.modules:
            if mod.id not in self._states:
                self._states[mod.id] = ModuleRuntimeState(semaphore=asyncio.Semaphore(mod.max_concurrency))
        self._rebuild_tool_index()

    def update_config(self, config: HubConfig) -> None:
        self._config = config
        self._sync_states()

    async def aclose(self) -> None:
        await self._client.aclose()

    def _rebuild_tool_index(self) -> None:
        index: dict[str, str] = {}
        for mod in self._config.modules:
            st = self._states.get(mod.id)
            if not st:
                continue
            for tool in st.cached_tools:
                if tool.name not in index:
                    index[tool.name] = mod.id
        self._tool_to_module = index

    def find_tool_module(self, tool_name: str) -> str | None:
        return self._tool_to_module.get(tool_name)

    def get_cached_tools(self, module_id: str) -> list[mcp_types.Tool]:
        st = self._states.get(module_id)
        return list(st.cached_tools) if st else []

    def is_catalog_fresh(self, module_id: str) -> bool:
        st = self._states.get(module_id)
        if not st or not st.cached_tools:
            return False
        return (time.monotonic() - st.cached_at) < self._config.catalog_ttl_sec

    def is_circuit_open(self, module_id: str) -> bool:
        st = self._states.get(module_id)
        if not st:
            return False
        return time.monotonic() < st.circuit_open_until

    def _record_success(self, module_id: str) -> None:
        st = self._states.get(module_id)
        if st:
            st.consecutive_failures = 0
            st.circuit_open_until = 0.0
            st.last_error = ""
            st.last_ok_at = time.monotonic()

    def _record_failure(self, mod: ModuleConfig, err: str) -> None:
        st = self._states.get(mod.id)
        if not st:
            return
        st.consecutive_failures += 1
        st.last_error = redact_text(err, max_chars=240)
        if st.consecutive_failures >= mod.circuit_breaker.failure_threshold:
            st.circuit_open_until = time.monotonic() + mod.circuit_breaker.cooldown_sec

    async def _rpc_call(
        self,
        mod: ModuleConfig,
        delegated_token: str,
        method: str,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        req_id = uuid.uuid4().hex[:12]
        headers = {
            "Authorization": f"Bearer {delegated_token}",
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-03-26",
        }
        payload = {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}
        resp = await self._client.post(mod.upstream_url, json=payload, headers=headers, timeout=mod.timeout_sec)

        # Fallback for stateful MCP upstreams that require initialize + Mcp-Session-Id first
        if resp.status_code in {400, 404} and "session" in resp.text.lower():
            init_id = uuid.uuid4().hex[:12]
            init_resp = await self._client.post(
                mod.upstream_url,
                json={
                    "jsonrpc": "2.0",
                    "id": init_id,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-03-26",
                        "capabilities": {},
                        "clientInfo": {"name": "LingHub", "version": "1.0.0"},
                    },
                },
                headers=headers,
                timeout=mod.timeout_sec,
            )
            if init_resp.status_code >= 400:
                raise UpstreamError(
                    f"upstream_http_{init_resp.status_code}",
                    f"Upstream '{mod.id}' initialize failed with HTTP {init_resp.status_code}",
                )
            sid = init_resp.headers.get("mcp-session-id")
            if sid:
                headers["Mcp-Session-Id"] = sid
                await self._client.post(
                    mod.upstream_url,
                    json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                    headers=headers,
                    timeout=mod.timeout_sec,
                )
                resp = await self._client.post(mod.upstream_url, json=payload, headers=headers, timeout=mod.timeout_sec)

        if resp.status_code in {401, 403}:
            raise UpstreamError(
                f"upstream_auth_{resp.status_code}",
                f"Upstream '{mod.id}' rejected delegated token with HTTP {resp.status_code}",
            )
        if resp.status_code >= 400:
            raise UpstreamError(
                f"upstream_http_{resp.status_code}",
                f"Upstream '{mod.id}' returned HTTP {resp.status_code}: {redact_text(resp.text, max_chars=200)}",
            )

        msg = _parse_mcp_http_response(resp, req_id)
        if "error" in msg and msg["error"] is not None:
            err_obj = msg["error"]
            err_msg = err_obj.get("message", str(err_obj)) if isinstance(err_obj, dict) else str(err_obj)
            raise UpstreamError("upstream_rpc_error", f"Upstream '{mod.id}' RPC error: {redact_text(err_msg, max_chars=240)}")
        result = msg.get("result")
        if not isinstance(result, dict):
            raise UpstreamError("invalid_rpc_result", f"Upstream '{mod.id}' returned invalid RPC result.")
        return result

    async def discover_module_tools(
        self,
        mod: ModuleConfig,
        delegated_token: str,
        *,
        force: bool = False,
    ) -> list[mcp_types.Tool]:
        st = self._states[mod.id]
        if not force and self.is_catalog_fresh(mod.id):
            return list(st.cached_tools)
        if not force and self.is_circuit_open(mod.id):
            if st.cached_tools:
                return list(st.cached_tools)
            raise UpstreamError("circuit_open", f"Module '{mod.id}' circuit breaker is open; retry shortly.")

        async with st.semaphore:
            try:
                result = await asyncio.wait_for(
                    self._rpc_call(mod, delegated_token, "tools/list", {}),
                    timeout=mod.timeout_sec + 2.0,
                )
                raw_tools = result.get("tools") or []
                parsed: list[mcp_types.Tool] = []
                for item in raw_tools:
                    if isinstance(item, dict):
                        parsed.append(mcp_types.Tool.model_validate(item))
                st.cached_tools = parsed
                st.cached_at = time.monotonic()
                self._record_success(mod.id)
                self._rebuild_tool_index()
                return list(parsed)
            except asyncio.TimeoutError as exc:
                self._record_failure(mod, f"tools/list timed out after {mod.timeout_sec}s")
                raise UpstreamError("upstream_timeout", f"Module '{mod.id}' tools/list timed out after {mod.timeout_sec}s.") from exc
            except UpstreamError as exc:
                if not exc.code.startswith("upstream_auth_"):
                    self._record_failure(mod, str(exc))
                raise
            except httpx.HTTPError as exc:
                self._record_failure(mod, f"HTTP transport error: {type(exc).__name__}")
                raise UpstreamError("upstream_unreachable", f"Module '{mod.id}' unreachable: {type(exc).__name__}") from exc

    async def call_module_tool(
        self,
        *,
        mod: ModuleConfig,
        delegated_token: str,
        tool_name: str,
        arguments: dict[str, Any],
        client_id: str,
        session_id: str,
    ) -> mcp_types.CallToolResult:
        st = self._states[mod.id]
        if self.is_circuit_open(mod.id):
            raise UpstreamError(
                "circuit_open",
                f"Module '{mod.id}' is temporarily isolated by circuit breaker due to recent failures ({st.last_error}).",
            )

        task_id = uuid.uuid4().hex[:10]
        started = time.monotonic()
        self._active_tasks[task_id] = ActiveTask(
            task_id=task_id,
            client_id=client_id,
            session_id=session_id,
            module_id=mod.id,
            tool_name=tool_name,
            started_at=started,
        )
        status = "ok"
        err_text = ""
        try:
            async with st.semaphore:
                result = await asyncio.wait_for(
                    self._rpc_call(
                        mod,
                        delegated_token,
                        "tools/call",
                        {"name": tool_name, "arguments": arguments or {}},
                    ),
                    timeout=mod.timeout_sec + 2.0,
                )
            call_result = mcp_types.CallToolResult.model_validate(result)
            self._record_success(mod.id)
            return call_result
        except asyncio.TimeoutError as exc:
            status = "timeout"
            err_text = f"Tool '{tool_name}' on module '{mod.id}' timed out after {mod.timeout_sec}s."
            self._record_failure(mod, err_text)
            raise UpstreamError("upstream_timeout", err_text) from exc
        except UpstreamError as exc:
            status = "error"
            err_text = str(exc)
            if not exc.code.startswith("upstream_auth_"):
                self._record_failure(mod, err_text)
            raise
        except httpx.HTTPError as exc:
            status = "error"
            err_text = f"Module '{mod.id}' unreachable: {type(exc).__name__}"
            self._record_failure(mod, err_text)
            raise UpstreamError("upstream_unreachable", err_text) from exc
        finally:
            self._active_tasks.pop(task_id, None)
            self._recent_tasks.append({
                "task_id": task_id,
                "module": mod.id,
                "tool": tool_name,
                "client_id": client_id[:8],
                "session_id": session_id[:16],
                "status": status,
                "duration_ms": round((time.monotonic() - started) * 1000.0, 2),
                "error": redact_text(err_text, max_chars=160) if err_text else "",
            })

    async def check_module_health(self, mod: ModuleConfig) -> dict[str, Any]:
        st = self._states[mod.id]
        ok = False
        detail: Any = None
        if mod.health_url:
            try:
                resp = await self._client.get(mod.health_url, timeout=4.0)
                ok = resp.status_code == 200
                try:
                    detail = resp.json()
                except Exception:
                    detail = {"status_code": resp.status_code}
            except Exception as exc:
                ok = False
                detail = {"error": type(exc).__name__}
        st.last_health_ok = ok
        st.last_health_at = time.monotonic()
        return {
            "id": mod.id,
            "name": mod.name,
            "healthy": ok,
            "circuit_open": self.is_circuit_open(mod.id),
            "consecutive_failures": st.consecutive_failures,
            "cached_tool_count": len(st.cached_tools),
            "last_error": st.last_error,
            "health_detail": detail,
        }

    def task_snapshot(self) -> dict[str, Any]:
        now = time.monotonic()
        active = [
            {
                "task_id": t.task_id,
                "module": t.module_id,
                "tool": t.tool_name,
                "elapsed_ms": round((now - t.started_at) * 1000.0, 2),
            }
            for t in self._active_tasks.values()
        ]
        return {"active": active, "recent": list(self._recent_tasks)[-15:]}
