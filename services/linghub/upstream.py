"""Upstream MCP Streamable HTTP client with catalog discovery, fault isolation,
circuit breaker, concurrency control, timeout enforcement, and task status tracking.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
import uuid
from collections import deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any

import httpx
from mcp import types as mcp_types
from pydantic import ValidationError

from audit import redact_text
from config import HubConfig, ModuleConfig


class UpstreamError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class ModuleRuntimeState:
    semaphore: asyncio.Semaphore
    catalog_lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    consecutive_failures: int = 0
    circuit_open_until: float = 0.0
    last_error: str = ""
    last_ok_at: float = 0.0
    cached_tools: list[mcp_types.Tool] = field(default_factory=list)
    cached_at: float = 0.0
    catalog_fingerprint: str = ""
    last_catalog_changed: bool = False
    last_health_ok: bool | None = None
    last_health_at: float = 0.0


def compute_tools_fingerprint(tools: list[mcp_types.Tool]) -> str:
    """Compute a deterministic SHA-256 fingerprint for a list of MCP tool definitions."""
    items = []
    for tool in sorted(tools, key=lambda t: t.name):
        items.append({
            "name": tool.name,
            "description": tool.description or "",
            "inputSchema": tool.inputSchema or {},
            "outputSchema": tool.outputSchema,
            "annotations": tool.annotations.model_dump(exclude_none=True) if tool.annotations else None,
        })
    encoded = json.dumps(items, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()[:16]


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
    def matches(message: Any) -> bool:
        return (
            isinstance(message, dict)
            and message.get("id") == expected_id
            and ("result" in message or "error" in message)
        )

    ctype = (resp.headers.get("content-type") or "").lower()
    if "text/event-stream" in ctype:
        data_lines: list[str] = []
        # Flush a final event even if the producer omitted its blank terminator.
        for line in [*resp.text.splitlines(), ""]:
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip())
            elif not line.strip() and data_lines:
                payload = "\n".join(data_lines)
                data_lines.clear()
                try:
                    message = json.loads(payload)
                except ValueError:
                    continue
                if matches(message):
                    return message
        raise UpstreamError("rpc_response_mismatch", "Upstream SSE stream ended without a matching response.")

    try:
        data = resp.json()
    except ValueError as exc:
        raise UpstreamError("invalid_json_response", f"Upstream returned non-JSON body: HTTP {resp.status_code}") from exc
    if not matches(data):
        raise UpstreamError("rpc_response_mismatch", "Upstream JSON-RPC response did not match the request.")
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
        self.update_config(config)

    def update_config(self, config: HubConfig) -> None:
        # A module ID is not an identity: endpoint, admission and capacity can
        # change under the same name. Keep runtime data only for unchanged specs.
        states = {}
        for mod in config.modules:
            if self._config.by_id.get(mod.id) == mod and mod.id in self._states:
                states[mod.id] = self._states[mod.id]
            else:
                states[mod.id] = ModuleRuntimeState(semaphore=asyncio.Semaphore(mod.max_concurrency))
        self._states = states
        self._config = config
        self._rebuild_tool_index()

    def _state_for(
        self, mod: ModuleConfig, previous: ModuleRuntimeState | None = None
    ) -> ModuleRuntimeState:
        st = self._states.get(mod.id)
        if not st or self._config.by_id.get(mod.id) != mod or (previous is not None and previous is not st):
            raise UpstreamError("module_changed", f"Module '{mod.id}' changed during this request.")
        if not mod.enabled or not mod.trusted:
            raise UpstreamError("module_quarantined", f"Module '{mod.id}' has not been admitted.")
        return st

    @asynccontextmanager
    async def catalog_guard(self, mod: ModuleConfig) -> AsyncIterator[None]:
        """Serialize the freshness check, delegation and discovery, per module."""
        st = self._state_for(mod)
        async with st.catalog_lock:
            self._state_for(mod, st)
            yield

    async def aclose(self) -> None:
        await self._client.aclose()

    def _rebuild_tool_index(self) -> None:
        index: dict[str, str] = {}
        for mod in self._config.modules:
            st = self._states.get(mod.id)
            if not st or not mod.enabled or not mod.trusted:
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

    def get_module_fingerprint(self, module_id: str) -> str:
        st = self._states.get(module_id)
        return st.catalog_fingerprint if st else ""

    def get_catalog_fingerprint(self, module_ids: list[str] | tuple[str, ...] | None = None) -> str:
        ids = sorted(module_ids) if module_ids is not None else sorted(self._states.keys())
        parts = []
        for mid in ids:
            st = self._states.get(mid)
            if st and st.catalog_fingerprint:
                parts.append(f"{mid}:{st.catalog_fingerprint}")
        if not parts:
            return ""
        return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]

    def consume_catalog_changed(self, module_id: str) -> bool:
        st = self._states.get(module_id)
        if not st or not st.last_catalog_changed:
            return False
        st.last_catalog_changed = False
        return True

    def is_catalog_fresh(self, module_id: str) -> bool:
        st = self._states.get(module_id)
        if not st or not (st.cached_tools or st.catalog_fingerprint):
            return False
        return (time.monotonic() - st.cached_at) < self._config.catalog_ttl_sec

    def is_circuit_open(self, module_id: str) -> bool:
        st = self._states.get(module_id)
        if not st:
            return False
        return time.monotonic() < st.circuit_open_until

    # Results only update the state captured by the originating request. An
    # already-dispatched tool may complete after its module was reconfigured.
    @staticmethod
    def _record_success(st: ModuleRuntimeState) -> None:
        st.consecutive_failures = 0
        st.circuit_open_until = 0.0
        st.last_error = ""
        st.last_ok_at = time.monotonic()

    @staticmethod
    def _record_failure(st: ModuleRuntimeState, mod: ModuleConfig, err: str) -> None:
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

    async def _fetch_catalog(
        self, mod: ModuleConfig, st: ModuleRuntimeState, delegated_token: str
    ) -> list[mcp_types.Tool]:
        tools: list[mcp_types.Tool] = []
        names: set[str] = set()
        cursors: set[str] = set()
        params: dict[str, Any] = {}
        while True:
            self._state_for(mod, st)
            page = await self._rpc_call(mod, delegated_token, "tools/list", params)
            self._state_for(mod, st)
            if not isinstance(page.get("tools"), list):
                raise UpstreamError("invalid_catalog", f"Module '{mod.id}' returned an invalid tools page.")
            for item in page["tools"]:
                try:
                    tool = mcp_types.Tool.model_validate(item)
                except ValidationError as exc:
                    raise UpstreamError("invalid_catalog", f"Module '{mod.id}' returned an invalid tool.") from exc
                if not tool.name or tool.name in names:
                    raise UpstreamError("invalid_catalog", f"Module '{mod.id}' returned duplicate or empty tool names.")
                names.add(tool.name)
                tools.append(tool)
            cursor = page.get("nextCursor")
            if cursor is None or cursor == "":
                return tools
            if not isinstance(cursor, str) or cursor in cursors or len(cursors) >= 63:
                raise UpstreamError("invalid_catalog", f"Module '{mod.id}' returned invalid or excessive pagination.")
            cursors.add(cursor)
            params = {"cursor": cursor}

    async def discover_module_tools(
        self,
        mod: ModuleConfig,
        delegated_token: str,
        *,
        force: bool = False,
    ) -> list[mcp_types.Tool]:
        st = self._state_for(mod)
        if not force and self.is_catalog_fresh(mod.id):
            return list(st.cached_tools)
        if not force and self.is_circuit_open(mod.id):
            if st.cached_tools:
                return list(st.cached_tools)
            raise UpstreamError("circuit_open", f"Module '{mod.id}' circuit breaker is open; retry shortly.")

        async with st.semaphore:
            self._state_for(mod, st)
            if not force and self.is_catalog_fresh(mod.id):
                return list(st.cached_tools)
            try:
                parsed = await asyncio.wait_for(
                    self._fetch_catalog(mod, st, delegated_token),
                    timeout=mod.timeout_sec + 2.0,
                )
                self._state_for(mod, st)
                new_fp = compute_tools_fingerprint(parsed)
                st.cached_tools = parsed
                st.cached_at = time.monotonic()
                if st.catalog_fingerprint and st.catalog_fingerprint != new_fp:
                    st.last_catalog_changed = True
                st.catalog_fingerprint = new_fp
                self._record_success(st)
                self._rebuild_tool_index()
                return list(parsed)
            except asyncio.TimeoutError as exc:  # noqa: UP041 - separate exception on Python 3.10
                self._record_failure(st, mod, f"tools/list timed out after {mod.timeout_sec}s")
                raise UpstreamError("upstream_timeout", f"Module '{mod.id}' tools/list timed out after {mod.timeout_sec}s.") from exc
            except UpstreamError as exc:
                if exc.code not in {"circuit_open", "module_changed"} and not exc.code.startswith("upstream_auth_"):
                    self._record_failure(st, mod, str(exc))
                raise
            except httpx.HTTPError as exc:
                self._record_failure(st, mod, f"HTTP transport error: {type(exc).__name__}")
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
        st = self._state_for(mod)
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
                self._state_for(mod, st)
                if self.is_circuit_open(mod.id):
                    raise UpstreamError("circuit_open", f"Module '{mod.id}' circuit opened while waiting.")
                result = await asyncio.wait_for(
                    self._rpc_call(
                        mod,
                        delegated_token,
                        "tools/call",
                        {"name": tool_name, "arguments": arguments or {}},
                    ),
                    timeout=mod.timeout_sec + 2.0,
                )
            try:
                call_result = mcp_types.CallToolResult.model_validate(result)
            except ValidationError as exc:
                raise UpstreamError("invalid_tool_result", f"Invalid tool response from '{mod.id}'.") from exc
            self._record_success(st)
            if call_result.isError:
                status = "tool_error"
                sc = call_result.structuredContent if isinstance(call_result.structuredContent, dict) else {}
                raw_err = sc.get("message") or sc.get("error")
                if not raw_err and call_result.content:
                    raw_err = getattr(call_result.content[0], "text", "")
                err_text = str(raw_err or "tool_error")
            elif isinstance(call_result.structuredContent, dict) and call_result.structuredContent.get("ok") is False:
                status = "biz_error"
                sc = call_result.structuredContent
                err_text = str(sc.get("message") or sc.get("error") or "business_error")
            return call_result
        except asyncio.CancelledError:
            status = "cancelled"
            raise
        except asyncio.TimeoutError as exc:  # noqa: UP041 - separate exception on Python 3.10
            status = "timeout"
            err_text = f"Tool '{tool_name}' on module '{mod.id}' timed out after {mod.timeout_sec}s."
            self._record_failure(st, mod, err_text)
            raise UpstreamError("upstream_timeout", err_text) from exc
        except UpstreamError as exc:
            status = "error"
            err_text = str(exc)
            if exc.code not in {"circuit_open", "module_changed"} and not exc.code.startswith("upstream_auth_"):
                self._record_failure(st, mod, err_text)
            raise
        except httpx.HTTPError as exc:
            status = "error"
            err_text = f"Module '{mod.id}' unreachable: {type(exc).__name__}"
            self._record_failure(st, mod, err_text)
            raise UpstreamError("upstream_unreachable", err_text) from exc
        except Exception as exc:
            status = "error"
            err_text = type(exc).__name__
            raise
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
        st = self._states.get(mod.id)
        if not st or not mod.enabled or not mod.trusted or self._config.by_id.get(mod.id) != mod:
            return self.health_snapshot(mod)
        ok = False
        detail: Any = None
        if mod.health_url:
            try:
                resp = await self._client.get(mod.health_url, timeout=4.0)
                try:
                    detail = resp.json()
                except ValueError:
                    detail = {"status_code": resp.status_code}
                ok = resp.status_code == 200 and not (isinstance(detail, dict) and detail.get("ok") is False)
            except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
                ok = False
                detail = {"error": type(exc).__name__}
        st.last_health_ok = ok
        st.last_health_at = time.monotonic()
        return {**self.health_snapshot(mod), "health_detail": detail}

    def health_snapshot(self, mod: ModuleConfig) -> dict[str, Any]:
        """A local liveness check must never call back into the probing service."""
        st = self._states.get(mod.id)
        if not st or self._config.by_id.get(mod.id) != mod:
            return {"id": mod.id, "name": mod.name, "healthy": None, "health_age_sec": None,
                    "circuit_open": False, "consecutive_failures": 0, "cached_tool_count": 0,
                    "last_error": "module_changed"}
        age = time.monotonic() - st.last_health_at if st.last_health_at else None
        return {
            "id": mod.id,
            "name": mod.name,
            "healthy": st.last_health_ok if age is not None and age < 60 else None,
            "health_age_sec": round(age, 3) if age is not None else None,
            "circuit_open": self.is_circuit_open(mod.id),
            "consecutive_failures": st.consecutive_failures,
            "cached_tool_count": len(st.cached_tools),
            "last_error": st.last_error,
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
