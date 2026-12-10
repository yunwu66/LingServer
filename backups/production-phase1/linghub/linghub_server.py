"""LingHub unified modular MCP aggregation gateway (/hub/mcp).

Phase 1 architecture optimization:
- Uses UnifiedTokenVerifier (single OAuth admin authorization entry point, no duplicated per-tool
  or per-module scope matrices).
- Newly registered modules require trust admission before entering normal full access, while
  approved admin clients automatically have full access to all admitted modules.
- Retains short-lived loopback delegation, session isolation, circuit breakers, rate limiting,
  auto-rotating lightweight audit log, and ChatGPT read-envelope compatibility.
"""
from __future__ import annotations

import contextlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from mcp import types as mcp_types
from mcp.server.auth.middleware.auth_context import AuthContextMiddleware, get_access_token
from mcp.server.auth.middleware.bearer_auth import BearerAuthBackend, RequireAuthMiddleware
from mcp.server.auth.routes import create_protected_resource_routes
from mcp.server.lowlevel import NotificationOptions, Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.responses import JSONResponse
from starlette.routing import Route

LING_OAUTH_APP_DIR = os.environ.get("LING_OAUTH_APP_DIR", "/opt/lingserver-v2/app")
if LING_OAUTH_APP_DIR and LING_OAUTH_APP_DIR not in sys.path:
    sys.path.insert(0, LING_OAUTH_APP_DIR)

from auth_guard import UnifiedTokenVerifier  # noqa: E402
from oauth import ADMIN_SCOPE, ISSUER_BY_SLUG, ORIGIN  # noqa: E402

from audit import HubAuditLogger, SlidingWindowRateLimiter, redact_text  # noqa: E402
from config import HubConfig, ModuleConfig, load_hub_config  # noqa: E402
from delegation import DelegationError, OAuthDelegationClient  # noqa: E402
from sessions import SessionManager, SessionState  # noqa: E402
from upstream import UpstreamError, UpstreamManager  # noqa: E402


def _json_text(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))


def _error_result(code: str, message: str, *, extra: dict[str, Any] | None = None) -> mcp_types.CallToolResult:
    payload: dict[str, Any] = {"ok": False, "error": code, "message": redact_text(message, max_chars=400)}
    if extra:
        payload.update(extra)
    return mcp_types.CallToolResult(
        content=[mcp_types.TextContent(type="text", text=_json_text(payload))],
        isError=True,
    )


def _ok_result(payload: dict[str, Any]) -> mcp_types.CallToolResult:
    return mcp_types.CallToolResult(
        content=[mcp_types.TextContent(type="text", text=_json_text(payload))],
        structuredContent=payload,
        isError=False,
    )


# ChatGPT's connector may misinterpret a top-level business "content" field as an MCP envelope.
_CHATGPT_READ_CLIENTS = frozenset({"158a7ce9-7080-457b-bc4c-80308c225473"})
_CHATGPT_READ_TOOLS = frozenset({"workspace_read", "svc_read", "svc_logs"})


def _needs_read_envelope(client_id: str, tool_name: str) -> bool:
    return client_id in _CHATGPT_READ_CLIENTS and tool_name in _CHATGPT_READ_TOOLS


def _read_envelope_schema() -> dict[str, Any]:
    return {
        "type": "object",
        "properties": {
            "result": {
                "type": "object",
                "properties": {
                    "content": {"type": "string"},
                    "path": {"type": "string"},
                    "revision": {"type": "integer"},
                    "version": {"type": "integer"},
                    "service": {"type": "string"},
                    "source": {"type": "string"},
                    "stream": {"type": "string"},
                    "bytes": {"type": "integer"},
                    "sha256": {"type": "string"},
                    "ok": {"type": "boolean"},
                },
                "required": ["content"],
                "additionalProperties": True,
            },
        },
        "required": ["result"],
        "additionalProperties": False,
    }


def _wrap_read_result(call_result: mcp_types.CallToolResult) -> mcp_types.CallToolResult:
    if call_result.isError:
        return call_result
    payload = call_result.structuredContent
    if not isinstance(payload, dict):
        if len(call_result.content) != 1 or not isinstance(call_result.content[0], mcp_types.TextContent):
            return call_result
        try:
            payload = json.loads(call_result.content[0].text)
        except (TypeError, ValueError):
            return call_result
    if not isinstance(payload, dict) or not isinstance(payload.get("content"), str):
        return call_result
    envelope = {"result": payload}
    return call_result.model_copy(update={
        "content": [mcp_types.TextContent(type="text", text=_json_text(envelope))],
        "structuredContent": envelope,
    })


class LingHubMCPServer(Server):
    def create_initialization_options(
        self,
        notification_options: NotificationOptions | None = None,
        experimental_capabilities: dict[str, dict[str, Any]] | None = None,
    ) -> mcp_types.InitializationOptions:
        opts = notification_options or NotificationOptions(tools_changed=True)
        opts.tools_changed = True
        return super().create_initialization_options(opts, experimental_capabilities)


def _build_hub_modules_tool(config: HubConfig) -> mcp_types.Tool:
    mod_summaries = "; ".join(f"{m.id} ({m.name}: aliases {', '.join(m.aliases)})" for m in config.modules)
    return mcp_types.Tool(
        name="hub_modules",
        title="LingHub Module Manager",
        description=(
            "Manage LingHub MCP business modules dynamically for the current session. "
            f"Available modules: {mod_summaries}. "
            "Actions: 'discover'/'list', 'load', 'unload', 'switch', 'status', 'refresh'. "
            "Pass mode='on_demand' or mode='full' to switch session loading mode."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["discover", "list", "load", "unload", "switch", "status", "refresh"],
                    "description": "Module management action to execute.",
                },
                "module": {"type": "string", "description": "Single module ID or alias."},
                "modules": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Multiple module IDs or aliases.",
                },
                "mode": {
                    "type": "string",
                    "enum": ["on_demand", "full"],
                    "description": "Optional session mode switch.",
                },
            },
            "required": ["action"],
            "additionalProperties": False,
        },
        annotations=mcp_types.ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )


def _extract_session_id(server: Server) -> str:
    try:
        ctx = server.request_context
    except LookupError:
        return "no-context"
    req = getattr(ctx, "request", None)
    if req is not None:
        headers = getattr(req, "headers", None)
        if headers is not None:
            sid = headers.get("mcp-session-id")
            if sid:
                return str(sid)
    sess = getattr(ctx, "session", None)
    if sess is not None:
        return f"mem-{id(sess)}"
    return "ephemeral"


class LingHubGateway:
    def __init__(
        self,
        *,
        config_path: Path | None = None,
        oauth_internal_url: str | None = None,
        audit_log_path: Path | None = None,
    ):
        self.config_path = config_path
        self.config: HubConfig = load_hub_config(config_path)
        self.hub_spec = ISSUER_BY_SLUG.get("hub")
        if self.hub_spec is None:
            raise RuntimeError("OAuth issuer 'hub' is not configured in oauth-issuers.json.")
        self.hub_resource = self.hub_spec.internal_resource
        self.hub_public_resource = self.hub_spec.resource
        self.hub_issuer = self.hub_spec.issuer

        self.audit = HubAuditLogger(audit_log_path)
        self.rate_limiter = SlidingWindowRateLimiter(
            window_sec=self.config.rate_limit.window_sec,
            max_calls=self.config.rate_limit.max_calls,
        )
        self.sessions = SessionManager(
            idle_timeout_sec=self.config.session_idle_timeout_sec,
            default_mode=self.config.default_mode,
        )
        self.delegation = OAuthDelegationClient(oauth_internal_url)
        self.upstreams = UpstreamManager(self.config)
        self.verifier = UnifiedTokenVerifier(
            self.hub_resource,
            issuer_slug="hub",
            on_denied=lambda _status, reason, cid: self.audit.record(
                event="auth_denied", client_id=cid, session_id="", ok=False, error=reason
            ),
        )

        self.mcp_server = LingHubMCPServer(
            self.config.hub_name,
            version="2.0.0",
            instructions=(
                "LingHub unified modular MCP gateway. Approved admin clients have unified access "
                "to all admitted modules (lingserver, lingbili, lingdesktop). Use hub_modules to "
                "inspect status, refresh module catalogs, or toggle on_demand/full mode."
            ),
        )
        self._register_handlers()

    async def aclose(self) -> None:
        await self.upstreams.aclose()
        await self.delegation.aclose()

    async def _require_live_hub_token(self):
        ctx_tok = get_access_token()
        if ctx_tok is None or not ctx_tok.token:
            return None
        return await self.verifier.verify_token(ctx_tok.token)

    def _effective_modules_for_session(self, session_state: SessionState) -> list[ModuleConfig]:
        if session_state.mode == "full":
            return [m for m in self.config.modules if m.trusted]
        return [m for m in self.config.modules if m.trusted and m.id in session_state.loaded_modules]

    async def _ensure_module_catalog(
        self,
        mod: ModuleConfig,
        hub_token: str,
        *,
        force: bool = False,
    ) -> list[mcp_types.Tool]:
        if not force and self.upstreams.is_catalog_fresh(mod.id):
            return self.upstreams.get_cached_tools(mod.id)
        delegated = await self.delegation.delegate(
            hub_token=hub_token,
            target_resource=mod.resource,
            ttl_sec=self.config.delegation_ttl_sec,
        )
        return await self.upstreams.discover_module_tools(mod, delegated.access_token, force=force)

    def _parse_requested_modules(self, args: dict[str, Any]) -> tuple[list[str], list[str]]:
        raw_items: list[str] = []
        if isinstance(args.get("module"), str) and args["module"].strip():
            raw_items.append(args["module"].strip())
        if isinstance(args.get("modules"), list):
            for item in args["modules"]:
                if isinstance(item, str) and item.strip():
                    raw_items.append(item.strip())

        resolved: list[str] = []
        unknown: list[str] = []
        for item in raw_items:
            if item.lower() == "all":
                for mod in self.config.modules:
                    if mod.id not in resolved:
                        resolved.append(mod.id)
                continue
            mid = self.config.resolve_module_id(item)
            if mid is None:
                unknown.append(item)
            elif mid not in resolved:
                resolved.append(mid)
        return resolved, unknown

    async def _handle_hub_modules(
        self,
        args: dict[str, Any],
        tok,
        session_state: SessionState,
    ) -> mcp_types.CallToolResult:
        started = time.monotonic()
        action = str(args.get("action") or "status").strip().lower()
        mode_arg = args.get("mode")
        list_changed = False

        if mode_arg is not None:
            mode_val = str(mode_arg).strip().lower()
            if mode_val not in {"on_demand", "full"}:
                return _error_result("invalid_mode", "mode must be 'on_demand' or 'full'.")
            if session_state.mode != mode_val:
                session_state.mode = mode_val
                list_changed = True

        if action == "refresh":
            try:
                new_cfg = load_hub_config(self.config_path)
                self.config = new_cfg
                self.upstreams.update_config(new_cfg)
                self.rate_limiter.reconfigure(window_sec=new_cfg.rate_limit.window_sec, max_calls=new_cfg.rate_limit.max_calls)
                self.sessions.reconfigure(idle_timeout_sec=new_cfg.session_idle_timeout_sec, default_mode=new_cfg.default_mode)
            except Exception as exc:
                self.audit.record(
                    event="hub_modules_refresh", client_id=tok.client_id, session_id=session_state.session_id,
                    tool="hub_modules", ok=False, error=str(exc),
                )
                return _error_result("config_reload_failed", f"Failed to reload hub-modules.json: {exc}")

            req_mods, unknown = self._parse_requested_modules(args)
            if unknown:
                return _error_result("unknown_module", f"Unknown module(s): {unknown}")
            target_ids = req_mods or [m.id for m in self.config.modules if m.trusted]
            refreshed: dict[str, Any] = {}
            for mid in target_ids:
                mod = self.config.by_id[mid]
                if not mod.trusted:
                    refreshed[mid] = {"ok": False, "error": "module_quarantined_pending_admission"}
                    continue
                try:
                    tools = await self._ensure_module_catalog(mod, tok.token, force=True)
                    refreshed[mid] = {"ok": True, "tool_count": len(tools)}
                    list_changed = True
                except (DelegationError, UpstreamError) as exc:
                    refreshed[mid] = {"ok": False, "error": str(exc)}

            notified = await self._maybe_notify_tools_changed(list_changed)
            payload = await self._build_status_payload(tok, session_state, notified=notified, extra={"refreshed": refreshed})
            self.audit.record(
                event="hub_modules", client_id=tok.client_id, session_id=session_state.session_id,
                tool="hub_modules", ok=True, duration_ms=(time.monotonic() - started) * 1000.0,
                detail={"action": action, "refreshed": refreshed},
            )
            return _ok_result(payload)

        if action in {"load", "unload", "switch"}:
            req_mods, unknown = self._parse_requested_modules(args)
            if unknown:
                return _error_result("unknown_module", f"Unknown module(s): {unknown}. Available: {[m.id for m in self.config.modules]}")
            if not req_mods and action in {"load", "switch"} and mode_arg is None:
                return _error_result("missing_modules", f"Specify 'module' or 'modules' for action '{action}'.")

            errors: dict[str, str] = {}
            loaded_now: list[str] = []
            unloaded_now: list[str] = []

            if action == "unload":
                targets = req_mods or list(session_state.loaded_modules)
                for mid in targets:
                    if mid in session_state.loaded_modules:
                        session_state.loaded_modules.discard(mid)
                        unloaded_now.append(mid)
                        list_changed = True
            else:
                if action == "switch":
                    for old_id in list(session_state.loaded_modules):
                        if old_id not in req_mods:
                            session_state.loaded_modules.discard(old_id)
                            unloaded_now.append(old_id)
                            list_changed = True
                    session_state.mode = "on_demand"

                for mid in req_mods:
                    mod = self.config.by_id[mid]
                    if not mod.trusted:
                        errors[mid] = f"Module '{mod.id}' is quarantined until it passes admission verification."
                        continue
                    try:
                        await self._ensure_module_catalog(mod, tok.token, force=False)
                    except (DelegationError, UpstreamError) as exc:
                        errors[mid] = str(exc)
                        continue
                    if mid not in session_state.loaded_modules:
                        session_state.loaded_modules.add(mid)
                        list_changed = True
                    loaded_now.append(mid)

            notified = await self._maybe_notify_tools_changed(list_changed)
            payload = await self._build_status_payload(
                tok, session_state, notified=notified,
                extra={"action": action, "loaded": loaded_now, "unloaded": unloaded_now, "errors": errors},
            )
            if errors and not loaded_now and action in {"load", "switch"}:
                payload["ok"] = False
                self.audit.record(
                    event="hub_modules", client_id=tok.client_id, session_id=session_state.session_id,
                    tool="hub_modules", ok=False, duration_ms=(time.monotonic() - started) * 1000.0,
                    error=_json_text(errors), detail={"action": action, "requested": req_mods},
                )
                return mcp_types.CallToolResult(
                    content=[mcp_types.TextContent(type="text", text=_json_text(payload))],
                    structuredContent=payload,
                    isError=True,
                )

            self.audit.record(
                event="hub_modules", client_id=tok.client_id, session_id=session_state.session_id,
                tool="hub_modules", ok=True, duration_ms=(time.monotonic() - started) * 1000.0,
                detail={"action": action, "loaded": loaded_now, "unloaded": unloaded_now, "errors": errors},
            )
            return _ok_result(payload)

        notified = await self._maybe_notify_tools_changed(list_changed)
        include_health = action == "status"
        payload = await self._build_status_payload(
            tok, session_state, notified=notified, include_health=include_health, extra={"action": action},
        )
        self.audit.record(
            event="hub_modules", client_id=tok.client_id, session_id=session_state.session_id,
            tool="hub_modules", ok=True, duration_ms=(time.monotonic() - started) * 1000.0, detail={"action": action},
        )
        return _ok_result(payload)

    async def _maybe_notify_tools_changed(self, changed: bool) -> bool:
        if not changed:
            return False
        try:
            ctx = self.mcp_server.request_context
            notif = mcp_types.ServerNotification(mcp_types.ToolListChangedNotification())
            await ctx.session.send_notification(notif, related_request_id=ctx.request_id)
            return True
        except Exception:
            return False

    async def _build_status_payload(
        self,
        tok,
        session_state: SessionState,
        *,
        notified: bool = False,
        include_health: bool = False,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        effective_mods = self._effective_modules_for_session(session_state)
        effective_ids = {m.id for m in effective_mods}
        loaded_tool_names: list[str] = ["hub_modules"]
        mod_list: list[dict[str, Any]] = []

        for mod in self.config.modules:
            cached = self.upstreams.get_cached_tools(mod.id)
            is_loaded = mod.id in effective_ids
            if is_loaded:
                loaded_tool_names.extend(t.name for t in cached)
            item: dict[str, Any] = {
                "id": mod.id,
                "name": mod.name,
                "aliases": list(mod.aliases),
                "description": mod.description,
                "loaded": is_loaded,
                "trusted": mod.trusted,
                "authorized": mod.trusted,
                "cached_tool_count": len(cached),
                "circuit_open": self.upstreams.is_circuit_open(mod.id),
            }
            if include_health:
                health = await self.upstreams.check_module_health(mod)
                item["healthy"] = health["healthy"]
            mod_list.append(item)

        payload: dict[str, Any] = {
            "ok": True,
            "hub": self.config.hub_name,
            "session_id": session_state.session_id,
            "mode": session_state.mode,
            "loaded_modules": sorted(effective_ids),
            "loaded_tool_count": len(loaded_tool_names),
            "loaded_tools": loaded_tool_names,
            "list_changed_notified": notified,
            "modules": mod_list,
        }
        if include_health:
            payload["tasks"] = self.upstreams.task_snapshot()
        if extra:
            payload.update(extra)
        return payload

    def _register_handlers(self) -> None:
        async def handle_list_tools(_req: mcp_types.ListToolsRequest) -> mcp_types.ServerResult:
            tok = await self._require_live_hub_token()
            if tok is None:
                raise PermissionError("Hub OAuth token is missing, expired, or revoked.")
            sid = _extract_session_id(self.mcp_server)
            session_state = self.sessions.get_or_create(tok.client_id, sid)

            tools: list[mcp_types.Tool] = [_build_hub_modules_tool(self.config)]
            seen_names = {"hub_modules"}

            for mod in self._effective_modules_for_session(session_state):
                try:
                    mod_tools = await self._ensure_module_catalog(mod, tok.token, force=False)
                except (DelegationError, UpstreamError):
                    continue
                for tool in mod_tools:
                    if tool.name in seen_names:
                        continue
                    seen_names.add(tool.name)
                    if _needs_read_envelope(tok.client_id, tool.name):
                        tool = tool.model_copy(update={"outputSchema": _read_envelope_schema()})
                    tools.append(tool)

            return mcp_types.ServerResult(mcp_types.ListToolsResult(tools=tools))

        async def handle_call_tool(req: mcp_types.CallToolRequest) -> mcp_types.ServerResult:
            started = time.monotonic()
            tool_name = req.params.name
            arguments = dict(req.params.arguments or {})
            tok = await self._require_live_hub_token()
            if tok is None:
                return mcp_types.ServerResult(_error_result("unauthorized", "Hub OAuth token is missing, expired, or revoked."))

            sid = _extract_session_id(self.mcp_server)
            session_state = self.sessions.get_or_create(tok.client_id, sid)

            allowed, _remaining = self.rate_limiter.check_and_record(tok.client_id)
            if not allowed:
                self.audit.record(
                    event="rate_limited", client_id=tok.client_id, session_id=sid,
                    tool=tool_name, ok=False, error="rate_limit_exceeded",
                )
                return mcp_types.ServerResult(
                    _error_result("rate_limited", f"Rate limit exceeded ({self.rate_limiter.max_calls} calls / {int(self.rate_limiter.window_sec)}s).")
                )

            if tool_name == "hub_modules":
                return mcp_types.ServerResult(await self._handle_hub_modules(arguments, tok, session_state))

            effective_mods = self._effective_modules_for_session(session_state)
            effective_by_id = {m.id: m for m in effective_mods}
            mod_id = self.upstreams.find_tool_module(tool_name)

            if mod_id is None:
                for mod in effective_mods:
                    if not self.upstreams.get_cached_tools(mod.id):
                        try:
                            await self._ensure_module_catalog(mod, tok.token, force=False)
                        except (DelegationError, UpstreamError):
                            pass
                mod_id = self.upstreams.find_tool_module(tool_name)

            if mod_id is None:
                return mcp_types.ServerResult(
                    _error_result(
                        "unknown_tool",
                        f"Tool '{tool_name}' is not available in currently loaded modules ({sorted(effective_by_id)}). "
                        "Use hub_modules(action='discover') or hub_modules(action='load', ...) first.",
                    )
                )

            mod = self.config.by_id.get(mod_id)
            if mod is None:
                return mcp_types.ServerResult(_error_result("unknown_module", f"Module '{mod_id}' is no longer enabled."))
            if not mod.trusted:
                return mcp_types.ServerResult(
                    _error_result("module_quarantined", f"Module '{mod.id}' is quarantined pending admission verification.", extra={"module": mod.id})
                )
            if mod.id not in effective_by_id:
                self.audit.record(
                    event="tool_call_denied", client_id=tok.client_id, session_id=sid,
                    module=mod.id, tool=tool_name, ok=False, error="module_not_loaded",
                )
                return mcp_types.ServerResult(
                    _error_result(
                        "module_not_loaded",
                        f"Module '{mod.id}' is not loaded in this session. Call hub_modules(action='load', modules=['{mod.id}']) first.",
                        extra={"module": mod.id},
                    )
                )

            try:
                delegated = await self.delegation.delegate(
                    hub_token=tok.token,
                    target_resource=mod.resource,
                    ttl_sec=self.config.delegation_ttl_sec,
                )
            except DelegationError as exc:
                self.audit.record(
                    event="delegation_denied", client_id=tok.client_id, session_id=sid,
                    module=mod.id, tool=tool_name, ok=False, error=f"{exc.code}: {exc}",
                )
                return mcp_types.ServerResult(_error_result(exc.code, str(exc), extra={"module": mod.id}))

            try:
                call_result = await self.upstreams.call_module_tool(
                    mod=mod,
                    delegated_token=delegated.access_token,
                    tool_name=tool_name,
                    arguments=arguments,
                    client_id=tok.client_id,
                    session_id=sid,
                )
                if _needs_read_envelope(tok.client_id, tool_name):
                    call_result = _wrap_read_result(call_result)
                resp_bytes = len(call_result.model_dump_json().encode("utf-8"))
                self.audit.record(
                    event="tool_call", client_id=tok.client_id, session_id=sid,
                    module=mod.id, tool=tool_name, ok=not bool(call_result.isError),
                    duration_ms=(time.monotonic() - started) * 1000.0, response_bytes=resp_bytes,
                )
                return mcp_types.ServerResult(call_result)
            except UpstreamError as exc:
                self.audit.record(
                    event="tool_call_error", client_id=tok.client_id, session_id=sid,
                    module=mod.id, tool=tool_name, ok=False,
                    duration_ms=(time.monotonic() - started) * 1000.0, error=f"{exc.code}: {exc}",
                )
                return mcp_types.ServerResult(_error_result(exc.code, str(exc), extra={"module": mod.id}))

        self.mcp_server.request_handlers[mcp_types.ListToolsRequest] = handle_list_tools
        self.mcp_server.request_handlers[mcp_types.CallToolRequest] = handle_call_tool


def build_app(
    *,
    config_path: Path | None = None,
    oauth_internal_url: str | None = None,
    audit_log_path: Path | None = None,
) -> Starlette:
    gateway = LingHubGateway(
        config_path=config_path,
        oauth_internal_url=oauth_internal_url,
        audit_log_path=audit_log_path,
    )
    origin_host = urlsplit(ORIGIN).netloc
    security_settings = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[origin_host, "127.0.0.1:18778", "127.0.0.1:*", "localhost:*", "testserver"],
        allowed_origins=[ORIGIN],
    )
    session_manager = StreamableHTTPSessionManager(
        app=gateway.mcp_server,
        json_response=False,
        stateless=False,
        security_settings=security_settings,
        session_idle_timeout=gateway.config.session_idle_timeout_sec,
    )

    resource_metadata_url = f"{gateway.hub_spec.public_origin}/.well-known/oauth-protected-resource{gateway.hub_spec.resource_path}"

    async def handle_mcp_asgi(scope, receive, send):
        await session_manager.handle_request(scope, receive, send)

    protected_mcp = AuthenticationMiddleware(
        AuthContextMiddleware(
            RequireAuthMiddleware(
                handle_mcp_asgi,
                required_scopes=[],
                resource_metadata_url=resource_metadata_url,
            )
        ),
        backend=BearerAuthBackend(gateway.verifier),
    )

    async def healthz(_request):
        modules_health = [await gateway.upstreams.check_module_health(m) for m in gateway.config.modules]
        return JSONResponse({
            "ok": True,
            "service": gateway.config.hub_name,
            "resource": gateway.hub_public_resource,
            "issuer": gateway.hub_issuer,
            "default_mode": gateway.config.default_mode,
            "active_sessions": gateway.sessions.active_count(),
            "tasks": gateway.upstreams.task_snapshot(),
            "modules": modules_health,
        })

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette):
        async with session_manager.run():
            try:
                yield
            finally:
                await gateway.aclose()

    routes = [
        Route("/hub/healthz", healthz, methods=["GET", "HEAD"]),
        Route("/hub/mcp", endpoint=protected_mcp, methods=["GET", "POST", "DELETE", "HEAD", "OPTIONS"]),
    ]
    routes.extend(
        create_protected_resource_routes(
            resource_url=AnyHttpUrl(gateway.hub_public_resource),
            authorization_servers=[AnyHttpUrl(gateway.hub_issuer)],
            scopes_supported=[ADMIN_SCOPE],
            resource_name=gateway.hub_spec.label,
        )
    )

    app = Starlette(routes=routes, lifespan=lifespan)
    app.state.gateway = gateway
    return app
