"""LingHub unified modular MCP aggregation gateway (/hub/mcp).

Architecture:
- Single MCP endpoint (/hub/mcp) with dedicated OAuth 2.1 Issuer (/oauth/hub).
- Preserves native upstream tools (name, description, inputSchema, outputSchema, annotations,
  and full CallToolResult including TextContent, ImageContent, structuredContent, isError).
- Always-available `hub_modules` tool for per-session dynamic module loading, unloading,
  switching, discovery, status, and schema refresh, emitting `notifications/tools/list_changed`.
- Full-load fallback mode supported via config (`default_mode: "full"` or `hub_modules(mode="full")`).
- Short-lived, single-resource, per-tool least-privilege OAuth delegation via loopback-only
  ling-oauth `/internal/delegate` (never forwards raw Hub token; zero permanent super-secrets).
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

# Import shared OAuth Provider from LingServer without coupling business logic
LING_OAUTH_APP_DIR = os.environ.get("LING_OAUTH_APP_DIR", "/opt/lingserver-v2/app")
if LING_OAUTH_APP_DIR and LING_OAUTH_APP_DIR not in sys.path:
    sys.path.insert(0, LING_OAUTH_APP_DIR)

from oauth import ISSUER_BY_SLUG, ORIGIN, Provider  # noqa: E402

from audit import HubAuditLogger, SlidingWindowRateLimiter, redact_text  # noqa: E402
from config import HubConfig, ModuleConfig, load_hub_config  # noqa: E402
from delegation import DelegationError, OAuthDelegationClient  # noqa: E402
from sessions import SessionManager, SessionState  # noqa: E402
from upstream import UpstreamError, UpstreamManager  # noqa: E402


HUB_BASE_SCOPE = "hub:use"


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


class LingHubMCPServer(Server):
    """Low-level MCP Server that always advertises tools.listChanged = True."""

    def create_initialization_options(
        self,
        notification_options: NotificationOptions | None = None,
        experimental_capabilities: dict[str, dict[str, Any]] | None = None,
    ) -> mcp_types.InitializationOptions:
        opts = notification_options or NotificationOptions(tools_changed=True)
        opts.tools_changed = True
        return super().create_initialization_options(opts, experimental_capabilities)


class LingHubTokenVerifier:
    """Live per-request verifier for LingHub OAuth access tokens (strictly scoped to /oauth/hub)."""

    def __init__(self, hub_resource: str, audit: HubAuditLogger):
        self._hub_resource = hub_resource
        self._audit = audit
        self._hub_spec = ISSUER_BY_SLUG.get("hub")

    async def verify_token(self, token: str):
        provider = Provider(issuer_spec=self._hub_spec)
        tok = await provider.load_access_token(token, expected_resource=self._hub_resource)
        if tok is None:
            self._audit.record(
                event="auth_denied",
                client_id="",
                session_id="",
                ok=False,
                error="invalid_or_wrong_resource_hub_token",
            )
            return None
        if HUB_BASE_SCOPE not in set(tok.scopes):
            self._audit.record(
                event="auth_denied",
                client_id=tok.client_id,
                session_id="",
                ok=False,
                error="missing_hub_use_scope",
            )
            return None
        return tok


def _build_hub_modules_tool(config: HubConfig) -> mcp_types.Tool:
    mod_summaries = "; ".join(f"{m.id} ({m.name}: aliases {', '.join(m.aliases)})" for m in config.modules)
    return mcp_types.Tool(
        name="hub_modules",
        title="LingHub Module Manager",
        description=(
            "Manage LingHub MCP business modules dynamically for the current session. "
            f"Available modules: {mod_summaries}. "
            "Actions: 'discover'/'list' (inspect available modules & permissions), "
            "'load' (load one or more modules into this session so their native tools become available), "
            "'unload' (unload modules from this session), "
            "'switch' (replace loaded modules in this session with the specified module(s)), "
            "'status' (show current session loaded modules, module health, and task status), "
            "'refresh' (reload module config and re-discover upstream tool schemas). "
            "You can also pass mode='on_demand' or mode='full' to switch session loading mode."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["discover", "list", "load", "unload", "switch", "status", "refresh"],
                    "description": "Module management action to execute.",
                },
                "module": {
                    "type": "string",
                    "description": "Single module ID or alias (e.g. 'lingserver', 'lingbili', 'lingdesktop', 'bili', 'desktop').",
                },
                "modules": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Multiple module IDs or aliases to load, unload, switch to, or refresh.",
                },
                "mode": {
                    "type": "string",
                    "enum": ["on_demand", "full"],
                    "description": "Optional session mode switch: 'on_demand' (default) or 'full' (expose all authorized modules).",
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
        self.verifier = LingHubTokenVerifier(self.hub_resource, self.audit)

        self.mcp_server = LingHubMCPServer(
            self.config.hub_name,
            version="1.0.0",
            instructions=(
                "LingHub unified modular MCP gateway. Call hub_modules(action='discover') or "
                "hub_modules(action='load', modules=['lingbili']) / ['lingserver'] / ['lingdesktop'] "
                "to dynamically load native tools for the modules you need in this session."
            ),
        )
        self._register_handlers()

    async def aclose(self) -> None:
        await self.upstreams.aclose()
        await self.delegation.aclose()

    async def _require_live_hub_token(self):
        """Re-validate the caller's Hub token live against oauth.sqlite3 on every MCP call."""
        ctx_tok = get_access_token()
        if ctx_tok is None or not ctx_tok.token:
            return None
        return await self.verifier.verify_token(ctx_tok.token)

    def _effective_modules_for_session(self, session_state: SessionState, caller_scopes: set[str]) -> list[ModuleConfig]:
        if session_state.mode == "full":
            return [m for m in self.config.modules if m.has_base_access(caller_scopes)]
        out: list[ModuleConfig] = []
        for mod in self.config.modules:
            if mod.id in session_state.loaded_modules and mod.has_base_access(caller_scopes):
                out.append(mod)
        return out

    async def _ensure_module_catalog(
        self,
        mod: ModuleConfig,
        hub_token: str,
        *,
        force: bool = False,
    ) -> list[mcp_types.Tool]:
        if not force and self.upstreams.is_catalog_fresh(mod.id):
            return self.upstreams.get_cached_tools(mod.id)
        # Least-privilege delegation: discovery only requests the module's base_scopes!
        delegated = await self.delegation.delegate(
            hub_token=hub_token,
            target_resource=mod.resource,
            requested_scopes=list(mod.base_scopes),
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
        caller_scopes = set(tok.scopes)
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
                self.rate_limiter.reconfigure(
                    window_sec=new_cfg.rate_limit.window_sec,
                    max_calls=new_cfg.rate_limit.max_calls,
                )
                self.sessions.reconfigure(
                    idle_timeout_sec=new_cfg.session_idle_timeout_sec,
                    default_mode=new_cfg.default_mode,
                )
            except Exception as exc:
                self.audit.record(
                    event="hub_modules_refresh",
                    client_id=tok.client_id,
                    session_id=session_state.session_id,
                    tool="hub_modules",
                    ok=False,
                    error=str(exc),
                )
                return _error_result("config_reload_failed", f"Failed to reload hub-modules.json: {exc}")

            req_mods, unknown = self._parse_requested_modules(args)
            if unknown:
                return _error_result("unknown_module", f"Unknown module(s): {unknown}")
            target_ids = req_mods or [m.id for m in self._effective_modules_for_session(session_state, caller_scopes)]
            if not target_ids:
                target_ids = [m.id for m in self.config.modules if m.has_base_access(caller_scopes)]
            refreshed: dict[str, Any] = {}
            for mid in target_ids:
                mod = self.config.by_id[mid]
                if not mod.has_base_access(caller_scopes):
                    refreshed[mid] = {"ok": False, "error": "permission_denied"}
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
                event="hub_modules",
                client_id=tok.client_id,
                session_id=session_state.session_id,
                tool="hub_modules",
                ok=True,
                duration_ms=(time.monotonic() - started) * 1000.0,
                detail={"action": action, "refreshed": refreshed},
            )
            return _ok_result(payload)

        if action in {"load", "unload", "switch"}:
            req_mods, unknown = self._parse_requested_modules(args)
            if unknown:
                return _error_result(
                    "unknown_module",
                    f"Unknown module(s): {unknown}. Available: {[m.id for m in self.config.modules]}",
                )
            if not req_mods and action in {"load", "switch"} and mode_arg is None:
                return _error_result(
                    "missing_modules",
                    f"Specify 'module' or 'modules' for action '{action}'. Available: {[m.id for m in self.config.modules]}",
                )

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
                    if not mod.has_base_access(caller_scopes):
                        errors[mid] = (
                            f"Permission denied: token lacks required base scope(s) {list(mod.base_scopes)} for {mod.name}."
                        )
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
                tok,
                session_state,
                notified=notified,
                extra={"action": action, "loaded": loaded_now, "unloaded": unloaded_now, "errors": errors},
            )
            if errors and not loaded_now and action in {"load", "switch"}:
                payload["ok"] = False
                self.audit.record(
                    event="hub_modules",
                    client_id=tok.client_id,
                    session_id=session_state.session_id,
                    tool="hub_modules",
                    ok=False,
                    duration_ms=(time.monotonic() - started) * 1000.0,
                    error=_json_text(errors),
                    detail={"action": action, "requested": req_mods},
                )
                return mcp_types.CallToolResult(
                    content=[mcp_types.TextContent(type="text", text=_json_text(payload))],
                    structuredContent=payload,
                    isError=True,
                )

            self.audit.record(
                event="hub_modules",
                client_id=tok.client_id,
                session_id=session_state.session_id,
                tool="hub_modules",
                ok=True,
                duration_ms=(time.monotonic() - started) * 1000.0,
                detail={"action": action, "loaded": loaded_now, "unloaded": unloaded_now, "errors": errors},
            )
            return _ok_result(payload)

        # discover / list / status
        notified = await self._maybe_notify_tools_changed(list_changed)
        include_health = action == "status"
        payload = await self._build_status_payload(
            tok,
            session_state,
            notified=notified,
            include_health=include_health,
            extra={"action": action},
        )
        self.audit.record(
            event="hub_modules",
            client_id=tok.client_id,
            session_id=session_state.session_id,
            tool="hub_modules",
            ok=True,
            duration_ms=(time.monotonic() - started) * 1000.0,
            detail={"action": action},
        )
        return _ok_result(payload)

    async def _maybe_notify_tools_changed(self, changed: bool) -> bool:
        if not changed:
            return False
        try:
            ctx = self.mcp_server.request_context
            notif = mcp_types.ServerNotification(mcp_types.ToolListChangedNotification())
            # Attach related_request_id so Streamable HTTP delivers notifications/tools/list_changed
            # inline on the active POST SSE response stream even if no separate GET SSE stream is open.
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
        caller_scopes = set(tok.scopes)
        effective_mods = self._effective_modules_for_session(session_state, caller_scopes)
        effective_ids = {m.id for m in effective_mods}
        loaded_tool_names: list[str] = ["hub_modules"]
        mod_list: list[dict[str, Any]] = []

        for mod in self.config.modules:
            authorized = mod.has_base_access(caller_scopes)
            cached = self.upstreams.get_cached_tools(mod.id)
            is_loaded = mod.id in effective_ids
            if is_loaded:
                loaded_tool_names.extend(t.name for t in cached)
            granted_mod_scopes = [s for s in mod.scopes if s in caller_scopes]
            item: dict[str, Any] = {
                "id": mod.id,
                "name": mod.name,
                "aliases": list(mod.aliases),
                "description": mod.description,
                "loaded": is_loaded,
                "authorized": authorized,
                "granted_scopes": granted_mod_scopes,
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
            caller_scopes = set(tok.scopes)

            tools: list[mcp_types.Tool] = [_build_hub_modules_tool(self.config)]
            seen_names = {"hub_modules"}

            for mod in self._effective_modules_for_session(session_state, caller_scopes):
                try:
                    mod_tools = await self._ensure_module_catalog(mod, tok.token, force=False)
                except (DelegationError, UpstreamError):
                    # Fault isolation: failure of one module must never prevent listing other modules
                    continue
                for tool in mod_tools:
                    if tool.name in seen_names:
                        continue
                    # Only expose tools the caller's live Hub scopes can actually invoke
                    missing, _ = mod.resolve_tool_scopes(tool.name, caller_scopes)
                    if missing:
                        continue
                    seen_names.add(tool.name)
                    tools.append(tool)

            return mcp_types.ServerResult(mcp_types.ListToolsResult(tools=tools))

        async def handle_call_tool(req: mcp_types.CallToolRequest) -> mcp_types.ServerResult:
            started = time.monotonic()
            tool_name = req.params.name
            arguments = dict(req.params.arguments or {})
            tok = await self._require_live_hub_token()
            if tok is None:
                return mcp_types.ServerResult(
                    _error_result("unauthorized", "Hub OAuth token is missing, expired, or revoked.")
                )

            sid = _extract_session_id(self.mcp_server)
            session_state = self.sessions.get_or_create(tok.client_id, sid)

            allowed, _remaining = self.rate_limiter.check_and_record(tok.client_id)
            if not allowed:
                self.audit.record(
                    event="rate_limited",
                    client_id=tok.client_id,
                    session_id=sid,
                    tool=tool_name,
                    ok=False,
                    error="rate_limit_exceeded",
                )
                return mcp_types.ServerResult(
                    _error_result(
                        "rate_limited",
                        f"Rate limit exceeded ({self.rate_limiter.max_calls} calls / {int(self.rate_limiter.window_sec)}s).",
                    )
                )

            if tool_name == "hub_modules":
                res = await self._handle_hub_modules(arguments, tok, session_state)
                return mcp_types.ServerResult(res)

            caller_scopes = set(tok.scopes)
            # Ensure tool index knows about loaded modules
            effective_mods = self._effective_modules_for_session(session_state, caller_scopes)
            effective_by_id = {m.id: m for m in effective_mods}
            mod_id = self.upstreams.find_tool_module(tool_name)

            if mod_id is None:
                # Lazily discover loaded modules in case catalog hasn't been populated yet
                for mod in effective_mods:
                    if not self.upstreams.get_cached_tools(mod.id):
                        try:
                            await self._ensure_module_catalog(mod, tok.token, force=False)
                        except (DelegationError, UpstreamError):
                            pass
                mod_id = self.upstreams.find_tool_module(tool_name)

            if mod_id is None:
                # Check if tool belongs to an unloaded module by checking configured tool_scope_map
                hint_mod = next((m.id for m in self.config.modules if tool_name in m.tool_scope_map), None)
                if hint_mod:
                    self.audit.record(
                        event="tool_call_denied",
                        client_id=tok.client_id,
                        session_id=sid,
                        module=hint_mod,
                        tool=tool_name,
                        ok=False,
                        error="module_not_loaded",
                    )
                    return mcp_types.ServerResult(
                        _error_result(
                            "module_not_loaded",
                            f"Tool '{tool_name}' belongs to module '{hint_mod}', which is not loaded in this session. "
                            f"Call hub_modules(action='load', modules=['{hint_mod}']) first.",
                            extra={"module": hint_mod},
                        )
                    )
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

            # Re-verify module is loaded in THIS session (strict session isolation)
            if mod.id not in effective_by_id:
                if not mod.has_base_access(caller_scopes):
                    self.audit.record(
                        event="tool_call_denied",
                        client_id=tok.client_id,
                        session_id=sid,
                        module=mod.id,
                        tool=tool_name,
                        ok=False,
                        error="permission_denied",
                    )
                    return mcp_types.ServerResult(
                        _error_result(
                            "permission_denied",
                            f"Hub token lacks permission for module '{mod.id}' ({list(mod.base_scopes)}).",
                            extra={"module": mod.id},
                        )
                    )
                self.audit.record(
                    event="tool_call_denied",
                    client_id=tok.client_id,
                    session_id=sid,
                    module=mod.id,
                    tool=tool_name,
                    ok=False,
                    error="module_not_loaded",
                )
                return mcp_types.ServerResult(
                    _error_result(
                        "module_not_loaded",
                        f"Module '{mod.id}' is not loaded in this session. Call hub_modules(action='load', modules=['{mod.id}']) first.",
                        extra={"module": mod.id},
                    )
                )

            # Per-tool least-privilege scope verification
            missing, scopes_to_delegate = mod.resolve_tool_scopes(tool_name, caller_scopes)
            if missing:
                self.audit.record(
                    event="tool_call_denied",
                    client_id=tok.client_id,
                    session_id=sid,
                    module=mod.id,
                    tool=tool_name,
                    ok=False,
                    error=f"insufficient_scope:{missing}",
                )
                return mcp_types.ServerResult(
                    _error_result(
                        "insufficient_scope",
                        f"Hub token lacks required scope(s) {missing} for tool '{tool_name}' on module '{mod.id}'.",
                        extra={"module": mod.id, "missing_scopes": missing},
                    )
                )

            # Mint short-lived, single-resource, least-privilege delegated token via ling-oauth
            try:
                delegated = await self.delegation.delegate(
                    hub_token=tok.token,
                    target_resource=mod.resource,
                    requested_scopes=scopes_to_delegate,
                    ttl_sec=self.config.delegation_ttl_sec,
                )
            except DelegationError as exc:
                self.audit.record(
                    event="delegation_denied",
                    client_id=tok.client_id,
                    session_id=sid,
                    module=mod.id,
                    tool=tool_name,
                    ok=False,
                    error=f"{exc.code}: {exc}",
                )
                return mcp_types.ServerResult(_error_result(exc.code, str(exc), extra={"module": mod.id}))

            # Forward to isolated upstream with delegated token (NEVER the raw Hub token!)
            try:
                call_result = await self.upstreams.call_module_tool(
                    mod=mod,
                    delegated_token=delegated.access_token,
                    tool_name=tool_name,
                    arguments=arguments,
                    client_id=tok.client_id,
                    session_id=sid,
                )
                resp_bytes = len(call_result.model_dump_json().encode("utf-8"))
                self.audit.record(
                    event="tool_call",
                    client_id=tok.client_id,
                    session_id=sid,
                    module=mod.id,
                    tool=tool_name,
                    ok=not bool(call_result.isError),
                    delegated_scopes=list(delegated.scopes),
                    duration_ms=(time.monotonic() - started) * 1000.0,
                    response_bytes=resp_bytes,
                )
                return mcp_types.ServerResult(call_result)
            except UpstreamError as exc:
                self.audit.record(
                    event="tool_call_error",
                    client_id=tok.client_id,
                    session_id=sid,
                    module=mod.id,
                    tool=tool_name,
                    ok=False,
                    delegated_scopes=list(delegated.scopes),
                    duration_ms=(time.monotonic() - started) * 1000.0,
                    error=f"{exc.code}: {exc}",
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
                required_scopes=[HUB_BASE_SCOPE],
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
            scopes_supported=list(gateway.hub_spec.scopes),
            resource_name=gateway.hub_spec.label,
        )
    )

    app = Starlette(routes=routes, lifespan=lifespan)
    app.state.gateway = gateway
    return app
