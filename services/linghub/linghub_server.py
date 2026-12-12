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

import asyncio
import contextlib
import json
import os
import sqlite3
import sys
import time
import weakref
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
from batch_engine import (  # noqa: E402
    BatchJobManager,
    BatchStepSpec,
    BatchValidationError,
    DEFAULT_MAX_BYTES,
    DEFAULT_WAIT_SEC,
    format_job_payload,
    parse_and_validate_steps,
)
from mcp_compat import compact_json, make_error_result, normalize_call_result, sanitize_tool_schema  # noqa: E402
import oauth as oauth_mod  # noqa: E402
from oauth import ADMIN_SCOPE, ISSUER_BY_SLUG, ORIGIN  # noqa: E402

from audit import HubAuditLogger, SlidingWindowRateLimiter, redact_text  # noqa: E402
from config import HubConfig, ModuleConfig, load_hub_config  # noqa: E402
import collaboration
from delegation import DelegationError, OAuthDelegationClient  # noqa: E402
from sessions import SessionManager, SessionState  # noqa: E402
from upstream import UpstreamError, UpstreamManager  # noqa: E402


def _json_text(obj: Any) -> str:
    return compact_json(obj)


def _error_result(code: str, message: str, *, extra: dict[str, Any] | None = None) -> mcp_types.CallToolResult:
    return make_error_result(code, redact_text(message, max_chars=400), extra=extra)


def _ok_result(payload: dict[str, Any]) -> mcp_types.CallToolResult:
    return mcp_types.CallToolResult(
        content=[mcp_types.TextContent(type="text", text=_json_text(payload))],
        structuredContent=payload,
        isError=False,
    )


# Legacy ChatGPT connector ID kept as fallback alongside dynamic OAuth/header detection.
_LEGACY_CHATGPT_CLIENTS = frozenset({"158a7ce9-7080-457b-bc4c-80308c225473"})
_CLIENT_META_CACHE: dict[tuple[str, str], tuple[float, str, str]] = {}
_CLIENT_META_TTL_SEC = 300.0


def _classify_family_text(text: str) -> str:
    lower = (text or "").lower()
    if any(k in lower for k in ("chatgpt", "openai", "chatgpt.com", "chatgpt.site")):
        return "chatgpt"
    if any(k in lower for k in ("gemini", "googleusercontent.com", "google")):
        return "gemini"
    if any(k in lower for k in ("claude", "anthropic")):
        return "claude"
    return "generic"


def _lookup_client_metadata(client_id: str) -> tuple[str, str]:
    """Read-only lookup of client_name & redirect_uris from oauth.sqlite3 (never secrets)."""
    db_path = getattr(oauth_mod, "DATABASE", None)
    cache_key = (str(db_path or ""), client_id)
    now = time.monotonic()
    cached = _CLIENT_META_CACHE.get(cache_key)
    if cached and now < cached[0]:
        return cached[1], cached[2]

    family = "chatgpt" if client_id in _LEGACY_CHATGPT_CLIENTS else "generic"
    display_name = ""
    try:
        if db_path and Path(db_path).exists():
            con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=1.0)
            try:
                row = con.execute("SELECT data FROM clients WHERE id = ?", (client_id,)).fetchone()
            finally:
                con.close()
            if row and row[0]:
                meta = json.loads(row[0])
                display_name = str(meta.get("client_name") or "").strip()
                uris = " ".join(str(u) for u in (meta.get("redirect_uris") or ()))
                detected = _classify_family_text(f"{display_name} {uris}")
                if detected != "generic":
                    family = detected
    except Exception:
        pass

    if len(_CLIENT_META_CACHE) >= 512:
        _CLIENT_META_CACHE.pop(next(iter(_CLIENT_META_CACHE)))
    _CLIENT_META_CACHE[cache_key] = (now + _CLIENT_META_TTL_SEC, family, display_name)
    return family, display_name


def _detect_client_family(
    client_id: str,
    *,
    client_info_name: str = "",
    user_agent: str = "",
) -> tuple[str, str]:
    hint_family = _classify_family_text(f"{client_info_name} {user_agent}")
    db_family, display_name = _lookup_client_metadata(client_id)
    family = hint_family if hint_family != "generic" else db_family
    return family, (display_name or client_info_name or "")


def _extract_client_hints(server: Server) -> tuple[str, str]:
    client_info_name = ""
    user_agent = ""
    try:
        ctx = server.request_context
    except LookupError:
        return client_info_name, user_agent
    req = getattr(ctx, "request", None)
    if req is not None:
        headers = getattr(req, "headers", None)
        if headers is not None:
            ua = headers.get("user-agent")
            if ua:
                user_agent = str(ua)
    sess = getattr(ctx, "session", None)
    if sess is not None:
        cparams = getattr(sess, "client_params", None)
        cinfo = getattr(cparams, "clientInfo", None) if cparams is not None else None
        cname = getattr(cinfo, "name", None) if cinfo is not None else None
        if cname:
            client_info_name = str(cname)
    return client_info_name, user_agent


class LingHubMCPServer(Server):
    def create_initialization_options(
        self,
        notification_options: NotificationOptions | None = None,
        experimental_capabilities: dict[str, dict[str, Any]] | None = None,
    ) -> mcp_types.InitializationOptions:
        opts = notification_options or NotificationOptions(tools_changed=True)
        opts.tools_changed = True
        return super().create_initialization_options(opts, experimental_capabilities)


_HUB_BATCH_BLOCKED_OPS = frozenset({"hub_modules", "hub_batch", "hub_job", "hub_collab"})
_HUB_BATCH_HIGH_IMPACT_OPS = frozenset({
    "svc_deploy",
    "svc_rollback",
    "svc_restart",
    "v2_snapshot_restore",
    "v2_executor_restart",
    "v2_shell_policy_set",
    "desktop_stop",
    "desktop_restart",
    "bili_notify_owner",
})


def _build_hub_batch_tool() -> mcp_types.Tool:
    return mcp_types.Tool(
        name="hub_batch",
        title="LingHub Batch & Flow Runner",
        description=(
            "Execute multiple explicit module tool steps in one call to reduce round-trips. "
            "Supports concurrent independent steps, ordered DAG dependencies (depends_on or sequential=true), "
            "safe inter-step value passing (${steps.<id>.result.<field>}), conditional guards (when), "
            "pre-step waits (delay_sec), timeouts, stop_on_error / partial-failure handling, "
            "sync return for short jobs, async job_id for long jobs (wait_sec=0), and payload budgeting (max_bytes). "
            "LingDesktop steps automatically run serially to prevent GUI conflicts. High-impact operations "
            "are blocked by default unless allow_high_impact=true."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "steps": {
                    "type": "array",
                    "description": "Ordered list of step objects (1-30). Each step: {id?, tool, args?, depends_on?, when?, delay_sec?, timeout_sec?, on_error?}.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string", "description": "Optional step ID (default s1, s2, ...)."},
                            "tool": {"type": "string", "description": "Target MCP tool name in a loaded module."},
                            "args": {"type": "object", "description": "Arguments for the target tool (supports ${steps.<id>.result.<path>})."},
                            "depends_on": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Optional list of prerequisite step IDs.",
                            },
                            "when": {
                                "description": "Optional safe condition (string ref like 'steps.s1.ok' or object {ref, eq/ne/in/contains/exists/gt/lt/truthy}).",
                            },
                            "delay_sec": {"type": "number", "description": "Optional delay in seconds before executing this step (0-30)."},
                            "timeout_sec": {"type": "number", "description": "Optional per-step timeout in seconds (1-120)."},
                            "on_error": {
                                "type": "string",
                                "enum": ["stop", "continue"],
                                "description": "Override batch stop_on_error for this step.",
                            },
                        },
                        "required": ["tool"],
                    },
                },
                "max_concurrency": {"type": "integer", "default": 4, "description": "Max parallel independent steps (1-8)."},
                "stop_on_error": {"type": "boolean", "default": True, "description": "Stop remaining steps on first failure."},
                "sequential": {"type": "boolean", "default": False, "description": "If true, chain steps without explicit depends_on in order."},
                "step_timeout_sec": {"type": "number", "default": 45.0, "description": "Default per-step timeout in seconds."},
                "total_timeout_sec": {"type": "number", "default": 120.0, "description": "Overall batch timeout in seconds (2-300)."},
                "wait_sec": {"type": "number", "default": 20.0, "description": "Max seconds to wait synchronously (0 = immediate async job_id)."},
                "max_bytes": {"type": "integer", "default": 32000, "description": "Response payload budget in UTF-8 bytes (pagination via hub_job)."},
                "allow_high_impact": {"type": "boolean", "default": False, "description": "Explicit opt-in required to include high-impact operations."},
            },
            "required": ["steps"],
            "additionalProperties": False,
        },
        annotations=mcp_types.ToolAnnotations(
            readOnlyHint=False,
            destructiveHint=False,
            idempotentHint=False,
            openWorldHint=True,
        ),
    )


def _build_hub_job_tool() -> mcp_types.Tool:
    return mcp_types.Tool(
        name="hub_job",
        title="LingHub Batch Job Manager",
        description=(
            "Inspect, paginate, cancel, or list hub_batch jobs owned by the current client. "
            "Actions: 'status' (counts only), 'result' (paginated step outputs with cursor/max_bytes), "
            "'cancel' (stop a running batch job), 'list' (recent jobs)."
        ),
        inputSchema={
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["status", "result", "cancel", "list"],
                    "description": "Job management action.",
                },
                "job_id": {"type": "string", "description": "Batch job ID returned by hub_batch."},
                "cursor": {"type": "integer", "default": 0, "description": "0-based step offset for result continuation."},
                "limit": {"type": "integer", "default": 20, "description": "Max steps or jobs to return."},
                "max_bytes": {"type": "integer", "default": 32000, "description": "Payload byte budget for result pagination."},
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


def _build_hub_modules_tool(config: HubConfig) -> mcp_types.Tool:
    mod_summaries = "; ".join(f"{m.id} ({m.name}: aliases {', '.join(m.aliases)})" for m in config.modules)
    return mcp_types.Tool(
        name="hub_modules",
        title="LingHub Module Manager",
        description=(
            "Manage LingHub MCP business modules dynamically for the current session. "
            f"Available modules: {mod_summaries}. "
            "Actions: 'discover'/'list', 'load', 'unload', 'switch', 'status', 'refresh'. "
            "Switch with mode alone selects full or on_demand. Switching to named modules or "
            "unloading modules selects on_demand. Status probes live upstream health."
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
        self.board = collaboration.Board(self.audit.log_path.with_name("collaboration.sqlite3"))
        self.delegation = OAuthDelegationClient(
            oauth_internal_url,
            resource_aliases={key: spec.internal_resource for key, spec in getattr(oauth_mod, "ISSUER_BY_RESOURCE", {}).items()},
        )
        self.upstreams = UpstreamManager(self.config)
        self.batch_jobs = BatchJobManager()
        self._mcp_sessions: weakref.WeakValueDictionary[str, Any] = weakref.WeakValueDictionary()
        self._last_global_catalog_fp: str = ""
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
        if hasattr(self.batch_jobs, "aclose"):
            await self.batch_jobs.aclose()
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
        async with self.upstreams.catalog_guard(mod):
            if not force and self.upstreams.is_catalog_fresh(mod.id):
                return self.upstreams.get_cached_tools(mod.id)
            delegated = await self.delegation.delegate(
                hub_token=hub_token,
                target_resource=mod.resource,
                ttl_sec=self.config.delegation_ttl_sec,
            )
            return await self.upstreams.discover_module_tools(mod, delegated.access_token, force=force)

    def _parse_requested_modules(self, args: dict[str, Any], config=None) -> tuple[list[str], list[str]]:
        config = config or self.config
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
                for mod in config.modules:
                    if mod.id not in resolved:
                        resolved.append(mod.id)
                continue
            mid = config.resolve_module_id(item)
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

        mode_val = str(mode_arg).strip().lower() if mode_arg is not None else session_state.mode
        if mode_val not in {"on_demand", "full"}:
            return _error_result("invalid_mode", "mode must be 'on_demand' or 'full'.")
        if action not in {"refresh", "load", "unload", "switch", "status", "discover", "list"}:
            return _error_result("invalid_action", f"Unknown module action '{action}'.")

        if action == "refresh":
            try:
                new_cfg = load_hub_config(self.config_path)
                req_mods, unknown = self._parse_requested_modules(args, new_cfg)
                if unknown:
                    return _error_result("unknown_module", f"Unknown module(s): {unknown}")
                self.upstreams.update_config(new_cfg)
                self.config = new_cfg
                self.rate_limiter.reconfigure(window_sec=new_cfg.rate_limit.window_sec, max_calls=new_cfg.rate_limit.max_calls)
                self.sessions.reconfigure(idle_timeout_sec=new_cfg.session_idle_timeout_sec, default_mode=new_cfg.default_mode)
            except Exception as exc:
                self.audit.record(
                    event="hub_modules_refresh", client_id=tok.client_id, session_id=session_state.session_id,
                    tool="hub_modules", ok=False, error=str(exc),
                )
                return _error_result("config_reload_failed", f"Failed to reload hub-modules.json: {exc}")

            list_changed = session_state.mode != mode_val
            session_state.mode = mode_val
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
            if list_changed:
                await self._broadcast_tools_changed(exclude_session_id=session_state.session_id)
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

            # Resolve catalogs before committing the selection. A rejected switch
            # must leave the session's previously usable tools intact.
            if action != "unload":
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
                    loaded_now.append(mid)

            before = {m.id for m in self._effective_modules_for_session(session_state)}
            if not errors or loaded_now:
                if action == "unload":
                    # Represent a full selection minus specific modules explicitly.
                    session_state.loaded_modules = before.difference(req_mods or before)
                    session_state.mode = "on_demand"
                elif action == "switch" and req_mods:
                    session_state.loaded_modules = set(loaded_now)
                    session_state.mode = "on_demand"
                else:
                    session_state.loaded_modules.update(loaded_now)
                    session_state.mode = mode_val
            after = {m.id for m in self._effective_modules_for_session(session_state)}
            unloaded_now = sorted(before - after)
            notified = await self._maybe_notify_tools_changed(before != after)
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

        list_changed = session_state.mode != mode_val
        session_state.mode = mode_val
        notified = await self._maybe_notify_tools_changed(list_changed)
        # Warm-load catalogs for trusted effective modules if cache is cold (e.g. right after restart)
        for mod in self._effective_modules_for_session(session_state):
            if not self.upstreams.get_cached_tools(mod.id) and not self.upstreams.is_circuit_open(mod.id):
                try:
                    await self._ensure_module_catalog(mod, tok.token, force=False)
                except (DelegationError, UpstreamError):
                    pass
        include_health = action == "status"
        payload = await self._build_status_payload(
            tok, session_state, notified=notified, include_health=include_health, extra={"action": action},
        )
        self.audit.record(
            event="hub_modules", client_id=tok.client_id, session_id=session_state.session_id,
            tool="hub_modules", ok=True, duration_ms=(time.monotonic() - started) * 1000.0, detail={"action": action},
        )
        return _ok_result(payload)

    def _bind_session_context(self, client_id: str, session_id: str) -> SessionState:
        session_state = self.sessions.get_or_create(client_id, session_id)
        cinfo_name, user_agent = _extract_client_hints(self.mcp_server)
        family, display_name = _detect_client_family(
            client_id,
            client_info_name=cinfo_name,
            user_agent=user_agent,
        )
        if family != "generic" or session_state.client_family == "generic":
            session_state.client_family = family
        if display_name:
            session_state.client_name = display_name
        try:
            ctx = self.mcp_server.request_context
            if ctx.session is not None:
                self._mcp_sessions[session_id] = ctx.session
        except LookupError:
            pass
        return session_state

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

    async def _broadcast_tools_changed(self, *, exclude_session_id: str = "") -> int:
        sent = 0
        notif = mcp_types.ServerNotification(mcp_types.ToolListChangedNotification())
        for sid, sess in list(self._mcp_sessions.items()):
            if exclude_session_id and sid == exclude_session_id:
                continue
            try:
                await sess.send_notification(notif)
                sent += 1
            except Exception:
                self._mcp_sessions.pop(sid, None)
        return sent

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
        loaded_tool_names: list[str] = ["hub_modules", "hub_batch", "hub_job", "hub_collab"]
        tool_counts_by_module: dict[str, int] = {}
        mod_list: list[dict[str, Any]] = []

        modules = self.config.modules
        health_by_id = {}
        if include_health:
            checks = await asyncio.gather(*(self.upstreams.check_module_health(m) for m in modules))
            health_by_id = {check["id"]: check["healthy"] for check in checks}

        for mod in modules:
            cached = self.upstreams.get_cached_tools(mod.id)
            tool_counts_by_module[mod.id] = len(cached)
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
                "catalog_fingerprint": self.upstreams.get_module_fingerprint(mod.id),
                "circuit_open": self.upstreams.is_circuit_open(mod.id),
            }
            if include_health:
                item["healthy"] = health_by_id[mod.id]
            mod_list.append(item)

        catalog_fp = self.upstreams.get_catalog_fingerprint(sorted(effective_ids))
        payload: dict[str, Any] = {
            "ok": True,
            "hub": self.config.hub_name,
            "session_id": session_state.session_id,
            "client_family": session_state.client_family,
            "mode": session_state.mode,
            "loaded_modules": sorted(effective_ids),
            "loaded_tool_count": len(loaded_tool_names),
            "loaded_tools": loaded_tool_names,
            "tool_counts_by_module": tool_counts_by_module,
            "catalog_fingerprint": catalog_fp,
            "list_changed_notified": notified,
            "modules": mod_list,
        }
        if include_health:
            payload["tasks"] = self.upstreams.task_snapshot()
        if extra:
            payload.update(extra)
        return payload

    async def _handle_hub_batch(
        self,
        args: dict[str, Any],
        tok,
        session_state: SessionState,
    ) -> mcp_types.CallToolResult:
        started = time.monotonic()
        raw_steps = args.get("steps")
        allow_high_impact = args.get("allow_high_impact") is True
        blocked = set(_HUB_BATCH_BLOCKED_OPS)
        if not allow_high_impact:
            blocked.update(_HUB_BATCH_HIGH_IMPACT_OPS)

        try:
            specs = parse_and_validate_steps(
                raw_steps,
                blocked_ops=blocked,
                default_sequential=bool(args.get("sequential", False)),
            )
        except BatchValidationError as exc:
            code = "high_impact_blocked" if any(op in str(exc) for op in _HUB_BATCH_HIGH_IMPACT_OPS) else "invalid_batch"
            return _error_result(code, str(exc))

        effective_mods = self._effective_modules_for_session(session_state)
        effective_by_id = {m.id: m for m in effective_mods}
        for mod in effective_mods:
            if not self.upstreams.get_cached_tools(mod.id) and not self.upstreams.is_circuit_open(mod.id):
                try:
                    await self._ensure_module_catalog(mod, tok.token, force=False)
                except (DelegationError, UpstreamError):
                    pass

        step_modules: dict[str, ModuleConfig] = {}
        for spec in specs:
            mod_id = self.upstreams.find_tool_module(spec.op)
            if mod_id is None:
                return _error_result(
                    "unknown_tool",
                    f"Step '{spec.id}' references unknown tool '{spec.op}' in loaded modules ({sorted(effective_by_id)}).",
                    extra={"step_id": spec.id, "tool": spec.op},
                )
            mod = self.config.by_id.get(mod_id)
            if mod is None or not mod.trusted:
                return _error_result(
                    "module_quarantined",
                    f"Step '{spec.id}' targets untrusted/unavailable module '{mod_id}'.",
                    extra={"step_id": spec.id, "module": mod_id},
                )
            if mod.id not in effective_by_id:
                return _error_result(
                    "module_not_loaded",
                    f"Step '{spec.id}' targets module '{mod.id}' which is not loaded in this session.",
                    extra={"step_id": spec.id, "module": mod.id},
                )
            spec.concurrency_group = mod.id
            step_modules[spec.id] = mod

        token_cache: dict[str, tuple[float, str]] = {}

        # Never share credentials across batches, clients or target resources.
        token_locks = {mid: asyncio.Lock() for mid in effective_by_id}

        async def _get_delegated_token(mod: ModuleConfig) -> str:
            async with token_locks[mod.id]:
                now = time.monotonic()
                cached = token_cache.get(mod.id)
                if cached and now < cached[0]:
                    return cached[1]
                delegated = await self.delegation.delegate(
                    hub_token=tok.token,
                    target_resource=mod.resource,
                    ttl_sec=self.config.delegation_ttl_sec,
                )
                expires = now + max(0.0, float(delegated.expires_in) - 5.0)
                token_cache[mod.id] = (expires, delegated.access_token)
                return delegated.access_token

        async def _execute_step(spec: BatchStepSpec, resolved_args: dict[str, Any]) -> tuple[bool, Any, str]:
            mod = step_modules[spec.id]
            allowed, _rem = self.rate_limiter.check_and_record(tok.client_id)
            if not allowed:
                return False, None, "rate_limit_exceeded"
            step_t0 = time.monotonic()
            try:
                del_tok = await _get_delegated_token(mod)
                call_res = await self.upstreams.call_module_tool(
                    mod=mod,
                    delegated_token=del_tok,
                    tool_name=spec.op,
                    arguments=resolved_args,
                    client_id=tok.client_id,
                    session_id=session_state.session_id,
                )
                norm = normalize_call_result(call_res, wrap_top_level_content=False)
                sc = norm.structuredContent if isinstance(norm.structuredContent, dict) else {}
                biz_failed = sc.get("ok") is False
                ok_flag = (not bool(norm.isError)) and (not biz_failed)
                err_msg = ""
                if not ok_flag:
                    raw_e = sc.get("message") or sc.get("error")
                    if not raw_e and norm.content:
                        raw_e = getattr(norm.content[0], "text", "")
                    err_msg = redact_text(str(raw_e or "tool_error"), max_chars=200)
                self.audit.record(
                    event="batch_step",
                    client_id=tok.client_id,
                    session_id=session_state.session_id,
                    module=mod.id,
                    tool=spec.op,
                    ok=ok_flag,
                    duration_ms=(time.monotonic() - step_t0) * 1000.0,
                    error=err_msg,
                    detail={"step_id": spec.id},
                )
                return ok_flag, sc, err_msg
            except (DelegationError, UpstreamError) as exc:
                err_msg = redact_text(f"{exc.code}: {exc}", max_chars=200)
                self.audit.record(
                    event="batch_step",
                    client_id=tok.client_id,
                    session_id=session_state.session_id,
                    module=mod.id,
                    tool=spec.op,
                    ok=False,
                    duration_ms=(time.monotonic() - step_t0) * 1000.0,
                    error=err_msg,
                    detail={"step_id": spec.id},
                )
                return False, None, err_msg

        try:
            max_bytes = int(args.get("max_bytes", DEFAULT_MAX_BYTES) or DEFAULT_MAX_BYTES)
            job = await self.batch_jobs.submit(
                client_id=tok.client_id,
                specs=specs,
                executor=_execute_step,
                max_concurrency=int(args.get("max_concurrency", 4) or 4),
                stop_on_error=bool(args.get("stop_on_error", True)),
                step_timeout_sec=float(args.get("step_timeout_sec", 45.0) or 45.0),
                total_timeout_sec=float(args.get("total_timeout_sec", 120.0) or 120.0),
                wait_sec=float(args.get("wait_sec", DEFAULT_WAIT_SEC) if args.get("wait_sec") is not None else DEFAULT_WAIT_SEC),
                group_concurrency={"lingdesktop": 1},
            )
        except (TypeError, ValueError, BatchValidationError) as exc:
            return _error_result("invalid_batch", str(exc))
        payload = format_job_payload(job, max_bytes=max_bytes)
        self.audit.record(
            event="hub_batch",
            client_id=tok.client_id,
            session_id=session_state.session_id,
            tool="hub_batch",
            ok=job.status in {"done", "running", "queued"},
            duration_ms=(time.monotonic() - started) * 1000.0,
            error=job.error,
            detail={"job_id": job.job_id, "status": job.status, "counts": payload["counts"]},
        )
        return _ok_result(payload)

    async def _handle_hub_job(
        self,
        args: dict[str, Any],
        tok,
        session_state: SessionState,
    ) -> mcp_types.CallToolResult:
        action = str(args.get("action") or "status").strip().lower()
        job_id = str(args.get("job_id") or "").strip()
        cursor = int(args.get("cursor", 0) or 0)
        limit = int(args.get("limit", 20) or 20)
        max_bytes = int(args.get("max_bytes", DEFAULT_MAX_BYTES) or DEFAULT_MAX_BYTES)

        if action == "list":
            jobs = self.batch_jobs.list_jobs(tok.client_id, limit=limit)
            return _ok_result({"ok": True, "count": len(jobs), "jobs": jobs})

        if not job_id:
            return _error_result("missing_job_id", f"job_id is required for action '{action}'.")
        try:
            if action == "status":
                return _ok_result(self.batch_jobs.get_job(tok.client_id, job_id, include_results=False))
            if action == "result":
                return _ok_result(
                    self.batch_jobs.get_job(
                        tok.client_id, job_id, cursor=cursor, limit=limit, max_bytes=max_bytes, include_results=True
                    )
                )
            if action == "cancel":
                res = await self.batch_jobs.cancel_job(tok.client_id, job_id)
                self.audit.record(
                    event="hub_job_cancel",
                    client_id=tok.client_id,
                    session_id=session_state.session_id,
                    tool="hub_job",
                    ok=True,
                    detail={"job_id": job_id, "status": res.get("status")},
                )
                return _ok_result(res)
        except KeyError:
            return _error_result("job_not_found", f"Batch job '{job_id}' not found.")
        return _error_result("invalid_action", "action must be one of: status, result, cancel, list.")

    def _register_handlers(self) -> None:
        async def handle_list_tools(_req: mcp_types.ListToolsRequest) -> mcp_types.ServerResult:
            tok = await self._require_live_hub_token()
            if tok is None:
                raise PermissionError("Hub OAuth token is missing, expired, or revoked.")
            sid = _extract_session_id(self.mcp_server)
            session_state = self._bind_session_context(tok.client_id, sid)

            tools: list[mcp_types.Tool] = [
                sanitize_tool_schema(_build_hub_modules_tool(self.config), client_family=session_state.client_family),
                sanitize_tool_schema(_build_hub_batch_tool(), client_family=session_state.client_family),
                sanitize_tool_schema(collaboration.tool(), client_family=session_state.client_family),
                sanitize_tool_schema(_build_hub_job_tool(), client_family=session_state.client_family),
            ]
            seen_names = {"hub_modules", "hub_batch", "hub_job", "hub_collab"}
            effective_mods = self._effective_modules_for_session(session_state)
            any_catalog_changed = False

            async def catalog(mod):
                try:
                    return await self._ensure_module_catalog(mod, tok.token)
                except (DelegationError, UpstreamError):
                    return []

            catalogs = await asyncio.gather(*(catalog(mod) for mod in effective_mods))
            for mod, mod_tools in zip(effective_mods, catalogs):
                if mod != self.config.by_id.get(mod.id):
                    continue
                if self.upstreams.consume_catalog_changed(mod.id):
                    any_catalog_changed = True
                for tool in mod_tools:
                    if tool.name in seen_names:
                        continue
                    seen_names.add(tool.name)
                    tools.append(sanitize_tool_schema(tool, client_family=session_state.client_family))

            catalog_fp = self.upstreams.get_catalog_fingerprint([m.id for m in effective_mods])
            # Compare like-for-like across sessions with different selections.
            global_fp = self.upstreams.get_catalog_fingerprint()
            if self._last_global_catalog_fp and global_fp != self._last_global_catalog_fp:
                any_catalog_changed = True
            self._last_global_catalog_fp = global_fp
            session_state.last_catalog_fingerprint = catalog_fp
            if any_catalog_changed:
                await self._broadcast_tools_changed(exclude_session_id=sid)

            return mcp_types.ServerResult(mcp_types.ListToolsResult(tools=tools))

        async def handle_call_tool(req: mcp_types.CallToolRequest) -> mcp_types.ServerResult:
            started = time.monotonic()
            tool_name = req.params.name
            arguments = dict(req.params.arguments or {})
            tok = await self._require_live_hub_token()
            if tok is None:
                return mcp_types.ServerResult(_error_result("unauthorized", "Hub OAuth token is missing, expired, or revoked."))

            sid = _extract_session_id(self.mcp_server)
            session_state = self._bind_session_context(tok.client_id, sid)

            allowed, _remaining = self.rate_limiter.check_and_record(tok.client_id)
            if not allowed:
                self.audit.record(
                    event="rate_limited", client_id=tok.client_id, session_id=sid,
                    tool=tool_name, ok=False, error="rate_limit_exceeded",
                )
                return mcp_types.ServerResult(
                    _error_result("rate_limited", f"Rate limit exceeded ({self.rate_limiter.max_calls} calls / {int(self.rate_limiter.window_sec)}s).")
                )

            if tool_name == "hub_collab":
                try:
                    payload = await self.board.call(tok.client_id, arguments)
                except ValueError as exc:
                    return mcp_types.ServerResult(_error_result("invalid_collaboration", str(exc)))
                except (sqlite3.Error, OSError):
                    return mcp_types.ServerResult(_error_result("board_unavailable", "Shared storage unavailable."))
                self.audit.record(event="collaboration", tool=tool_name, client_id=tok.client_id,
                                  session_id=sid, detail={"action": arguments["action"]})
                return mcp_types.ServerResult(_ok_result(payload))
            if tool_name == "hub_modules":
                return mcp_types.ServerResult(await self._handle_hub_modules(arguments, tok, session_state))
            if tool_name == "hub_batch":
                return mcp_types.ServerResult(await self._handle_hub_batch(arguments, tok, session_state))
            if tool_name == "hub_job":
                return mcp_types.ServerResult(await self._handle_hub_job(arguments, tok, session_state))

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
                # Classify before the ChatGPT adapter nests top-level content under result.
                sc_dict = call_result.structuredContent if isinstance(call_result.structuredContent, dict) else {}
                call_result = normalize_call_result(
                    call_result,
                    wrap_top_level_content=(session_state.client_family == "chatgpt"),
                )
                resp_bytes = len(call_result.model_dump_json().encode("utf-8"))
                biz_failed = sc_dict.get("ok") is False
                call_ok = (not bool(call_result.isError)) and (not biz_failed)
                call_err = ""
                if not call_ok:
                    raw_e = sc_dict.get("message") or sc_dict.get("error")
                    if not raw_e and call_result.content:
                        raw_e = getattr(call_result.content[0], "text", "")
                    call_err = redact_text(str(raw_e or "tool_error"), max_chars=180)
                self.audit.record(
                    event="tool_call", client_id=tok.client_id, session_id=sid,
                    module=mod.id, tool=tool_name, ok=call_ok,
                    duration_ms=(time.monotonic() - started) * 1000.0, response_bytes=resp_bytes,
                    error=call_err,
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
        # LingServer probes us while serving svc_list. Never synchronously probe it back.
        modules_health = [gateway.upstreams.health_snapshot(m) for m in gateway.config.modules]
        return JSONResponse({
            "ok": True,
            "service": gateway.config.hub_name,
            "resource": gateway.hub_public_resource,
            "issuer": gateway.hub_issuer,
            "default_mode": gateway.config.default_mode,
            "active_sessions": gateway.sessions.active_count(),
            "catalog_fingerprint": gateway.upstreams.get_catalog_fingerprint(),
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
