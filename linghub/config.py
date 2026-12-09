"""Declarative configuration loader and validator for LingHub upstream modules."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class ToolScopeRule:
    required: tuple[str, ...]
    optional: tuple[str, ...] = ()


@dataclass(frozen=True)
class CircuitBreakerConfig:
    failure_threshold: int = 5
    cooldown_sec: float = 15.0


@dataclass(frozen=True)
class ModuleConfig:
    id: str
    name: str
    aliases: tuple[str, ...]
    description: str
    upstream_url: str
    health_url: str
    resource: str
    base_scopes: tuple[str, ...]
    scopes: tuple[str, ...]
    default_tool_scopes: ToolScopeRule
    tool_scope_map: dict[str, ToolScopeRule] = field(default_factory=dict)
    timeout_sec: float = 45.0
    max_concurrency: int = 4
    circuit_breaker: CircuitBreakerConfig = field(default_factory=CircuitBreakerConfig)
    enabled: bool = True

    def resolve_tool_scopes(self, tool_name: str, caller_scopes: set[str]) -> tuple[list[str], list[str]]:
        """Return (missing_required_scopes, least_privilege_scopes_to_delegate) for a specific tool."""
        rule = self.tool_scope_map.get(tool_name, self.default_tool_scopes)
        effective_caller = set(caller_scopes)
        # Keep backward compatibility with legacy bili:read expansion (read-only scopes only)
        if "bili:read" in effective_caller and "bili:browse" in self.scopes:
            effective_caller.update({"bili:browse", "bili:watch", "bili:account"})

        missing = [s for s in rule.required if s not in effective_caller]
        if missing:
            return missing, []

        granted: list[str] = []
        for s in rule.required:
            if s in self.scopes and s not in granted:
                granted.append(s)
        for s in rule.optional:
            if s in effective_caller and s in self.scopes and s not in granted:
                granted.append(s)
        return [], granted

    def has_base_access(self, caller_scopes: set[str]) -> bool:
        effective = set(caller_scopes)
        if "bili:read" in effective and "bili:browse" in self.scopes:
            effective.update({"bili:browse", "bili:watch", "bili:account"})
        return bool(effective & set(self.base_scopes))


@dataclass(frozen=True)
class RateLimitConfig:
    window_sec: float = 60.0
    max_calls: int = 120


@dataclass(frozen=True)
class HubConfig:
    hub_name: str
    default_mode: str  # "on_demand" | "full"
    session_idle_timeout_sec: float
    catalog_ttl_sec: float
    delegation_ttl_sec: int
    rate_limit: RateLimitConfig
    modules: tuple[ModuleConfig, ...]
    by_id: dict[str, ModuleConfig]
    alias_to_id: dict[str, str]

    def resolve_module_id(self, name_or_alias: str) -> str | None:
        key = str(name_or_alias or "").strip().lower()
        return self.alias_to_id.get(key)


def _parse_scope_rule(raw: dict[str, Any], allowed: set[str], module_id: str, label: str) -> ToolScopeRule:
    req = tuple(dict.fromkeys(str(s).strip() for s in raw.get("required", []) if str(s).strip()))
    opt = tuple(dict.fromkeys(str(s).strip() for s in raw.get("optional", []) if str(s).strip()))
    unknown = (set(req) | set(opt)) - allowed
    if unknown:
        raise ValueError(f"Module '{module_id}' rule '{label}' references unknown scopes: {sorted(unknown)}")
    if not req:
        raise ValueError(f"Module '{module_id}' rule '{label}' must declare at least one required scope.")
    return ToolScopeRule(required=req, optional=opt)


def load_hub_config(config_path: Path | None = None) -> HubConfig:
    path = config_path or Path(
        os.environ.get("LING_HUB_CONFIG", str(Path(__file__).resolve().with_name("hub-modules.json")))
    )
    raw = json.loads(path.read_text(encoding="utf-8"))

    env_mode = os.environ.get("LING_HUB_DEFAULT_MODE", "").strip().lower()
    default_mode = env_mode or str(raw.get("default_mode") or "on_demand").strip().lower()
    if default_mode not in {"on_demand", "full"}:
        raise ValueError(f"Invalid default_mode '{default_mode}': expected 'on_demand' or 'full'.")

    rl_raw = raw.get("rate_limit") or {}
    rate_limit = RateLimitConfig(
        window_sec=max(1.0, float(rl_raw.get("window_sec", 60.0))),
        max_calls=max(1, int(rl_raw.get("max_calls", 120))),
    )

    modules: list[ModuleConfig] = []
    by_id: dict[str, ModuleConfig] = {}
    alias_to_id: dict[str, str] = {}

    for item in raw.get("modules", []):
        if not item.get("enabled", True):
            continue
        mod_id = str(item["id"]).strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", mod_id):
            raise ValueError(f"Invalid module id: {mod_id}")
        if mod_id in by_id:
            raise ValueError(f"Duplicate module id: {mod_id}")

        scopes = tuple(dict.fromkeys(str(s).strip() for s in item["scopes"] if str(s).strip()))
        base_scopes = tuple(dict.fromkeys(str(s).strip() for s in item["base_scopes"] if str(s).strip()))
        scope_set = set(scopes)
        if not scopes or not base_scopes or not (set(base_scopes) <= scope_set):
            raise ValueError(f"Module '{mod_id}' has invalid scopes/base_scopes.")

        default_rule = _parse_scope_rule(
            item.get("default_tool_scopes") or {"required": list(scopes)},
            scope_set,
            mod_id,
            "default_tool_scopes",
        )
        tool_scope_map: dict[str, ToolScopeRule] = {}
        for tname, trule in (item.get("tool_scope_map") or {}).items():
            tool_scope_map[str(tname)] = _parse_scope_rule(trule, scope_set, mod_id, str(tname))

        cb_raw = item.get("circuit_breaker") or {}
        cb = CircuitBreakerConfig(
            failure_threshold=max(1, int(cb_raw.get("failure_threshold", 5))),
            cooldown_sec=max(1.0, float(cb_raw.get("cooldown_sec", 15.0))),
        )

        aliases = tuple(dict.fromkeys(str(a).strip().lower() for a in item.get("aliases", []) if str(a).strip()))
        name = str(item.get("name") or mod_id).strip()
        spec = ModuleConfig(
            id=mod_id,
            name=name,
            aliases=aliases,
            description=str(item.get("description") or "").strip(),
            upstream_url=str(item["upstream_url"]).strip(),
            health_url=str(item.get("health_url") or "").strip(),
            resource=str(item["resource"]).strip(),
            base_scopes=base_scopes,
            scopes=scopes,
            default_tool_scopes=default_rule,
            tool_scope_map=tool_scope_map,
            timeout_sec=max(1.0, float(item.get("timeout_sec", 45.0))),
            max_concurrency=max(1, int(item.get("max_concurrency", 4))),
            circuit_breaker=cb,
            enabled=True,
        )
        modules.append(spec)
        by_id[mod_id] = spec
        for key in (mod_id, name.lower(), *aliases):
            if key in alias_to_id and alias_to_id[key] != mod_id:
                raise ValueError(f"Module alias collision on '{key}' between '{alias_to_id[key]}' and '{mod_id}'.")
            alias_to_id[key] = mod_id

    return HubConfig(
        hub_name=str(raw.get("hub_name") or "LingHub").strip(),
        default_mode=default_mode,
        session_idle_timeout_sec=max(60.0, float(raw.get("session_idle_timeout_sec", 1800.0))),
        catalog_ttl_sec=max(10.0, float(raw.get("catalog_ttl_sec", 300.0))),
        delegation_ttl_sec=max(5, min(60, int(raw.get("delegation_ttl_sec", 45)))),
        rate_limit=rate_limit,
        modules=tuple(modules),
        by_id=by_id,
        alias_to_id=alias_to_id,
    )
