"""Declarative configuration loader for LingHub upstream modules (unified admin auth, no per-tool scope matrix)."""
from __future__ import annotations

import json
import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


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
    timeout_sec: float = 45.0
    max_concurrency: int = 4
    circuit_breaker: CircuitBreakerConfig = field(default_factory=CircuitBreakerConfig)
    trusted: bool = True
    enabled: bool = True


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


def _seconds(value: Any, minimum: float) -> float:
    seconds = float(value)
    if not math.isfinite(seconds):
        raise ValueError("Timing settings must be finite.")
    return max(minimum, seconds)


def _flag(item: dict[str, Any], name: str, default: bool) -> bool:
    value = item.get(name, default)
    if not isinstance(value, bool):
        raise TypeError(f"Module field '{name}' must be a JSON boolean.")
    return value


def load_hub_config(config_path: Path | None = None) -> HubConfig:
    path = config_path or Path(
        os.environ.get("LING_HUB_CONFIG", str(Path(__file__).resolve().with_name("hub-modules.json")))
    )
    raw = json.loads(path.read_text(encoding="utf-8"))

    env_mode = os.environ.get("LING_HUB_DEFAULT_MODE", "").strip().lower()
    default_mode = env_mode or str(raw.get("default_mode") or "full").strip().lower()
    if default_mode not in {"on_demand", "full"}:
        raise ValueError(f"Invalid default_mode '{default_mode}': expected 'on_demand' or 'full'.")

    rl_raw = raw.get("rate_limit") or {}
    rate_limit = RateLimitConfig(
        window_sec=_seconds(rl_raw.get("window_sec", 60.0), 1.0),
        max_calls=max(1, int(rl_raw.get("max_calls", 120))),
    )

    modules: list[ModuleConfig] = []
    by_id: dict[str, ModuleConfig] = {}
    alias_to_id: dict[str, str] = {}

    for item in raw.get("modules", []):
        if not _flag(item, "enabled", True):
            continue
        mod_id = str(item["id"]).strip().lower()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", mod_id):
            raise ValueError(f"Invalid module id: {mod_id}")
        if mod_id in by_id:
            raise ValueError(f"Duplicate module id: {mod_id}")

        cb_raw = item.get("circuit_breaker") or {}
        cb = CircuitBreakerConfig(
            failure_threshold=max(1, int(cb_raw.get("failure_threshold", 5))),
            cooldown_sec=_seconds(cb_raw.get("cooldown_sec", 15.0), 1.0),
        )
        aliases = tuple(dict.fromkeys(str(a).strip().lower() for a in item.get("aliases", []) if str(a).strip()))
        name = str(item.get("name") or mod_id).strip()
        spec = ModuleConfig(
            id=mod_id,
            name=name,
            aliases=aliases,
            description=str(item.get("description") or "").strip(),
            upstream_url=str(item.get("upstream_url") or "").strip(),
            health_url=str(item.get("health_url") or "").strip(),
            resource=str(item.get("resource") or "").strip(),
            timeout_sec=_seconds(item.get("timeout_sec", 45.0), 1.0),
            max_concurrency=max(1, int(item.get("max_concurrency", 4))),
            circuit_breaker=cb,
            # Unverified modules default to untrusted (quarantined) until admitted
            trusted=_flag(item, "trusted", False),
            enabled=True,
        )
        if not spec.upstream_url or not spec.resource:
            raise ValueError(f"Missing upstream URL or resource for module '{mod_id}'.")
        modules.append(spec)
        by_id[mod_id] = spec
        for key in (mod_id, name.lower(), *aliases):
            if key in alias_to_id and alias_to_id[key] != mod_id:
                raise ValueError(f"Module alias collision on '{key}' between '{alias_to_id[key]}' and '{mod_id}'.")
            alias_to_id[key] = mod_id

    return HubConfig(
        hub_name=str(raw.get("hub_name") or "LingHub").strip(),
        default_mode=default_mode,
        session_idle_timeout_sec=_seconds(raw.get("session_idle_timeout_sec", 1800.0), 60.0),
        catalog_ttl_sec=_seconds(raw.get("catalog_ttl_sec", 300.0), 10.0),
        delegation_ttl_sec=max(5, min(60, int(raw.get("delegation_ttl_sec", 45)))),
        rate_limit=rate_limit,
        modules=tuple(modules),
        by_id=by_id,
        alias_to_id=alias_to_id,
    )
