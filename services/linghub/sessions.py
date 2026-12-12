"""Per-client-session isolated module state store for LingHub (no global shared module loading state)."""
from __future__ import annotations

import time
from collections import OrderedDict
from dataclasses import dataclass, field


@dataclass
class SessionState:
    client_id: str
    session_id: str
    mode: str  # "on_demand" | "full"
    loaded_modules: set[str] = field(default_factory=set)
    client_family: str = "generic"
    client_name: str = ""
    last_catalog_fingerprint: str = ""
    created_at: float = field(default_factory=time.monotonic)
    last_active_at: float = field(default_factory=time.monotonic)


class SessionManager:
    """Stores strictly isolated module loading state per (client_id, session_id)."""

    def __init__(self, *, idle_timeout_sec: float = 1800.0, default_mode: str = "on_demand"):
        self.idle_timeout_sec = max(60.0, float(idle_timeout_sec))
        self.default_mode = default_mode if default_mode in {"on_demand", "full"} else "on_demand"
        self._sessions: OrderedDict[tuple[str, str], SessionState] = OrderedDict()

    def reconfigure(self, *, idle_timeout_sec: float, default_mode: str) -> None:
        self.idle_timeout_sec = max(60.0, float(idle_timeout_sec))
        if default_mode in {"on_demand", "full"}:
            self.default_mode = default_mode

    def evict_expired(self) -> int:
        now = time.monotonic()
        # Access order is chronological, so only the inactive prefix can expire.
        before = len(self._sessions)
        while self._sessions:
            oldest = next(iter(self._sessions.values()))
            if now - oldest.last_active_at <= self.idle_timeout_sec:
                break
            self._sessions.popitem(last=False)
        return before - len(self._sessions)

    def get_or_create(self, client_id: str, session_id: str) -> SessionState:
        self.evict_expired()
        key = (client_id, session_id)
        st = self._sessions.get(key)
        now = time.monotonic()
        if st is None:
            st = SessionState(
                client_id=client_id,
                session_id=session_id,
                mode=self.default_mode,
                loaded_modules=set(),
                created_at=now,
                last_active_at=now,
            )
            self._sessions[key] = st
        else:
            st.last_active_at = now
            self._sessions.move_to_end(key)
        return st

    def iter_sessions(self) -> list[SessionState]:
        self.evict_expired()
        return list(self._sessions.values())

    def drop_session(self, client_id: str, session_id: str) -> None:
        self._sessions.pop((client_id, session_id), None)

    def active_count(self) -> int:
        self.evict_expired()
        return len(self._sessions)
