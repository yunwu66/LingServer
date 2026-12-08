"""Core authorization, role, and error models for LingServer v2 L2/L3."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import FrozenSet


class Role(IntEnum):
    """Access levels aligned with LingServer v2 permission model."""

    L0_OBSERVE = 0
    L1_WORKSPACE = 1
    L2_OPS = 2
    L3_ADMIN = 3


class OpsError(Exception):
    """Structured operational error with HTTP-compatible status code."""

    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code
        self.message = message

    def to_dict(self) -> dict[str, object]:
        return {
            "error": self.code,
            "message": self.message,
            "status_code": self.status_code,
        }


@dataclass(frozen=True)
class AuthContext:
    """Verified caller identity populated by the existing OAuth middleware."""

    actor_id: str
    role: Role
    authenticated: bool = True
    token_revoked: bool = False
    l3_granted_actions: FrozenSet[str] = field(default_factory=frozenset)

    def require_authenticated(self) -> None:
        if not self.authenticated or not self.actor_id or self.token_revoked:
            raise OpsError(401, "unauthorized", "Valid, non-revoked OAuth token required.")

    def require_role(self, minimum: Role) -> None:
        self.require_authenticated()
        if self.role < minimum:
            raise OpsError(
                403,
                "forbidden_role",
                f"Role {minimum.name} required; caller has {self.role.name}.",
            )

    def require_l3_action(self, action_id: str) -> None:
        """Enforce both L3 role and explicit per-action authorization."""
        self.require_role(Role.L3_ADMIN)
        if action_id not in self.l3_granted_actions:
            raise OpsError(
                403,
                "forbidden_action",
                f"L3 action '{action_id}' is not individually authorized for this token.",
            )
