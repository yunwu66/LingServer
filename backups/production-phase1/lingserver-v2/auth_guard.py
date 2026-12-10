"""Unified OAuth authentication & admin authorization entry point for all Ling MCP services.

Replaces duplicated L0-L3 / BL1-BL3 / DL0-DL3 / HUB-* scope matrices and the secondary
trusted-project-clients.json allowlist with a single authoritative check against ling-oauth.
"""
from __future__ import annotations

from typing import Callable

from mcp.server.auth.middleware.auth_context import get_access_token

from oauth import ADMIN_SCOPE, ISSUER_BY_RESOURCE, ISSUER_BY_SLUG, RESOURCE, Provider


class AuthorizationDeniedError(PermissionError):
    """Raised when an incoming MCP request lacks a valid, owner-approved OAuth token."""


class UnifiedTokenVerifier:
    """Single live token verifier shared by LingHub, LingServer, LingBili, and LingDesktop."""

    def __init__(
        self,
        expected_resource: str = RESOURCE,
        *,
        issuer_slug: str | None = None,
        on_denied: Callable[[int, str, str], None] | None = None,
    ):
        self._expected_resource = expected_resource
        self._issuer_spec = ISSUER_BY_SLUG.get(issuer_slug) if issuer_slug else None
        self._on_denied = on_denied

    async def verify_token(self, token: str):
        provider = Provider(issuer_spec=self._issuer_spec)
        tok = await provider.load_access_token(token, expected_resource=self._expected_resource)
        if tok is None:
            if self._on_denied is not None:
                self._on_denied(401, "invalid_or_wrong_resource_token", "")
            return None
        return tok


def require_admin(expected_resource: str = RESOURCE, *, on_denied: Callable[[int, str, str], None] | None = None) -> str:
    """Verify the current MCP request carries an active, resource-bound OAuth admin token."""
    token = get_access_token()
    spec = ISSUER_BY_RESOURCE.get(expected_resource)
    canonical = spec.internal_resource if spec is not None else expected_resource
    if token is None or token.resource != canonical:
        if on_denied is not None:
            on_denied(401, "missing_or_mismatched_token", token.client_id if token else "")
        raise AuthorizationDeniedError("Missing or invalid OAuth admin token for this resource.")
    return token.client_id


__all__ = [
    "ADMIN_SCOPE",
    "AuthorizationDeniedError",
    "UnifiedTokenVerifier",
    "require_admin",
]
