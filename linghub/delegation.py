"""Loopback OAuth token delegation client for LingHub.

Exchanges a live caller Hub access token for a short-lived, single-resource,
least-privilege downstream access token via ling-oauth's loopback-only
/internal/delegate endpoint. Never forwards the raw Hub token to upstreams
and never holds any permanent super-secret.
"""
from __future__ import annotations

import os
from dataclasses import dataclass

import httpx


class DelegationError(PermissionError):
    def __init__(self, code: str, message: str, status_code: int = 403):
        super().__init__(message)
        self.code = code
        self.status_code = status_code


@dataclass(frozen=True)
class DelegatedToken:
    access_token: str
    expires_in: int
    resource: str
    scopes: tuple[str, ...]
    client_id: str


class OAuthDelegationClient:
    def __init__(self, oauth_internal_url: str | None = None, *, timeout_sec: float = 10.0):
        base = (oauth_internal_url or os.environ.get("LING_OAUTH_INTERNAL_URL", "http://127.0.0.1:18773")).rstrip("/")
        self.delegate_url = f"{base}/internal/delegate"
        self._client = httpx.AsyncClient(timeout=timeout_sec, trust_env=False)

    async def aclose(self) -> None:
        await self._client.aclose()

    async def delegate(
        self,
        *,
        hub_token: str,
        target_resource: str,
        requested_scopes: list[str],
        ttl_sec: int = 45,
    ) -> DelegatedToken:
        try:
            resp = await self._client.post(
                self.delegate_url,
                json={
                    "hub_token": hub_token,
                    "target_resource": target_resource,
                    "requested_scopes": list(requested_scopes),
                    "ttl_sec": int(ttl_sec),
                },
            )
        except httpx.HTTPError as exc:
            raise DelegationError("oauth_unavailable", f"OAuth delegation service unreachable: {type(exc).__name__}", 503) from exc

        try:
            body = resp.json()
        except Exception:
            body = {}

        if resp.status_code != 200:
            code = str(body.get("error") or "delegation_failed")
            desc = str(body.get("error_description") or f"Delegation failed with HTTP {resp.status_code}")
            raise DelegationError(code, desc, resp.status_code)

        return DelegatedToken(
            access_token=str(body["access_token"]),
            expires_in=int(body.get("expires_in", ttl_sec)),
            resource=str(body["resource"]),
            scopes=tuple(body.get("scopes") or ()),
            client_id=str(body.get("client_id") or ""),
        )
