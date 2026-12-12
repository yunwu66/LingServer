"""Loopback OAuth token delegation client for LingHub (unified admin authorization)."""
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
    def __init__(
        self,
        oauth_internal_url: str | None = None,
        *,
        timeout_sec: float = 10.0,
        resource_aliases: dict[str, str] | None = None,
    ):
        self._resources = dict(resource_aliases or {})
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
        ttl_sec: int = 45,
    ) -> DelegatedToken:
        try:
            resp = await self._client.post(
                self.delegate_url,
                json={
                    "hub_token": hub_token,
                    "target_resource": target_resource,
                    "ttl_sec": int(ttl_sec),
                },
            )
        except httpx.HTTPError as exc:
            raise DelegationError("oauth_unavailable", f"OAuth delegation service unreachable: {type(exc).__name__}", 503) from exc

        try:
            body = resp.json()
        except ValueError:
            body = {}
        if not isinstance(body, dict):
            body = {}

        if resp.status_code != 200:
            code = str(body.get("error") or "delegation_failed")
            desc = str(body.get("error_description") or f"Delegation failed with HTTP {resp.status_code}")
            raise DelegationError(code, desc, resp.status_code)

        # Public issuer aliases may map to a distinct, registered internal origin.
        # Reject mismatches and malformed successes without reporting raw credentials.
        expected_resource = self._resources.get(target_resource, target_resource)
        token = body.get("access_token")
        ttl = body.get("expires_in")
        scopes = body.get("scopes", [])
        if (
            body.get("resource") != expected_resource
            or not isinstance(token, str)
            or not token.isascii()
            or not token.isprintable()
            or not token
            or " " in token
            or type(ttl) is not int
            or not 0 < ttl <= 60
            or not isinstance(scopes, list)
            or not all(isinstance(s, str) for s in scopes)
            or str(body.get("token_type", "Bearer")).lower() != "bearer"
        ):
            raise DelegationError("invalid_delegation", "OAuth delegation response failed validation.", 502)
        return DelegatedToken(
            access_token=token,
            expires_in=ttl,
            resource=expected_resource,
            scopes=tuple(scopes),
            client_id=str(body.get("client_id") or ""),
        )
