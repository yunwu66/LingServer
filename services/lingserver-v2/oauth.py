"""Unified OAuth 2.1 authorization server for LingHub and Ling MCP services.

Retains:
- Dynamic Client Registration (DCR) with strict approved redirect URI validation (ChatGPT/Gemini/Claude)
- S256 PKCE + owner pairing approval (/pair/ + CLI approve / approve-client / revoke-client)
- Multi-issuer RFC 8414 / RFC 9728 discovery and loopback-only /internal/delegate
- Full backward compatibility with existing oauth.sqlite3 clients and active tokens

Removed (Phase 1 architecture optimization):
- L0-L3 / BL1-BL3 / B0-B1 / DL0-DL3 / HUB-* tiered permission matrices and per-module scope restrictions
- All owner-approved clients receive unified full business admin authorization (ling:admin).
"""
from __future__ import annotations

import argparse
import anyio
import hashlib
import json
import os
import re
import secrets
import sys
import time
from dataclasses import dataclass
from html import escape
from pathlib import Path
from urllib.parse import urlsplit

from mcp.server.auth.handlers.authorize import AuthorizationHandler
from mcp.server.auth.handlers.metadata import MetadataHandler
from mcp.server.auth.handlers.register import RegistrationHandler
from mcp.server.auth.handlers.token import TokenHandler
from mcp.server.auth.middleware.client_auth import AuthenticationError, ClientAuthenticator
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    RefreshToken,
    RegistrationError,
    TokenError,
    construct_redirect_uri,
)
from mcp.server.auth.routes import (
    cors_middleware,
    create_auth_routes,
    create_protected_resource_routes,
)
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthMetadata, OAuthToken
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from workspace import transaction


ORIGIN = os.environ.get("LING_ORIGIN", "http://127.0.0.1:8765").rstrip("/")
RESOURCE = ORIGIN + "/v2/mcp"
BILI_RESOURCE = ORIGIN + "/bili/mcp"
DESKTOP_RESOURCE = ORIGIN + "/desktop/mcp"
HUB_RESOURCE = ORIGIN + "/hub/mcp"
LEGACY_ISSUER_DB = ""

DATABASE = Path(os.environ.get("LING_OAUTH_DB", "state/oauth.sqlite3"))
ISSUERS_CONFIG_FILE = Path(
    os.environ.get("LING_OAUTH_ISSUERS_FILE", str(Path(__file__).resolve().with_name("oauth-issuers.json")))
)
ALLOWED_REDIRECTS = frozenset(os.environ.get("LING_REDIRECTS", "").split())
GEMINI_DCR_ENABLED = os.environ.get("LING_GEMINI_DCR") == "1"
CHATGPT_REDIRECTS = frozenset({
    "https://lingserver-cloud.biganvil6.chatgpt.site/oauth/lingserver/callback",
    "https://chatgpt.com/connector_platform_oauth_redirect",
    "https://platform.openai.com/apps-manage/oauth",
})
GOOGLE_REDIRECT_HOSTS = {
    "oauth-redirect.googleusercontent.com",
    "oauth-redirect-sandbox.googleusercontent.com",
    "oauth-redirect-test.googleusercontent.com",
}
CLAUDE_REDIRECT_HOSTS = frozenset({"claude.ai", "claude.com"})
CLAUDE_REDIRECT_PATH = "/api/mcp/auth_callback"

# Unified admin authorization model (no L0-L3 / BL / DL tiering)
ADMIN_SCOPE = "ling:admin"
ADMIN_ROLE = "ADMIN"
SCOPES = [ADMIN_SCOPE]

# Legacy scope names accepted passively from already-configured OAuth clients during
# DCR / authorize / refresh so existing ChatGPT/Gemini/Claude bindings never break.
LEGACY_SCOPE_HINTS: dict[str, str] = {
    "ling:observe": "/v2/mcp",
    "ling:dev": "/v2/mcp",
    "ling:ops": "/v2/mcp",
    "ling:control": "/v2/mcp",
    "bili:read": "/bili/mcp",
    "bili:browse": "/bili/mcp",
    "bili:watch": "/bili/mcp",
    "bili:account": "/bili/mcp",
    "bili:state": "/bili/mcp",
    "bili:dm": "/bili/mcp",
    "desktop:status": "/desktop/mcp",
    "desktop:observe": "/desktop/mcp",
    "desktop:operate": "/desktop/mcp",
    "desktop:manage": "/desktop/mcp",
    "hub:use": "/hub/mcp",
}
ACCEPTED_SCOPES = [ADMIN_SCOPE, *LEGACY_SCOPE_HINTS.keys()]

DEFAULT_ISSUER_CONFIG = {
    "version": 2,
    "legacy_issuer_enabled": True,
    "issuers": [
        {
            "slug": "v2",
            "label": "LingServer (/v2/mcp)",
            "resource_path": "/v2/mcp",
            "issuer_path": "/oauth/v2",
            "scopes": [ADMIN_SCOPE],
            "roles": {ADMIN_ROLE: [ADMIN_SCOPE]},
            "default_approve_role": ADMIN_ROLE,
        },
        {
            "slug": "bili",
            "label": "LingBili (/bili/mcp)",
            "resource_path": "/bili/mcp",
            "issuer_path": "/oauth/bili",
            "scopes": [ADMIN_SCOPE],
            "roles": {ADMIN_ROLE: [ADMIN_SCOPE]},
            "default_approve_role": ADMIN_ROLE,
        },
        {
            "slug": "desktop",
            "label": "LingDesktop (/desktop/mcp)",
            "resource_path": "/desktop/mcp",
            "issuer_path": "/oauth/desktop",
            "scopes": [ADMIN_SCOPE],
            "roles": {ADMIN_ROLE: [ADMIN_SCOPE]},
            "default_approve_role": ADMIN_ROLE,
        },
        {
            "slug": "hub",
            "label": "LingHub (/hub/mcp)",
            "aggregator": True,
            "resource_path": "/hub/mcp",
            "issuer_path": "/oauth/hub",
            "scopes": [ADMIN_SCOPE],
            "roles": {ADMIN_ROLE: [ADMIN_SCOPE]},
            "default_approve_role": ADMIN_ROLE,
        },
    ],
}


@dataclass(frozen=True)
class IssuerSpec:
    slug: str
    label: str
    public_origin: str
    resource_path: str
    issuer_path: str
    resource: str
    internal_resource: str
    issuer: str
    scopes: tuple[str, ...]
    default_approve_role: str = ADMIN_ROLE
    aggregator: bool = False


def _validate_path(path: str, *, require_prefix: str = "/") -> str:
    if not isinstance(path, str) or not path.startswith(require_prefix) or path.endswith("/"):
        raise ValueError(f"Invalid path '{path}': must start with '{require_prefix}' and not end with '/'.")
    parts = [p for p in path.split("/") if p]
    if not parts or any(p in {".", ".."} or not re.fullmatch(r"[A-Za-z0-9._-]+", p) for p in parts):
        raise ValueError(f"Invalid path segments in '{path}'.")
    return path


def load_issuer_registry(
    origin: str = ORIGIN,
    config_file: Path | None = None,
) -> tuple[bool, list[IssuerSpec]]:
    cfg_path = config_file if config_file is not None else ISSUERS_CONFIG_FILE
    if cfg_path.is_file():
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    else:
        raw = DEFAULT_ISSUER_CONFIG

    legacy_enabled = bool(raw.get("legacy_issuer_enabled", True))
    specs: list[IssuerSpec] = []
    seen_slugs: set[str] = set()
    seen_resources: set[str] = set()
    seen_issuers: set[str] = set()

    for item in raw.get("issuers", []):
        slug = str(item["slug"]).strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", slug):
            raise ValueError(f"Invalid issuer slug: {slug}")
        if slug in seen_slugs:
            raise ValueError(f"Duplicate issuer slug: {slug}")
        resource_path = _validate_path(str(item["resource_path"]).strip(), require_prefix="/")
        issuer_path = _validate_path(str(item.get("issuer_path") or f"/oauth/{slug}").strip(), require_prefix="/oauth/")
        public_origin = str(item.get("public_origin") or origin).strip().rstrip("/")
        if not re.fullmatch(r"https?://[A-Za-z0-9._:-]+", public_origin):
            raise ValueError(f"Issuer '{slug}' has invalid public_origin: {public_origin}")
        res_url = public_origin + resource_path
        internal_res_url = origin.rstrip("/") + resource_path
        iss_url = public_origin + issuer_path
        if res_url in seen_resources or iss_url in seen_issuers:
            raise ValueError(f"Duplicate resource or issuer URL in '{slug}'.")
        seen_slugs.add(slug)
        seen_resources.add(res_url)
        seen_issuers.add(iss_url)

        specs.append(
            IssuerSpec(
                slug=slug,
                label=str(item.get("label") or f"{slug} ({resource_path})"),
                public_origin=public_origin,
                resource_path=resource_path,
                issuer_path=issuer_path,
                resource=res_url,
                internal_resource=internal_res_url,
                issuer=iss_url,
                scopes=(ADMIN_SCOPE,),
                default_approve_role=ADMIN_ROLE,
                aggregator=bool(item.get("aggregator", False)),
            )
        )
    return legacy_enabled, specs


LEGACY_ISSUER_ENABLED, ISSUER_SPECS = load_issuer_registry(ORIGIN)
ISSUER_BY_SLUG: dict[str, IssuerSpec] = {s.slug: s for s in ISSUER_SPECS}
ISSUER_BY_URL: dict[str, IssuerSpec] = {s.issuer: s for s in ISSUER_SPECS}
ISSUER_BY_RESOURCE: dict[str, IssuerSpec] = {}
for _spec in ISSUER_SPECS:
    ISSUER_BY_RESOURCE[_spec.internal_resource] = _spec
    ISSUER_BY_RESOURCE[_spec.resource] = _spec

RESOURCES = frozenset(ISSUER_BY_RESOURCE.keys())
ALL_SCOPES: list[str] = [ADMIN_SCOPE]


def normalize_issuer_db(value: str | None) -> str:
    if not value:
        return LEGACY_ISSUER_DB
    cleaned = str(value).strip().rstrip("/")
    if not cleaned or cleaned in {"legacy", "root", ORIGIN}:
        return LEGACY_ISSUER_DB
    if cleaned in ISSUER_BY_SLUG:
        return ISSUER_BY_SLUG[cleaned].issuer
    return cleaned


def display_issuer(issuer_db: str) -> str:
    return issuer_db if issuer_db else ORIGIN


def lookup_auto_approve(
    db,
    client_id: str,
    redirect_uri: str,
    target_resource: str,
    issuer_db: str = LEGACY_ISSUER_DB,
) -> bool:
    """Check whether an owner-registered reconnect rule matches (issuer, resource)."""
    for m_type, m_val in (("client_id", client_id), ("redirect_uri", redirect_uri)):
        row = db.execute(
            "SELECT 1 FROM auto_approve_rules WHERE match_type = ? AND match_value = ? AND resource = ? AND issuer = ?",
            (m_type, m_val, target_resource, issuer_db),
        ).fetchone()
        if row is not None:
            return True
    return False


def lookup_client_approval(
    db,
    client_id: str,
    redirect_uri: str,
    target_resource: str,
    issuer_db: str = LEGACY_ISSUER_DB,
) -> str:
    """Return 'approved' | 'revoked' | 'pending' for a registered client."""
    row = db.execute(
        "SELECT status, resource, redirect_uris FROM client_approvals WHERE client_id = ? AND issuer = ?",
        (client_id, issuer_db),
    ).fetchone()
    if row is None:
        return "pending"
    status = str(row["status"] or "pending")
    if status == "revoked":
        return "revoked"
    if status != "approved":
        return "pending"
    if row["resource"] and row["resource"] != target_resource:
        return "pending"
    try:
        approved_uris = set(json.loads(row["redirect_uris"] or "[]"))
    except Exception:
        approved_uris = set()
    if not approved_uris or redirect_uri not in approved_uris or not redirect_allowed(redirect_uri):
        return "pending"
    return "approved"


PAIR_WINDOW = 600
ACCESS_WINDOW = 900
HUB_ACCESS_WINDOW = 86400
REFRESH_WINDOW = 7 * 86400
HUB_REFRESH_WINDOW = 30 * 86400
HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (
    id TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    issuer TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS pending (
    id TEXT PRIMARY KEY,
    browser_digest TEXT NOT NULL UNIQUE,
    client_id TEXT NOT NULL,
    params TEXT NOT NULL,
    expires INTEGER NOT NULL,
    role TEXT,
    issuer TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS credentials (
    kind TEXT NOT NULL,
    digest TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    expires INTEGER NOT NULL,
    data TEXT NOT NULL,
    family TEXT,
    issuer TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS credential_expiry ON credentials(expires);
CREATE INDEX IF NOT EXISTS credential_family ON credentials(family);
CREATE TABLE IF NOT EXISTS auto_approve_rules (
    rule_key TEXT PRIMARY KEY,
    match_type TEXT NOT NULL,
    match_value TEXT NOT NULL,
    resource TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    issuer TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_auto_approve_lookup ON auto_approve_rules(match_type, match_value, resource);
CREATE TABLE IF NOT EXISTS client_approvals (
    client_id TEXT PRIMARY KEY,
    issuer TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    resource TEXT NOT NULL DEFAULT '',
    role TEXT,
    scopes TEXT NOT NULL DEFAULT '[]',
    redirect_uris TEXT NOT NULL DEFAULT '[]',
    registered_at INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0,
    approved_at INTEGER,
    revoked_at INTEGER,
    note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_client_approvals_status ON client_approvals(issuer, status);
"""


def _ensure_issuer_columns(db) -> None:
    for table in ("clients", "pending", "credentials", "auto_approve_rules"):
        cols = {row["name"] for row in db.execute(f"PRAGMA table_info({table})").fetchall()}
        if "issuer" not in cols:
            db.execute(f"ALTER TABLE {table} ADD COLUMN issuer TEXT NOT NULL DEFAULT ''")
    db.execute("CREATE INDEX IF NOT EXISTS idx_clients_issuer ON clients(issuer)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_credentials_issuer ON credentials(issuer, client_id, kind)")
    db.execute(
        "CREATE INDEX IF NOT EXISTS idx_auto_approve_issuer ON auto_approve_rules(issuer, match_type, match_value, resource)"
    )


def initialize():
    with transaction(DATABASE, write=True) as db:
        db.executescript(SCHEMA)
        _ensure_issuer_columns(db)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def is_chatgpt_redirect(uri: str) -> bool:
    if uri in CHATGPT_REDIRECTS:
        return True
    parsed = urlsplit(uri)
    if (
        parsed.scheme != "https"
        or parsed.netloc not in {"chatgpt.com", "platform.openai.com"}
        or parsed.query
        or parsed.fragment
        or {".", ".."}.intersection(parsed.path.split("/"))
    ):
        return False
    return re.fullmatch(
        r"/(?:connector_platform_oauth_redirect|connector/oauth/[A-Za-z0-9._-]+|aip/[A-Za-z0-9._-]+/oauth/callback|apps-manage/oauth(?:/[A-Za-z0-9._-]+)?)",
        parsed.path,
    ) is not None


def is_claude_redirect(uri: str) -> bool:
    parsed = urlsplit(uri)
    if (
        parsed.scheme != "https"
        or parsed.netloc not in CLAUDE_REDIRECT_HOSTS
        or parsed.query
        or parsed.fragment
        or {".", ".."}.intersection(parsed.path.split("/"))
    ):
        return False
    return parsed.path == CLAUDE_REDIRECT_PATH


def redirect_allowed(uri: str) -> bool:
    if uri in ALLOWED_REDIRECTS or is_chatgpt_redirect(uri) or is_claude_redirect(uri):
        return True
    if not GEMINI_DCR_ENABLED:
        return False
    parsed = urlsplit(uri)
    return (
        parsed.scheme == "https"
        and parsed.netloc in GOOGLE_REDIRECT_HOSTS
        and not parsed.query
        and not parsed.fragment
        and re.fullmatch(r"/[ar]/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*", parsed.path) is not None
        and not {".", ".."}.intersection(parsed.path.split("/"))
    )


def resolve_target_resource(
    resource: str | None,
    scopes: list[str] | None,
    *,
    issuer_spec: IssuerSpec | None = None,
) -> str:
    if issuer_spec is not None:
        if resource is not None and resource not in {issuer_spec.resource, issuer_spec.internal_resource}:
            raise AuthorizeError("invalid_request", f"Resource mismatch for issuer {issuer_spec.slug}.")
        return issuer_spec.internal_resource

    if resource is not None:
        if resource not in RESOURCES or ISSUER_BY_RESOURCE[resource].aggregator:
            raise AuthorizeError("invalid_request", "Resource mismatch.")
        return ISSUER_BY_RESOURCE[resource].internal_resource

    # Legacy issuer fallback: infer resource from legacy scope prefix if provided
    hinted_paths = {LEGACY_SCOPE_HINTS[s] for s in (scopes or []) if s in LEGACY_SCOPE_HINTS and LEGACY_SCOPE_HINTS[s] != "/hub/mcp"}
    if len(hinted_paths) == 1:
        candidate = ORIGIN + next(iter(hinted_paths))
        if candidate in ISSUER_BY_RESOURCE:
            return ISSUER_BY_RESOURCE[candidate].internal_resource
    return RESOURCE


def store(db, kind, secret, client_id, expires, data, family=None, issuer_db: str = LEGACY_ISSUER_DB):
    db.execute(
        "INSERT INTO credentials (kind, digest, client_id, expires, data, family, issuer) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (kind, digest(secret), client_id, expires, json.dumps(data), family, issuer_db),
    )


def credential(db, kind, secret, client_id=None, issuer_db: str | None = None):
    if issuer_db is None:
        row = db.execute(
            "SELECT * FROM credentials WHERE kind = ? AND digest = ? AND expires > ?",
            (kind, digest(secret), int(time.time())),
        ).fetchone()
    else:
        row = db.execute(
            "SELECT * FROM credentials WHERE kind = ? AND digest = ? AND expires > ? AND issuer = ?",
            (kind, digest(secret), int(time.time()), issuer_db),
        ).fetchone()
    if row is None or (client_id is not None and row["client_id"] != client_id):
        return None
    return row


def _is_hub_issuer(issuer_db: str) -> bool:
    hub_spec = ISSUER_BY_SLUG.get("hub")
    return bool(hub_spec is not None and issuer_db == hub_spec.issuer)


def mint(
    db,
    client_id,
    scopes,
    family,
    family_expires,
    resource: str = RESOURCE,
    issuer_db: str = LEGACY_ISSUER_DB,
):
    now = int(time.time())
    access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    access_window = HUB_ACCESS_WINDOW if _is_hub_issuer(issuer_db) else ACCESS_WINDOW
    access_expires = min(now + access_window, family_expires)
    granted = list(dict.fromkeys(scopes or [ADMIN_SCOPE]))
    data = {"scopes": granted, "resource": resource}
    store(db, "access", access, client_id, access_expires, data, family, issuer_db=issuer_db)
    store(db, "refresh", refresh, client_id, family_expires, data, family, issuer_db=issuer_db)
    return OAuthToken(
        access_token=access,
        refresh_token=refresh,
        scope=" ".join(granted),
        expires_in=access_expires - now,
    )


class Provider:
    def __init__(self, issuer_spec: IssuerSpec | None = None):
        self.issuer_spec = issuer_spec
        self.issuer_db = issuer_spec.issuer if issuer_spec is not None else LEGACY_ISSUER_DB

    async def get_client(self, client_id):
        with transaction(DATABASE) as db:
            row = db.execute(
                "SELECT data FROM clients WHERE id = ? AND issuer = ?",
                (client_id, self.issuer_db),
            ).fetchone()
            if not row:
                return None
            info = OAuthClientInformationFull.model_validate_json(row[0])
            merged = list(dict.fromkeys([*(info.scope or "").split(), *ACCEPTED_SCOPES]))
            return info.model_copy(update={"scope": " ".join(merged)})

    async def register_client(self, info):
        redirects = {str(uri) for uri in info.redirect_uris or []}
        if not redirects or not all(redirect_allowed(uri) for uri in redirects):
            print(
                f"[oauth] rejected register issuer={self.issuer_spec.slug if self.issuer_spec else 'legacy'} redirect_uris={sorted(redirects)}",
                file=sys.stderr,
                flush=True,
            )
            raise RegistrationError("invalid_redirect_uri", "Callback address is outside the approved list.")
        with transaction(DATABASE, write=True) as db:
            if db.execute("SELECT count(*) FROM clients").fetchone()[0] >= 200:
                raise RegistrationError("invalid_client_metadata", "Client registration capacity reached.")
            now = int(time.time())
            db.execute(
                "INSERT INTO clients (id, data, issuer) VALUES (?, ?, ?)",
                (info.client_id, info.model_dump_json(), self.issuer_db),
            )
            default_res = self.issuer_spec.internal_resource if self.issuer_spec is not None else ""
            db.execute(
                """
                INSERT OR IGNORE INTO client_approvals
                (client_id, issuer, status, resource, role, scopes, redirect_uris, registered_at, updated_at, note)
                VALUES (?, ?, 'pending', ?, NULL, '[]', ?, ?, ?, '')
                """,
                (
                    info.client_id,
                    self.issuer_db,
                    default_res,
                    json.dumps(sorted(redirects)),
                    now,
                    now,
                ),
            )
        print(
            f"[oauth-register] issuer={self.issuer_spec.slug if self.issuer_spec else 'legacy'} "
            f"client={info.client_id} status=pending redirect_uris={sorted(redirects)}",
            file=sys.stderr,
            flush=True,
        )

    async def authorize(self, client, params):
        target_resource = resolve_target_resource(params.resource, params.scopes, issuer_spec=self.issuer_spec)
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", params.code_challenge):
            raise AuthorizeError("invalid_request", "S256 PKCE challenge required.")
        if not redirect_allowed(str(params.redirect_uri)):
            raise AuthorizeError("invalid_request", "The callback is no longer approved.")
        normalized = params.model_copy(update={"resource": target_resource})
        browser_key = secrets.token_urlsafe(32)
        now = int(time.time())
        revoked_denied = False
        too_many_pending = False
        redirect_result = None

        with transaction(DATABASE, write=True) as db:
            db.execute("DELETE FROM pending WHERE expires <= ?", (now,))
            db.execute("DELETE FROM credentials WHERE expires <= ?", (now,))
            approval_status = lookup_client_approval(
                db,
                client.client_id,
                str(params.redirect_uri),
                target_resource,
                issuer_db=self.issuer_db,
            )
            if approval_status == "revoked":
                revoked_denied = True
            elif approval_status == "approved" or lookup_auto_approve(
                db,
                client.client_id,
                str(params.redirect_uri),
                target_resource,
                issuer_db=self.issuer_db,
            ):
                code = AuthorizationCode(
                    code=secrets.token_urlsafe(32),
                    scopes=[ADMIN_SCOPE],
                    expires_at=now + 300,
                    client_id=client.client_id,
                    code_challenge=params.code_challenge,
                    redirect_uri=params.redirect_uri,
                    redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
                    resource=target_resource,
                    subject="owner",
                )
                store(
                    db,
                    "code",
                    code.code,
                    code.client_id,
                    int(code.expires_at),
                    code.model_dump(mode="json", exclude={"code"}),
                    issuer_db=self.issuer_db,
                )
                print(
                    f"[oauth-approved] issuer={self.issuer_spec.slug if self.issuer_spec else 'legacy'} "
                    f"client={client.client_id[:8]} resource={target_resource} role={ADMIN_ROLE}",
                    file=sys.stderr,
                    flush=True,
                )
                redirect_result = construct_redirect_uri(str(params.redirect_uri), code=code.code, state=params.state)
            else:
                pending_cnt = db.execute(
                    "SELECT count(*) FROM pending WHERE client_id = ? AND issuer = ?",
                    (client.client_id, self.issuer_db),
                ).fetchone()[0]
                if pending_cnt >= 5:
                    too_many_pending = True
                else:
                    db.execute(
                        "INSERT INTO pending (id, browser_digest, client_id, params, expires, role, issuer) VALUES (?, ?, ?, ?, ?, NULL, ?)",
                        (
                            secrets.token_hex(8),
                            digest(browser_key),
                            client.client_id,
                            normalized.model_dump_json(),
                            now + PAIR_WINDOW,
                            self.issuer_db,
                        ),
                    )
        if revoked_denied:
            raise AuthorizeError("access_denied", "Client access has been revoked.")
        if too_many_pending:
            raise AuthorizeError("temporarily_unavailable", "Too many pending requests for this client.")
        if redirect_result is not None:
            return redirect_result
        pair_base = self.issuer_spec.issuer if self.issuer_spec is not None else ORIGIN
        return pair_base + "/pair/" + browser_key

    async def load_authorization_code(self, client, code):
        with transaction(DATABASE) as db:
            row = credential(db, "code", code, client.client_id, issuer_db=self.issuer_db)
            return AuthorizationCode(code=code, **json.loads(row["data"])) if row else None

    async def exchange_authorization_code(self, client, code):
        with transaction(DATABASE, write=True) as db:
            row = credential(db, "code", code.code, client.client_id, issuer_db=self.issuer_db)
            if row is None or code.resource not in RESOURCES:
                raise TokenError("invalid_grant", "Authorization code has expired or been used.")
            canonical = ISSUER_BY_RESOURCE[code.resource].internal_resource
            if self.issuer_spec is not None and canonical != self.issuer_spec.internal_resource:
                raise TokenError("invalid_grant", "Authorization code resource mismatch.")
            db.execute("DELETE FROM credentials WHERE digest = ?", (row["digest"],))
            refresh_window = HUB_REFRESH_WINDOW if _is_hub_issuer(self.issuer_db) else REFRESH_WINDOW
            return mint(
                db,
                client.client_id,
                [ADMIN_SCOPE],
                secrets.token_hex(16),
                int(time.time()) + refresh_window,
                resource=canonical,
                issuer_db=self.issuer_db,
            )

    async def load_refresh_token(self, client, token):
        with transaction(DATABASE) as db:
            row = credential(db, "refresh", token, client.client_id, issuer_db=self.issuer_db)
            if row:
                # Report accepted scopes so SDK never fails on legacy client refresh scope strings
                stored_scopes = json.loads(row["data"]).get("scopes") or [ADMIN_SCOPE]
                merged = list(dict.fromkeys([*stored_scopes, *ACCEPTED_SCOPES]))
                return RefreshToken(
                    token=token,
                    client_id=client.client_id,
                    scopes=merged,
                    expires_at=row["expires"],
                    subject="owner",
                )
            return None

    async def exchange_refresh_token(self, client, token, scopes):
        with transaction(DATABASE, write=True) as db:
            row = credential(db, "refresh", token.token, client.client_id, issuer_db=self.issuer_db)
            if row is None:
                raise TokenError("invalid_grant", "Refresh token has expired or been used.")
            ap = db.execute("SELECT status FROM client_approvals WHERE client_id = ?", (client.client_id,)).fetchone()
            if ap is not None and ap["status"] == "revoked":
                raise TokenError("invalid_grant", "Client access has been revoked.")
            stored = json.loads(row["data"])
            target_resource = stored.get("resource", RESOURCE)
            target_spec = ISSUER_BY_RESOURCE.get(target_resource)
            if target_spec is None:
                raise TokenError("invalid_grant", "Unknown token resource.")
            if self.issuer_spec is not None and target_spec.internal_resource != self.issuer_spec.internal_resource:
                raise TokenError("invalid_grant", "Refresh token resource mismatch.")
            db.execute("DELETE FROM credentials WHERE family = ? AND issuer = ?", (row["family"], self.issuer_db))
            return mint(
                db,
                client.client_id,
                [ADMIN_SCOPE],
                row["family"],
                row["expires"],
                resource=target_spec.internal_resource,
                issuer_db=self.issuer_db,
            )

    async def load_access_token(self, token, expected_resource: str = RESOURCE):
        return await anyio.to_thread.run_sync(self._lookup_access_token, token, expected_resource)

    def _lookup_access_token(self, token, expected_resource):
        with transaction(DATABASE) as db:
            row = credential(db, "access", token)
            if row is None:
                return None
            # Reject tokens belonging to revoked clients immediately
            ap = db.execute("SELECT status FROM client_approvals WHERE client_id = ?", (row["client_id"],)).fetchone()
            if ap is not None and ap["status"] == "revoked":
                return None
            data = json.loads(row["data"])
            expected_spec = ISSUER_BY_RESOURCE.get(expected_resource)
            canonical_expected = expected_spec.internal_resource if expected_spec is not None else expected_resource
            if data.get("resource") != canonical_expected:
                return None
            row_issuer = row["issuer"] if "issuer" in row.keys() else LEGACY_ISSUER_DB
            if expected_spec is not None and expected_spec.aggregator:
                allowed_issuers = {expected_spec.issuer}
            else:
                allowed_issuers = {LEGACY_ISSUER_DB}
                if expected_spec is not None:
                    allowed_issuers.add(expected_spec.issuer)
            if row_issuer not in allowed_issuers:
                return None
            # Normalize active legacy or new tokens to include unified admin scope
            scopes = list(dict.fromkeys([*(data.get("scopes") or []), ADMIN_SCOPE]))
            return AccessToken(
                token=token,
                client_id=row["client_id"],
                expires_at=row["expires"],
                subject="owner",
                claims={"iss": display_issuer(row_issuer)},
                resource=canonical_expected,
                scopes=scopes,
            )

    async def revoke_token(self, token):
        self.revoke_client_token(token.client_id, token.token)

    def revoke_client_token(self, client_id, token):
        with transaction(DATABASE, write=True) as db:
            row = db.execute(
                "SELECT family FROM credentials WHERE digest = ? AND client_id = ? AND issuer = ? AND family IS NOT NULL",
                (digest(token), client_id, self.issuer_db),
            ).fetchone()
            if row:
                if self.issuer_spec is not None and self.issuer_spec.aggregator:
                    db.execute("DELETE FROM credentials WHERE family = ?", (row["family"],))
                else:
                    db.execute(
                        "DELETE FROM credentials WHERE family = ? AND issuer = ?",
                        (row["family"], self.issuer_db),
                    )


def _make_pair_handler(issuer_spec: IssuerSpec | None):
    issuer_db = issuer_spec.issuer if issuer_spec is not None else LEGACY_ISSUER_DB

    async def pair(request: Request):
        with transaction(DATABASE, write=request.method == "POST") as db:
            row = db.execute(
                "SELECT * FROM pending WHERE browser_digest = ? AND expires > ? AND issuer = ?",
                (digest(request.path_params["key"]), int(time.time()), issuer_db),
            ).fetchone()
            if row is None:
                return HTMLResponse("<p>Pairing request expired or already completed.</p>", 404, HEADERS)
            params = AuthorizationParams.model_validate_json(row["params"])
            target_resource = resolve_target_resource(params.resource, params.scopes, issuer_spec=issuer_spec)
            target_spec = ISSUER_BY_RESOURCE[target_resource]
            service_label = target_spec.label
            issuer_label = display_issuer(issuer_db)

            if request.method == "GET":
                button = '<form method="post"><button>Continue to client</button></form>' if row["role"] else ""
                return HTMLResponse(
                    f"<h1>{escape(service_label)} pairing</h1><p>Request: <code>{row['id']}</code></p>"
                    f"<p>Issuer: <code>{escape(issuer_label)}</code></p>"
                    f"<p>Resource: <code>{escape(target_resource)}</code></p>"
                    f"<p>Show the request ID to the server owner. Reload after approval.</p>{button}",
                    headers=HEADERS,
                )
            expected_origin = issuer_spec.public_origin if issuer_spec is not None else ORIGIN
            if request.headers.get("origin") != expected_origin:
                return HTMLResponse("<p>Open this form directly in the browser.</p>", 403, HEADERS)
            if not row["role"]:
                return HTMLResponse("<p>Waiting for owner approval.</p>", 403, HEADERS)
            if not redirect_allowed(str(params.redirect_uri)):
                return HTMLResponse("<p>The callback is no longer approved.</p>", 403, HEADERS)

            code = AuthorizationCode(
                code=secrets.token_urlsafe(32),
                scopes=[ADMIN_SCOPE],
                expires_at=int(time.time()) + 300,
                client_id=row["client_id"],
                code_challenge=params.code_challenge,
                redirect_uri=params.redirect_uri,
                redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
                resource=target_resource,
                subject="owner",
            )
            store(
                db,
                "code",
                code.code,
                code.client_id,
                int(code.expires_at),
                code.model_dump(mode="json", exclude={"code"}),
                issuer_db=issuer_db,
            )
            db.execute("DELETE FROM pending WHERE id = ?", (row["id"],))
            redirect = construct_redirect_uri(str(params.redirect_uri), code=code.code, state=params.state)

        uri_str = str(params.redirect_uri)
        if is_chatgpt_redirect(uri_str) or is_claude_redirect(uri_str) or urlsplit(redirect).netloc in GOOGLE_REDIRECT_HOSTS:
            safe_url = escape(redirect, quote=True)
            if is_chatgpt_redirect(uri_str):
                label = "Return to ChatGPT"
            elif is_claude_redirect(uri_str):
                label = "Return to Claude"
            else:
                label = "Return to Gemini"
            if uri_str == "https://lingserver-cloud.biganvil6.chatgpt.site/oauth/lingserver/callback":
                label = "Return to LingServer Cloud"
            return HTMLResponse(
                f'<meta http-equiv="refresh" content="0;url={safe_url}">'
                f'<p><a href="{safe_url}">{label}</a></p>',
                headers={**HEADERS, "Referrer-Policy": "no-referrer"},
            )
        return RedirectResponse(redirect, status_code=303, headers=HEADERS)

    return pair


def _make_token_and_revoke_handlers(provider: Provider, authenticator: ClientAuthenticator):
    token_handler = TokenHandler(provider, authenticator)
    issuer_slug = provider.issuer_spec.slug if provider.issuer_spec is not None else "legacy"
    issuer_db = provider.issuer_db
    allowed_resources = (
        frozenset({provider.issuer_spec.resource, provider.issuer_spec.internal_resource})
        if provider.issuer_spec is not None
        else RESOURCES
    )

    async def token_with_resource(request: Request):
        form = await request.form()
        requested = form.getlist("resource")
        grant_type = str(form.get("grant_type") or "")
        client_id_hint = str(form.get("client_id") or "")[:8]
        if requested:
            if len(requested) != 1 or requested[0] not in allowed_resources:
                return JSONResponse({"error": "invalid_target"}, status_code=400, headers=HEADERS)
            target = ISSUER_BY_RESOURCE[requested[0]].internal_resource
            if grant_type == "authorization_code" and form.get("code"):
                with transaction(DATABASE) as db:
                    row = credential(db, "code", str(form.get("code")), issuer_db=issuer_db)
                    if row is not None and json.loads(row["data"]).get("resource") != target:
                        return JSONResponse({"error": "invalid_target"}, status_code=400, headers=HEADERS)
            elif grant_type == "refresh_token" and form.get("refresh_token"):
                with transaction(DATABASE) as db:
                    row = credential(db, "refresh", str(form.get("refresh_token")), issuer_db=issuer_db)
                    if row is not None and json.loads(row["data"]).get("resource") != target:
                        return JSONResponse({"error": "invalid_target"}, status_code=400, headers=HEADERS)
        response = await token_handler.handle(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        if response.status_code >= 400:
            print(
                f"[oauth-token-err] issuer={issuer_slug} grant={grant_type} client={client_id_hint} status={response.status_code}",
                file=sys.stderr,
                flush=True,
            )
        return response

    async def revoke(request: Request):
        try:
            client = await authenticator.authenticate_request(request)
        except AuthenticationError:
            return JSONResponse({"error": "invalid_client"}, status_code=401, headers=HEADERS)
        token = (await request.form()).get("token")
        if not isinstance(token, str) or not token:
            return JSONResponse({"error": "invalid_request"}, status_code=400, headers=HEADERS)
        provider.revoke_client_token(client.client_id, token)
        return Response(headers=HEADERS)

    return token_with_resource, revoke


def _build_dedicated_issuer_routes(spec: IssuerSpec, registration_enabled: bool) -> list[Route]:
    provider = Provider(issuer_spec=spec)
    authenticator = ClientAuthenticator(provider)
    token_with_resource, revoke = _make_token_and_revoke_handlers(provider, authenticator)
    pair_handler = _make_pair_handler(spec)

    metadata = OAuthMetadata(
        issuer=AnyHttpUrl(spec.issuer),
        authorization_endpoint=AnyHttpUrl(f"{spec.issuer}/authorize"),
        token_endpoint=AnyHttpUrl(f"{spec.issuer}/token"),
        registration_endpoint=AnyHttpUrl(f"{spec.issuer}/register") if registration_enabled else None,
        scopes_supported=list(spec.scopes),
        response_types_supported=["code"],
        grant_types_supported=["authorization_code", "refresh_token"],
        token_endpoint_auth_methods_supported=["client_secret_post", "client_secret_basic"],
        revocation_endpoint=AnyHttpUrl(f"{spec.issuer}/revoke"),
        revocation_endpoint_auth_methods_supported=["client_secret_post", "client_secret_basic"],
        code_challenge_methods_supported=["S256"],
    )
    metadata_endpoint = cors_middleware(MetadataHandler(metadata).handle, ["GET", "OPTIONS"])

    metadata_paths = [
        f"/.well-known/oauth-authorization-server{spec.issuer_path}",
        f"/.well-known/openid-configuration{spec.issuer_path}",
        f"{spec.issuer_path}/.well-known/oauth-authorization-server",
        f"{spec.issuer_path}/.well-known/openid-configuration",
    ]
    routes: list[Route] = [Route(path, metadata_endpoint, methods=["GET", "OPTIONS"]) for path in metadata_paths]
    routes.extend([
        Route(f"{spec.issuer_path}/authorize", AuthorizationHandler(provider).handle, methods=["GET", "POST"]),
        Route(f"{spec.issuer_path}/token", cors_middleware(token_with_resource, ["POST", "OPTIONS"]), methods=["POST", "OPTIONS"]),
        Route(f"{spec.issuer_path}/revoke", cors_middleware(revoke, ["POST", "OPTIONS"]), methods=["POST", "OPTIONS"]),
        Route(f"{spec.issuer_path}/pair/{{key}}", pair_handler, methods=["GET", "POST"]),
    ])
    if registration_enabled:
        reg_handler = RegistrationHandler(
            provider,
            options=ClientRegistrationOptions(
                enabled=True,
                valid_scopes=ACCEPTED_SCOPES,
                default_scopes=[ADMIN_SCOPE],
            ),
        )
        routes.append(
            Route(
                f"{spec.issuer_path}/register",
                cors_middleware(reg_handler.handle, ["POST", "OPTIONS"]),
                methods=["POST", "OPTIONS"],
            )
        )
    return routes


DELEGATION_MIN_TTL = 5
DELEGATION_DEFAULT_TTL = 45
DELEGATION_MAX_TTL = 60


async def _internal_delegate_handler(request: Request):
    """Loopback-only delegation: exchanges a live Hub admin token for a short-lived
    single-resource downstream token bound to the same client_id and revocation family."""
    peer_host = request.client.host if request.client else ""
    if peer_host not in {"127.0.0.1", "::1", "testclient"}:
        return JSONResponse({"error": "forbidden", "error_description": "Loopback access only."}, status_code=403, headers=HEADERS)
    try:
        payload = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_request", "error_description": "Invalid JSON body."}, status_code=400, headers=HEADERS)
    if not isinstance(payload, dict):
        return JSONResponse({"error": "invalid_request", "error_description": "JSON object expected."}, status_code=400, headers=HEADERS)

    hub_token = str(payload.get("hub_token") or "").strip()
    target_resource = str(payload.get("target_resource") or "").strip()
    try:
        requested_ttl = int(payload.get("ttl_sec", DELEGATION_DEFAULT_TTL))
    except (TypeError, ValueError):
        requested_ttl = DELEGATION_DEFAULT_TTL
    requested_ttl = max(DELEGATION_MIN_TTL, min(requested_ttl, DELEGATION_MAX_TTL))

    if not hub_token or not target_resource:
        return JSONResponse(
            {"error": "invalid_request", "error_description": "hub_token and target_resource are required."},
            status_code=400,
            headers=HEADERS,
        )

    target_spec = ISSUER_BY_RESOURCE.get(target_resource)
    if target_spec is None or target_spec.aggregator:
        return JSONResponse(
            {"error": "invalid_target", "error_description": "Unknown or non-delegatable target_resource."},
            status_code=400,
            headers=HEADERS,
        )

    return await anyio.to_thread.run_sync(_delegate_token, hub_token, target_spec, requested_ttl)


def _delegate_token(hub_token: str, target_spec: IssuerSpec, requested_ttl: int):
    with transaction(DATABASE, write=True) as db:
        now = int(time.time())
        db.execute(
            "DELETE FROM credentials WHERE digest IN "
            "(SELECT digest FROM credentials WHERE expires <= ? ORDER BY expires LIMIT 128)",
            (now,),
        )
        hub_row = credential(db, "access", hub_token)
        if hub_row is None:
            return JSONResponse(
                {"error": "invalid_token", "error_description": "Hub token is missing, expired, or revoked."},
                status_code=401,
                headers=HEADERS,
            )
        ap = db.execute("SELECT status FROM client_approvals WHERE client_id = ?", (hub_row["client_id"],)).fetchone()
        if ap is not None and ap["status"] == "revoked":
            return JSONResponse(
                {"error": "invalid_token", "error_description": "Client access has been revoked."},
                status_code=401,
                headers=HEADERS,
            )
        hub_spec = ISSUER_BY_URL.get(hub_row["issuer"])
        if hub_spec is None or not hub_spec.aggregator:
            return JSONResponse(
                {"error": "invalid_token", "error_description": "Token does not belong to an aggregator issuer."},
                status_code=403,
                headers=HEADERS,
            )
        hub_data = json.loads(hub_row["data"])
        if hub_data.get("resource") != hub_spec.internal_resource:
            return JSONResponse(
                {"error": "invalid_token", "error_description": "Hub token resource mismatch."},
                status_code=403,
                headers=HEADERS,
            )

        remaining = int(hub_row["expires"]) - now
        if remaining <= 0:
            return JSONResponse(
                {"error": "invalid_token", "error_description": "Hub token has expired."},
                status_code=401,
                headers=HEADERS,
            )
        ttl = min(requested_ttl, remaining)
        delegated_access = secrets.token_urlsafe(32)
        delegated_data = {"scopes": [ADMIN_SCOPE], "resource": target_spec.internal_resource}
        store(
            db,
            "access",
            delegated_access,
            hub_row["client_id"],
            now + ttl,
            delegated_data,
            family=hub_row["family"],
            issuer_db=target_spec.issuer,
        )

    return JSONResponse(
        {
            "access_token": delegated_access,
            "token_type": "Bearer",
            "expires_in": ttl,
            "resource": target_spec.internal_resource,
            "issuer": target_spec.issuer,
            "scopes": [ADMIN_SCOPE],
            "client_id": hub_row["client_id"],
        },
        status_code=200,
        headers=HEADERS,
    )


def build_app():
    initialize()
    registration_enabled = bool(ALLOWED_REDIRECTS) or GEMINI_DCR_ENABLED
    routes: list[Route] = [Route("/internal/delegate", _internal_delegate_handler, methods=["POST"])]

    for spec in ISSUER_SPECS:
        routes.extend(
            create_protected_resource_routes(
                resource_url=AnyHttpUrl(spec.resource),
                authorization_servers=[AnyHttpUrl(spec.issuer)],
                scopes_supported=list(spec.scopes),
                resource_name=spec.label,
            )
        )

    for spec in ISSUER_SPECS:
        routes.extend(_build_dedicated_issuer_routes(spec, registration_enabled=registration_enabled))

    if LEGACY_ISSUER_ENABLED:
        legacy_provider = Provider(issuer_spec=None)
        legacy_routes = create_auth_routes(
            legacy_provider,
            AnyHttpUrl(ORIGIN),
            client_registration_options=ClientRegistrationOptions(
                enabled=registration_enabled,
                valid_scopes=ACCEPTED_SCOPES,
                default_scopes=[ADMIN_SCOPE],
            ),
            revocation_options=RevocationOptions(enabled=True),
        )
        legacy_auth = ClientAuthenticator(legacy_provider)
        legacy_token, legacy_revoke = _make_token_and_revoke_handlers(legacy_provider, legacy_auth)
        legacy_routes = [route for route in legacy_routes if route.path not in {"/token", "/revoke"}]
        for route in list(legacy_routes):
            if route.path == "/.well-known/oauth-authorization-server":
                legacy_routes.append(
                    Route("/.well-known/openid-configuration", route.endpoint, methods=["GET", "OPTIONS"])
                )
        for path, handler in (("/token", legacy_token), ("/revoke", legacy_revoke)):
            legacy_routes.append(Route(path, cors_middleware(handler, ["POST", "OPTIONS"]), methods=["POST", "OPTIONS"]))
        legacy_routes.append(Route("/pair/{key}", _make_pair_handler(None), methods=["GET", "POST"]))
        routes.extend(legacy_routes)

    inner = Starlette(routes=routes)

    async def app(scope, receive, send):
        if scope.get("type") != "http":
            return await inner(scope, receive, send)
        status_holder = [0]

        async def send_wrapper(message):
            if message.get("type") == "http.response.start":
                status_holder[0] = int(message.get("status", 0))
            await send(message)

        await inner(scope, receive, send_wrapper)
        path = scope.get("path", "")
        if status_holder[0] >= 400 or path.endswith(("/register", "/authorize", "/token")):
            print(f"[oauth-http] {scope.get('method', '')} {path} -> {status_holder[0]}", file=sys.stderr, flush=True)

    return app


def main():
    parser = argparse.ArgumentParser(description="Manage unified Ling OAuth approvals & clients")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("issuers")
    commands.add_parser("pending")
    pending_clients = commands.add_parser("pending-clients", help="List dynamic registered clients awaiting owner approval")
    pending_clients.add_argument("--all", action="store_true", help="Include approved, revoked, and legacy-active clients")
    pending_clients.add_argument("--issuer", default=None, help="Filter by issuer slug (e.g. hub, v2, bili, desktop) or 'legacy'")
    commands.add_parser("clients")
    approve_client = commands.add_parser("approve-client", help="Approve a registered client_id into the unified admin whitelist")
    approve_client.add_argument("client_id")
    approve_client.add_argument("--resource", default=None, choices=sorted(RESOURCES), help="Target resource (auto-detected for dedicated issuers)")
    approve_client.add_argument("--note", default="", help="Owner verification note")
    approve = commands.add_parser("approve", help="Approve a pending /pair/ request with unified admin access")
    approve.add_argument("request_id")
    approve.add_argument("role", nargs="?", default=ADMIN_ROLE, help="Optional role label (unified to ADMIN)")
    revoke_tok = commands.add_parser("revoke-tokens")
    revoke_tok.add_argument("client_id")
    revoke_tok.add_argument("--resource", default="", help="Optional target resource URL to revoke")
    revoke = commands.add_parser("revoke-client", help="Revoke a client's approval and all active tokens")
    revoke.add_argument("client_id")
    revoke.add_argument("--purge", action="store_true", help="Also delete client registration and approval history")
    trust = commands.add_parser("trust-reconnect")
    trust.add_argument("--client-id", default="")
    trust.add_argument("--redirect-uri", default="")
    trust.add_argument("--resource", required=True, choices=sorted(RESOURCES))
    trust.add_argument("--issuer", default=None)
    trust.add_argument("--note", default="")
    untrust = commands.add_parser("untrust-reconnect")
    untrust.add_argument("target")
    commands.add_parser("trusted-reconnects")
    args = parser.parse_args()
    initialize()
    now = int(time.time())
    read_only_cmds = {"issuers", "pending", "pending-clients", "clients", "trusted-reconnects"}
    with transaction(DATABASE, write=args.command not in read_only_cmds) as db:
        if args.command == "issuers":
            if LEGACY_ISSUER_ENABLED:
                print(json.dumps({
                    "slug": "legacy",
                    "issuer": ORIGIN + "/",
                    "metadata_url": ORIGIN + "/.well-known/oauth-authorization-server",
                    "resources": sorted(RESOURCES),
                    "scopes": [ADMIN_SCOPE],
                }, ensure_ascii=False))
            for spec in ISSUER_SPECS:
                print(json.dumps({
                    "slug": spec.slug,
                    "label": spec.label,
                    "issuer": spec.issuer,
                    "metadata_url": f"{spec.public_origin}/.well-known/oauth-authorization-server{spec.issuer_path}",
                    "resource": spec.resource,
                    "internal_resource": spec.internal_resource,
                    "resource_metadata_url": f"{spec.public_origin}/.well-known/oauth-protected-resource{spec.resource_path}",
                    "scopes": list(spec.scopes),
                    "role": ADMIN_ROLE,
                }, ensure_ascii=False))
        elif args.command == "pending":
            rows = db.execute(
                "SELECT p.id, p.client_id, p.params, p.expires, p.role, p.issuer, c.data "
                "FROM pending p JOIN clients c ON c.id = p.client_id WHERE expires > ? ORDER BY expires",
                (now,),
            )
            for row in rows:
                params = AuthorizationParams.model_validate_json(row["params"])
                client = OAuthClientInformationFull.model_validate_json(row["data"])
                iss_spec = ISSUER_BY_URL.get(row["issuer"])
                target = resolve_target_resource(params.resource, params.scopes, issuer_spec=iss_spec)
                print(json.dumps({
                    "request": row["id"],
                    "issuer": display_issuer(row["issuer"]),
                    "resource": target,
                    "client_id": row["client_id"],
                    "name": client.client_name,
                    "callback": str(params.redirect_uri),
                    "remaining_seconds": row["expires"] - now,
                    "role": row["role"],
                }, ensure_ascii=False))
        elif args.command == "pending-clients":
            filter_issuer = normalize_issuer_db(args.issuer) if args.issuer is not None else None
            active_client_ids = {
                row["client_id"]
                for row in db.execute(
                    "SELECT DISTINCT client_id FROM credentials WHERE kind IN ('access', 'refresh') AND expires > ?",
                    (now,),
                )
            }
            approvals = {
                row["client_id"]: dict(row)
                for row in db.execute("SELECT * FROM client_approvals")
            }
            for row in db.execute("SELECT id, data, issuer FROM clients ORDER BY issuer, id"):
                if filter_issuer is not None and row["issuer"] != filter_issuer:
                    continue
                d = json.loads(row["data"])
                ap = approvals.get(row["id"])
                status = ap["status"] if ap is not None else ("legacy_active" if row["id"] in active_client_ids else "pending")
                if not args.all and status != "pending":
                    continue
                iss_spec = ISSUER_BY_URL.get(row["issuer"])
                print(json.dumps({
                    "client_id": row["id"],
                    "issuer": display_issuer(row["issuer"]),
                    "name": d.get("client_name"),
                    "redirect_uris": d.get("redirect_uris", []),
                    "approval_status": status,
                    "resource": (ap["resource"] if ap else (iss_spec.internal_resource if iss_spec else "")),
                    "note": ap["note"] if ap else "",
                }, ensure_ascii=False))
        elif args.command == "clients":
            grants_by_client: dict[str, list[dict]] = {}
            for row in db.execute(
                "SELECT kind, client_id, expires, data, issuer FROM credentials WHERE expires > ? ORDER BY expires DESC",
                (now,),
            ):
                d = json.loads(row["data"])
                grants_by_client.setdefault(row["client_id"], []).append({
                    "kind": row["kind"],
                    "issuer": display_issuer(row["issuer"]),
                    "resource": d.get("resource", RESOURCE),
                    "scopes": d.get("scopes", []),
                    "remaining_seconds": row["expires"] - now,
                })
            approvals = {
                row["client_id"]: dict(row)
                for row in db.execute("SELECT client_id, status, resource, role, approved_at, note FROM client_approvals")
            }
            for row in db.execute("SELECT id, data, issuer FROM clients ORDER BY issuer, id"):
                d = json.loads(row["data"])
                ap = approvals.get(row["id"])
                grants = grants_by_client.get(row["id"], [])
                status = ap["status"] if ap is not None else ("legacy_active" if grants else "pending")
                print(json.dumps({
                    "client_id": row["id"],
                    "issuer": display_issuer(row["issuer"]),
                    "name": d.get("client_name"),
                    "redirect_uris": d.get("redirect_uris", []),
                    "approval_status": status,
                    "approved_role": ADMIN_ROLE if status in {"approved", "legacy_active"} else None,
                    "approved_at": ap["approved_at"] if ap else None,
                    "note": ap["note"] if ap else "",
                    "active_grants": grants,
                }, ensure_ascii=False))
        elif args.command == "approve-client":
            client_row = db.execute("SELECT data, issuer FROM clients WHERE id = ?", (args.client_id,)).fetchone()
            if client_row is None:
                parser.error(f"Client not found: {args.client_id}")
            client_data = json.loads(client_row["data"])
            client_issuer = client_row["issuer"]
            redirects = sorted({str(u) for u in (client_data.get("redirect_uris") or [])})
            if not redirects or not all(redirect_allowed(u) for u in redirects):
                parser.error(f"Client {args.client_id} has unapproved or empty redirect_uris: {redirects}")
            iss_spec = ISSUER_BY_URL.get(client_issuer)
            target_spec = ISSUER_BY_RESOURCE[args.resource] if args.resource else iss_spec
            if target_spec is None:
                target_spec = ISSUER_BY_RESOURCE[RESOURCE]
            if client_issuer and client_issuer != target_spec.issuer:
                parser.error(f"Client {args.client_id} belongs to issuer {client_issuer}, cannot approve for {target_spec.issuer}.")
            target_resource = target_spec.internal_resource
            reg_at = int(client_data.get("client_id_issued_at") or now)
            db.execute(
                """
                INSERT INTO client_approvals
                (client_id, issuer, status, resource, role, scopes, redirect_uris, registered_at, updated_at, approved_at, revoked_at, note)
                VALUES (?, ?, 'approved', ?, ?, ?, ?, ?, ?, ?, NULL, ?)
                ON CONFLICT(client_id) DO UPDATE SET
                    issuer=excluded.issuer, status='approved', resource=excluded.resource,
                    role=excluded.role, scopes=excluded.scopes, redirect_uris=excluded.redirect_uris,
                    updated_at=excluded.updated_at, approved_at=excluded.approved_at, revoked_at=NULL,
                    note=CASE WHEN excluded.note != '' THEN excluded.note ELSE client_approvals.note END
                """,
                (
                    args.client_id,
                    client_issuer,
                    target_resource,
                    ADMIN_ROLE,
                    json.dumps([ADMIN_SCOPE]),
                    json.dumps(redirects),
                    reg_at,
                    now,
                    now,
                    args.note[:200],
                ),
            )
            client_data["scope"] = ADMIN_SCOPE
            db.execute("UPDATE clients SET data = ? WHERE id = ?", (json.dumps(client_data), args.client_id))
            print(json.dumps({
                "ok": True,
                "client_id": args.client_id,
                "issuer": display_issuer(client_issuer),
                "name": client_data.get("client_name"),
                "status": "approved",
                "resource": target_resource,
                "role": ADMIN_ROLE,
                "scopes": [ADMIN_SCOPE],
                "approved_redirect_uris": redirects,
                "note": args.note[:200],
            }, ensure_ascii=False))
        elif args.command == "approve":
            updated = db.execute(
                "UPDATE pending SET role = ? WHERE id = ? AND expires > ? AND role IS NULL",
                (ADMIN_ROLE, args.request_id, now),
            )
            if updated.rowcount != 1:
                parser.error("Request missing, expired or already approved.")
            print(json.dumps({"ok": True, "request_id": args.request_id, "role": ADMIN_ROLE}))
        elif args.command == "revoke-tokens":
            target_res = (args.resource or "").strip()
            if target_res:
                rows = db.execute("SELECT digest, data FROM credentials WHERE client_id = ?", (args.client_id,)).fetchall()
                removed = 0
                for r in rows:
                    if json.loads(r["data"]).get("resource", RESOURCE) == target_res:
                        db.execute("DELETE FROM credentials WHERE digest = ?", (r["digest"],))
                        removed += 1
            else:
                removed = db.execute("DELETE FROM credentials WHERE client_id = ?", (args.client_id,)).rowcount
            db.execute("DELETE FROM pending WHERE client_id = ?", (args.client_id,))
            print(json.dumps({"ok": True, "client_id": args.client_id, "resource": target_res or "all", "revoked": removed}))
        elif args.command == "trust-reconnect":
            if bool(args.client_id) == bool(args.redirect_uri):
                parser.error("Specify exactly one of --client-id or --redirect-uri.")
            target_spec = ISSUER_BY_RESOURCE[args.resource]
            canonical_res = target_spec.internal_resource
            if args.client_id:
                m_type, m_val = "client_id", args.client_id.strip()
                if args.issuer is None:
                    crow = db.execute("SELECT issuer FROM clients WHERE id = ?", (m_val,)).fetchone()
                    if crow is None:
                        parser.error(f"Client not found: {m_val}")
                    issuer_db = crow["issuer"]
                else:
                    issuer_db = normalize_issuer_db(args.issuer)
            else:
                m_type, m_val = "redirect_uri", args.redirect_uri.strip()
                if not redirect_allowed(m_val):
                    parser.error(f"redirect_uri is not in approved redirect list: {m_val}")
                issuer_db = normalize_issuer_db(args.issuer) if args.issuer is not None else LEGACY_ISSUER_DB
            rule_key = digest(f"{issuer_db}|{m_type}|{m_val}|{canonical_res}")[:16]
            db.execute(
                """
                INSERT INTO auto_approve_rules (rule_key, match_type, match_value, resource, role, created_at, note, issuer)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(rule_key) DO UPDATE SET role=excluded.role, note=excluded.note, created_at=excluded.created_at, issuer=excluded.issuer
                """,
                (rule_key, m_type, m_val, canonical_res, ADMIN_ROLE, now, args.note[:120], issuer_db),
            )
            print(json.dumps({
                "ok": True,
                "rule_key": rule_key,
                "issuer": display_issuer(issuer_db),
                "match_type": m_type,
                "match_value": m_val,
                "resource": canonical_res,
                "role": ADMIN_ROLE,
                "note": args.note,
            }, ensure_ascii=False))
        elif args.command == "untrust-reconnect":
            cur = db.execute("DELETE FROM auto_approve_rules WHERE rule_key = ? OR match_value = ?", (args.target, args.target))
            print(json.dumps({"ok": True, "removed": cur.rowcount}))
        elif args.command == "trusted-reconnects":
            for row in db.execute(
                "SELECT rule_key, issuer, match_type, match_value, resource, role, created_at, note "
                "FROM auto_approve_rules ORDER BY issuer, resource, match_type, match_value"
            ):
                d = dict(row)
                d["issuer"] = display_issuer(d["issuer"])
                print(json.dumps(d, ensure_ascii=False))
        elif args.command == "revoke-client":
            client_row = db.execute("SELECT data, issuer FROM clients WHERE id = ?", (args.client_id,)).fetchone()
            removed_creds = db.execute("DELETE FROM credentials WHERE client_id = ?", (args.client_id,)).rowcount
            removed_pending = db.execute("DELETE FROM pending WHERE client_id = ?", (args.client_id,)).rowcount
            removed_rules = db.execute(
                "DELETE FROM auto_approve_rules WHERE match_type = 'client_id' AND match_value = ?",
                (args.client_id,),
            ).rowcount
            if args.purge:
                db.execute("DELETE FROM client_approvals WHERE client_id = ?", (args.client_id,))
                db.execute("DELETE FROM clients WHERE id = ?", (args.client_id,))
            elif client_row is not None:
                cdata = json.loads(client_row["data"])
                redirects = sorted({str(u) for u in (cdata.get("redirect_uris") or [])})
                iss_spec = ISSUER_BY_URL.get(client_row["issuer"])
                res = iss_spec.internal_resource if iss_spec is not None else ""
                db.execute(
                    """
                    INSERT INTO client_approvals
                    (client_id, issuer, status, resource, role, scopes, redirect_uris, registered_at, updated_at, approved_at, revoked_at, note)
                    VALUES (?, ?, 'revoked', ?, NULL, '[]', ?, ?, ?, NULL, ?, 'revoked by owner')
                    ON CONFLICT(client_id) DO UPDATE SET
                        status='revoked', role=NULL, scopes='[]', updated_at=excluded.updated_at, revoked_at=excluded.revoked_at
                    """,
                    (
                        args.client_id,
                        client_row["issuer"],
                        res,
                        json.dumps(redirects),
                        int(cdata.get("client_id_issued_at") or now),
                        now,
                        now,
                    ),
                )
            print(json.dumps({
                "ok": True,
                "client_id": args.client_id,
                "status": "purged" if args.purge else "revoked",
                "revoked_credentials": removed_creds,
                "revoked_pending": removed_pending,
                "revoked_rules": removed_rules,
                "purged": bool(args.purge),
            }, ensure_ascii=False))


if __name__ == "__main__":
    main()
