import argparse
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

OBSERVE = "ling:observe"
DEVELOP = "ling:dev"
OPERATE = "ling:ops"
CONTROL = "ling:control"
BASE_SCOPES = [OBSERVE, DEVELOP]
SCOPES = [*BASE_SCOPES, OPERATE, CONTROL]

BILI_READ = "bili:read"
BILI_BROWSE = "bili:browse"
BILI_WATCH = "bili:watch"
BILI_ACCOUNT = "bili:account"
BILI_STATE = "bili:state"
BILI_DM = "bili:dm"
BILI_READ_SCOPES = [BILI_READ, BILI_BROWSE, BILI_WATCH, BILI_ACCOUNT]
BILI_SCOPES = [BILI_READ, BILI_BROWSE, BILI_WATCH, BILI_ACCOUNT, BILI_STATE, BILI_DM]

DESKTOP_STATUS = "desktop:status"
DESKTOP_OBSERVE = "desktop:observe"
DESKTOP_OPERATE = "desktop:operate"
DESKTOP_MANAGE = "desktop:manage"
DESKTOP_SCOPES = [DESKTOP_STATUS, DESKTOP_OBSERVE, DESKTOP_OPERATE, DESKTOP_MANAGE]

LING_ROLES = {"L0": [OBSERVE], "L1": BASE_SCOPES, "L2": SCOPES[:3], "L3": SCOPES}
BILI_ROLES = {
    "BL1": [BILI_BROWSE],
    "BL2": [BILI_BROWSE, BILI_WATCH],
    "BL3-ro": [BILI_READ, BILI_BROWSE, BILI_WATCH, BILI_ACCOUNT],
    "BL3-state": [BILI_READ, BILI_BROWSE, BILI_WATCH, BILI_ACCOUNT, BILI_STATE],
    "BL3": [BILI_READ, BILI_BROWSE, BILI_WATCH, BILI_ACCOUNT, BILI_STATE, BILI_DM],
    "B0": [BILI_READ, BILI_BROWSE, BILI_WATCH, BILI_ACCOUNT],
    "B1": [BILI_READ, BILI_BROWSE, BILI_WATCH, BILI_ACCOUNT, BILI_STATE, BILI_DM],
}
DESKTOP_ROLES = {
    "DL0": [DESKTOP_STATUS],
    "DL1": [DESKTOP_STATUS, DESKTOP_OBSERVE],
    "DL2": [DESKTOP_STATUS, DESKTOP_OBSERVE, DESKTOP_OPERATE],
    "DL3": [DESKTOP_STATUS, DESKTOP_OBSERVE, DESKTOP_OPERATE, DESKTOP_MANAGE],
}

DEFAULT_ISSUER_CONFIG = {
    "version": 1,
    "legacy_issuer_enabled": True,
    "issuers": [
        {
            "slug": "v2",
            "label": "LingServer (/v2/mcp)",
            "resource_path": "/v2/mcp",
            "issuer_path": "/oauth/v2",
            "base_scopes": [OBSERVE],
            "scopes": list(SCOPES),
            "roles": {k: list(v) for k, v in LING_ROLES.items()},
            "default_approve_role": "L3",
            "scope_resolution": "ling",
        },
        {
            "slug": "bili",
            "label": "LingBili (/bili/mcp)",
            "resource_path": "/bili/mcp",
            "issuer_path": "/oauth/bili",
            "base_scopes": [BILI_READ, BILI_BROWSE],
            "scopes": list(BILI_SCOPES),
            "roles": {k: list(v) for k, v in BILI_ROLES.items()},
            "default_approve_role": "BL3-ro",
            "scope_resolution": "bili",
        },
        {
            "slug": "desktop",
            "label": "LingDesktop (/desktop/mcp)",
            "resource_path": "/desktop/mcp",
            "issuer_path": "/oauth/desktop",
            "base_scopes": [DESKTOP_STATUS],
            "scopes": list(DESKTOP_SCOPES),
            "roles": {k: list(v) for k, v in DESKTOP_ROLES.items()},
            "default_approve_role": "DL1",
            "trusted_callback_default_role": "DL3",
            "scope_resolution": "desktop",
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
    base_scopes: tuple[str, ...]
    scopes: tuple[str, ...]
    roles: dict[str, tuple[str, ...]]
    default_approve_role: str
    trusted_callback_default_role: str | None = None
    scope_resolution: str = "generic"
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
    seen_scopes: set[str] = set()
    seen_roles: set[str] = set()

    for item in raw.get("issuers", []):
        slug = str(item["slug"]).strip()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,31}", slug):
            raise ValueError(f"Invalid issuer slug: {slug}")
        if slug in seen_slugs:
            raise ValueError(f"Duplicate issuer slug: {slug}")
        resource_path = _validate_path(str(item["resource_path"]).strip(), require_prefix="/")
        issuer_path = _validate_path(str(item.get("issuer_path") or f"/oauth/{slug}").strip(), require_prefix="/oauth/")
        scopes = tuple(dict.fromkeys(str(s).strip() for s in item["scopes"] if str(s).strip()))
        base_scopes = tuple(dict.fromkeys(str(s).strip() for s in item["base_scopes"] if str(s).strip()))
        if not scopes or not base_scopes or not (set(base_scopes) <= set(scopes)):
            raise ValueError(f"Issuer '{slug}' has invalid scopes/base_scopes.")
        is_aggregator = bool(item.get("aggregator", False))
        if not is_aggregator:
            overlap_scopes = seen_scopes & set(scopes)
            if overlap_scopes:
                raise ValueError(f"Issuer '{slug}' reuses scopes from another issuer: {sorted(overlap_scopes)}")
        roles: dict[str, tuple[str, ...]] = {}
        for role_name, role_scopes in item["roles"].items():
            r_scopes = tuple(dict.fromkeys(str(s).strip() for s in role_scopes if str(s).strip()))
            if not r_scopes or not (set(r_scopes) <= set(scopes)):
                raise ValueError(f"Issuer '{slug}' role '{role_name}' uses unknown scopes.")
            if role_name in seen_roles:
                raise ValueError(f"Duplicate role name across issuers: {role_name}")
            roles[str(role_name)] = r_scopes
            seen_roles.add(str(role_name))
        default_role = str(item["default_approve_role"])
        if default_role not in roles:
            raise ValueError(f"Issuer '{slug}' default_approve_role '{default_role}' not in roles.")
        trusted_role = item.get("trusted_callback_default_role")
        if trusted_role is not None and str(trusted_role) not in roles:
            raise ValueError(f"Issuer '{slug}' trusted_callback_default_role '{trusted_role}' not in roles.")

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
        if not is_aggregator:
            seen_scopes.update(scopes)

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
                base_scopes=base_scopes,
                scopes=scopes,
                roles=roles,
                default_approve_role=default_role,
                trusted_callback_default_role=str(trusted_role) if trusted_role else None,
                scope_resolution=str(item.get("scope_resolution") or "generic"),
                aggregator=is_aggregator,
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
INTERNAL_RESOURCES = frozenset(s.internal_resource for s in ISSUER_SPECS)
NON_AGGREGATOR_SPECS: list[IssuerSpec] = [s for s in ISSUER_SPECS if not s.aggregator]
ALL_SCOPES: list[str] = list(dict.fromkeys(scope for spec in NON_AGGREGATOR_SPECS for scope in spec.scopes))
ROLES: dict[str, list[str]] = {
    role_name: list(role_scopes)
    for spec in ISSUER_SPECS
    for role_name, role_scopes in spec.roles.items()
}
ROLE_TO_SPEC: dict[str, IssuerSpec] = {
    role_name: spec
    for spec in ISSUER_SPECS
    for role_name in spec.roles
}


def normalize_issuer_db(value: str | None) -> str:
    if not value:
        return LEGACY_ISSUER_DB
    cleaned = str(value).strip().rstrip("/")
    if not cleaned or cleaned in {"legacy", "root", ORIGIN}:
        return LEGACY_ISSUER_DB
    if cleaned in ISSUER_BY_SLUG:
        return ISSUER_BY_SLUG[cleaned].issuer
    if cleaned in ISSUER_BY_URL:
        return cleaned
    return cleaned


def display_issuer(issuer_db: str) -> str:
    return issuer_db if issuer_db else ORIGIN


def expand_bili_scopes(scopes) -> set[str]:
    """Expand legacy bili:read to read-only LingBili scopes (never grants write scopes)."""
    out = set(scopes or [])
    if BILI_READ in out:
        out.update({BILI_BROWSE, BILI_WATCH, BILI_ACCOUNT})
    return out


def resolve_bili_granted_scopes(role: str, requested_scopes: list[str] | None) -> list[str]:
    """Compute final LingBili scopes capped strictly by the owner-approved role."""
    role_scopes = list(ROLES[role])
    req = set(requested_scopes or [])
    if not req or req <= {BILI_READ}:
        return role_scopes
    if req <= {BILI_READ, BILI_DM}:
        if BILI_DM in req and BILI_DM in role_scopes:
            return role_scopes
        expanded = expand_bili_scopes(req)
        return [scope for scope in role_scopes if scope in expanded]
    expanded = expand_bili_scopes(req)
    return [scope for scope in role_scopes if scope in expanded]


def resolve_desktop_granted_scopes(role: str, requested_scopes: list[str] | None) -> list[str]:
    """Compute final LingDesktop scopes capped strictly by the owner-approved DL0-DL3 role."""
    role_scopes = list(ROLES[role])
    req = set(requested_scopes or [])
    if not req or req <= {DESKTOP_STATUS}:
        return role_scopes
    return [scope for scope in role_scopes if scope in req]


def resolve_ling_granted_scopes(role: str, requested_scopes: list[str] | None) -> list[str]:
    """Compute final LingServer scopes capped strictly by the owner-approved L0-L3 role."""
    role_scopes = list(ROLES[role])
    req = set(requested_scopes or [])
    if not req or req <= {OBSERVE}:
        return role_scopes
    scopes = [scope for scope in role_scopes if scope in req]
    if not set(BASE_SCOPES) <= set(scopes):
        scopes = [scope for scope in scopes if scope in BASE_SCOPES]
    if OPERATE not in scopes and CONTROL in scopes:
        scopes.remove(CONTROL)
    return scopes


def resolve_granted_scopes(
    spec: IssuerSpec,
    role: str,
    requested_scopes: list[str] | None,
    *,
    pair_flow: bool = False,
) -> list[str]:
    if spec.scope_resolution == "bili":
        return resolve_bili_granted_scopes(role, requested_scopes)
    if spec.scope_resolution == "desktop":
        return resolve_desktop_granted_scopes(role, requested_scopes)
    if spec.scope_resolution == "ling":
        if pair_flow and requested_scopes:
            requested = set(requested_scopes)
            scopes = [scope for scope in spec.roles[role] if scope in requested]
            if not set(BASE_SCOPES) <= set(scopes):
                scopes = [scope for scope in scopes if scope in BASE_SCOPES]
            if OPERATE not in scopes and CONTROL in scopes:
                scopes.remove(CONTROL)
            return scopes
        return resolve_ling_granted_scopes(role, requested_scopes)
    if spec.scope_resolution == "hub":
        role_scopes = list(spec.roles[role])
        req = set(requested_scopes or [])
        if not req or req <= set(spec.base_scopes):
            return role_scopes
        # Strictly capped by owner-approved role while always preserving hub base scopes
        allowed = [scope for scope in role_scopes if scope in req or scope in spec.base_scopes]
        return allowed
    # Generic extensible MCP scope resolution
    role_scopes = list(spec.roles[role])
    req = set(requested_scopes or [])
    if not req or req <= set(spec.base_scopes):
        return role_scopes
    return [scope for scope in role_scopes if scope in req]


def has_base_scope(spec: IssuerSpec, scopes: list[str]) -> bool:
    return bool(set(scopes) & set(spec.base_scopes))


def lookup_auto_approve_role(
    db,
    client_id: str,
    redirect_uri: str,
    target_resource: str,
    issuer_db: str = LEGACY_ISSUER_DB,
) -> str | None:
    """Look up an exact owner-registered reconnect rule strictly scoped to (issuer, resource)."""
    spec = ISSUER_BY_RESOURCE.get(target_resource)
    if spec is None:
        return None
    for m_type, m_val in (("client_id", client_id), ("redirect_uri", redirect_uri)):
        row = db.execute(
            "SELECT role FROM auto_approve_rules WHERE match_type = ? AND match_value = ? AND resource = ? AND issuer = ?",
            (m_type, m_val, target_resource, issuer_db),
        ).fetchone()
        if row is not None and row["role"] in spec.roles:
            return row["role"]
    return None


PAIR_WINDOW = 600
ACCESS_WINDOW = 900
REFRESH_WINDOW = 7 * 86400
HUB_ACCESS_WINDOW = 86400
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
"""


def _ensure_issuer_columns(db) -> None:
    """Idempotent additive migration: adds issuer column (DEFAULT '') without breaking running MCP servers."""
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


def redirect_allowed(uri: str) -> bool:
    if uri in ALLOWED_REDIRECTS or is_chatgpt_redirect(uri):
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
    req_scopes = set(scopes or [])
    if issuer_spec is not None:
        if resource is not None and resource not in {issuer_spec.resource, issuer_spec.internal_resource}:
            raise AuthorizeError("invalid_request", f"Resource mismatch for issuer {issuer_spec.slug}.")
        unknown_or_foreign = req_scopes - set(issuer_spec.scopes)
        if unknown_or_foreign:
            raise AuthorizeError(
                "invalid_scope",
                f"Scopes {sorted(unknown_or_foreign)} are not valid for {issuer_spec.label}.",
            )
        return issuer_spec.internal_resource

    matched_specs = [spec for spec in NON_AGGREGATOR_SPECS if req_scopes & set(spec.scopes)]
    unknown = req_scopes - set(ALL_SCOPES)
    if unknown:
        raise AuthorizeError("invalid_scope", f"Unknown scopes: {sorted(unknown)}")
    if len(matched_specs) > 1:
        raise AuthorizeError("invalid_scope", "Cannot mix scopes across different MCP resources.")
    if resource is not None:
        if resource not in RESOURCES or ISSUER_BY_RESOURCE[resource].aggregator:
            raise AuthorizeError("invalid_request", "Resource mismatch.")
        canonical = ISSUER_BY_RESOURCE[resource].internal_resource
        if matched_specs and matched_specs[0].internal_resource != canonical:
            raise AuthorizeError("invalid_scope", f"Scopes do not match target resource {resource}.")
        return canonical
    if matched_specs:
        return matched_specs[0].internal_resource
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
    access_window = HUB_ACCESS_WINDOW if issuer_db == ISSUER_BY_SLUG["hub"].issuer else ACCESS_WINDOW
    access_expires = min(now + access_window, family_expires)
    # Keep credentials.data strictly {"scopes": ..., "resource": ...} for 100% compatibility
    # with already-running MCP server processes (no LingDesktop/Firefox restart required).
    data = {"scopes": scopes, "resource": resource}
    store(db, "access", access, client_id, access_expires, data, family, issuer_db=issuer_db)
    store(db, "refresh", refresh, client_id, family_expires, data, family, issuer_db=issuer_db)
    return OAuthToken(
        access_token=access,
        refresh_token=refresh,
        scope=" ".join(scopes),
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
            return OAuthClientInformationFull.model_validate_json(row[0]) if row else None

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
            db.execute(
                "INSERT INTO clients (id, data, issuer) VALUES (?, ?, ?)",
                (info.client_id, info.model_dump_json(), self.issuer_db),
            )

    async def authorize(self, client, params):
        target_resource = resolve_target_resource(params.resource, params.scopes, issuer_spec=self.issuer_spec)
        target_spec = ISSUER_BY_RESOURCE[target_resource]
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", params.code_challenge):
            raise AuthorizeError("invalid_request", "S256 PKCE challenge required.")
        if not redirect_allowed(str(params.redirect_uri)):
            raise AuthorizeError("invalid_request", "The callback is no longer approved.")
        normalized = params.model_copy(update={"resource": target_resource})
        browser_key = secrets.token_urlsafe(32)
        now = int(time.time())
        with transaction(DATABASE, write=True) as db:
            db.execute("DELETE FROM pending WHERE expires <= ?", (now,))
            db.execute("DELETE FROM credentials WHERE expires <= ?", (now,))
            auto_role = lookup_auto_approve_role(
                db,
                client.client_id,
                str(params.redirect_uri),
                target_resource,
                issuer_db=self.issuer_db,
            )
            if auto_role is not None:
                scopes = resolve_granted_scopes(target_spec, auto_role, params.scopes, pair_flow=False)
                if has_base_scope(target_spec, scopes):
                    code = AuthorizationCode(
                        code=secrets.token_urlsafe(32),
                        scopes=scopes,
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
                        f"[oauth-auto-approve] issuer={self.issuer_spec.slug if self.issuer_spec else 'legacy'} "
                        f"client={client.client_id[:8]} resource={target_resource} role={auto_role}",
                        file=sys.stderr,
                        flush=True,
                    )
                    return construct_redirect_uri(str(params.redirect_uri), code=code.code, state=params.state)

            pending_cnt = db.execute(
                "SELECT count(*) FROM pending WHERE client_id = ? AND issuer = ?",
                (client.client_id, self.issuer_db),
            ).fetchone()[0]
            if pending_cnt >= 5:
                raise AuthorizeError("temporarily_unavailable", "Too many pending requests for this client.")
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
            return mint(
                db,
                client.client_id,
                code.scopes,
                secrets.token_hex(16),
                int(time.time()) + (HUB_REFRESH_WINDOW if self.issuer_db == ISSUER_BY_SLUG["hub"].issuer else REFRESH_WINDOW),
                resource=canonical,
                issuer_db=self.issuer_db,
            )

    async def load_refresh_token(self, client, token):
        with transaction(DATABASE) as db:
            row = credential(db, "refresh", token, client.client_id, issuer_db=self.issuer_db)
            if row:
                return RefreshToken(
                    token=token,
                    client_id=client.client_id,
                    scopes=json.loads(row["data"])["scopes"],
                    expires_at=row["expires"],
                    subject="owner",
                )
            return None

    async def exchange_refresh_token(self, client, token, scopes):
        with transaction(DATABASE, write=True) as db:
            row = credential(db, "refresh", token.token, client.client_id, issuer_db=self.issuer_db)
            if row is None:
                raise TokenError("invalid_grant", "Refresh token has expired or been used.")
            stored = json.loads(row["data"])
            target_resource = stored.get("resource", RESOURCE)
            target_spec = ISSUER_BY_RESOURCE.get(target_resource)
            if target_spec is None:
                raise TokenError("invalid_grant", "Unknown token resource.")
            if self.issuer_spec is not None and target_spec.internal_resource != self.issuer_spec.internal_resource:
                raise TokenError("invalid_grant", "Refresh token resource mismatch.")
            if not has_base_scope(target_spec, scopes) or not set(scopes) <= set(token.scopes):
                raise TokenError("invalid_scope", "Requested scopes exceed the grant.")
            db.execute("DELETE FROM credentials WHERE family = ? AND issuer = ?", (row["family"], self.issuer_db))
            return mint(
                db,
                client.client_id,
                scopes,
                row["family"],
                row["expires"],
                resource=target_spec.internal_resource,
                issuer_db=self.issuer_db,
            )

    async def load_access_token(self, token, expected_resource: str = RESOURCE):
        with transaction(DATABASE) as db:
            row = credential(db, "access", token)
            if row is None:
                return None
            data = json.loads(row["data"])
            # Enforce issuer isolation: token must come from either legacy issuer or the dedicated issuer for expected_resource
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
            return AccessToken(
                token=token,
                client_id=row["client_id"],
                expires_at=row["expires"],
                subject="owner",
                claims={"iss": display_issuer(row_issuer)},
                **data,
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
                    # Revoking an aggregator token also invalidates all short-lived delegated tokens in its family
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
            if row["role"] not in target_spec.roles:
                return HTMLResponse(f"<p>Approved role does not match {escape(service_label)}.</p>", 403, HEADERS)

            scopes = resolve_granted_scopes(target_spec, row["role"], params.scopes, pair_flow=True)
            if not has_base_scope(target_spec, scopes):
                return RedirectResponse(
                    construct_redirect_uri(str(params.redirect_uri), error="access_denied", state=params.state),
                    status_code=303,
                    headers=HEADERS,
                )

            code = AuthorizationCode(
                code=secrets.token_urlsafe(32),
                scopes=scopes,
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
        if is_chatgpt_redirect(uri_str) or urlsplit(redirect).netloc in GOOGLE_REDIRECT_HOSTS:
            safe_url = escape(redirect, quote=True)
            label = "Return to ChatGPT" if is_chatgpt_redirect(uri_str) else "Return to Gemini"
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
                print(
                    f"[oauth-token-err] issuer={issuer_slug} grant={grant_type} client={client_id_hint} "
                    f"resource={requested} status=400 error=invalid_target(disallowed)",
                    file=sys.stderr,
                    flush=True,
                )
                return JSONResponse({"error": "invalid_target"}, status_code=400, headers=HEADERS)
            target = ISSUER_BY_RESOURCE[requested[0]].internal_resource
            if grant_type == "authorization_code" and form.get("code"):
                with transaction(DATABASE) as db:
                    row = credential(db, "code", str(form.get("code")), issuer_db=issuer_db)
                    if row is not None and json.loads(row["data"]).get("resource") != target:
                        print(
                            f"[oauth-token-err] issuer={issuer_slug} grant={grant_type} client={client_id_hint} "
                            f"resource={target} status=400 error=invalid_target(code)",
                            file=sys.stderr,
                            flush=True,
                        )
                        return JSONResponse({"error": "invalid_target"}, status_code=400, headers=HEADERS)
            elif grant_type == "refresh_token" and form.get("refresh_token"):
                with transaction(DATABASE) as db:
                    row = credential(db, "refresh", str(form.get("refresh_token")), issuer_db=issuer_db)
                    if row is not None and json.loads(row["data"]).get("resource") != target:
                        print(
                            f"[oauth-token-err] issuer={issuer_slug} grant={grant_type} client={client_id_hint} "
                            f"resource={target} status=400 error=invalid_target(refresh)",
                            file=sys.stderr,
                            flush=True,
                        )
                        return JSONResponse({"error": "invalid_target"}, status_code=400, headers=HEADERS)
        response = await token_handler.handle(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        if response.status_code >= 400:
            err_code = "unknown"
            err_desc = ""
            try:
                body_obj = json.loads(response.body.decode("utf-8"))
                err_code = str(body_obj.get("error") or "unknown")
                err_desc = str(body_obj.get("error_description") or "")
            except Exception:
                pass
            print(
                f"[oauth-token-err] issuer={issuer_slug} grant={grant_type} client={client_id_hint} "
                f"resource={requested} status={response.status_code} error={err_code} desc={err_desc!r}",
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

    # RFC 8414 §3 canonical path-insertion URL + standard OIDC/path-suffix discovery fallbacks
    metadata_paths = [
        f"/.well-known/oauth-authorization-server{spec.issuer_path}",
        f"/.well-known/openid-configuration{spec.issuer_path}",
        f"{spec.issuer_path}/.well-known/oauth-authorization-server",
        f"{spec.issuer_path}/.well-known/openid-configuration",
    ]
    routes: list[Route] = [
        Route(path, metadata_endpoint, methods=["GET", "OPTIONS"])
        for path in metadata_paths
    ]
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
                valid_scopes=list(spec.scopes),
                default_scopes=list(spec.scopes),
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
    """Loopback-only endpoint for aggregator gateways (e.g. LingHub) to exchange a live Hub
    access token for a short-lived, single-resource, least-privilege downstream access token.
    Never routed via Caddy; requires a live valid aggregator access token (no static super-secret)."""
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
    requested_scopes_raw = payload.get("requested_scopes")
    ttl_raw = payload.get("ttl_sec", DELEGATION_DEFAULT_TTL)
    try:
        requested_ttl = int(ttl_raw)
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

    now = int(time.time())
    with transaction(DATABASE, write=True) as db:
        db.execute("DELETE FROM credentials WHERE expires <= ?", (now,))
        hub_row = credential(db, "access", hub_token)
        if hub_row is None:
            return JSONResponse(
                {"error": "invalid_token", "error_description": "Hub token is missing, expired, or revoked."},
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
        hub_scopes = set(hub_data.get("scopes") or [])
        if not has_base_scope(hub_spec, list(hub_scopes)):
            return JSONResponse(
                {"error": "insufficient_scope", "error_description": "Hub token lacks base aggregator scope."},
                status_code=403,
                headers=HEADERS,
            )

        effective_hub_scopes = set(hub_scopes)
        if target_spec.scope_resolution == "bili":
            effective_hub_scopes |= expand_bili_scopes(hub_scopes)
        allowed_by_hub = effective_hub_scopes & set(target_spec.scopes)

        if requested_scopes_raw is not None:
            if not isinstance(requested_scopes_raw, list) or not all(isinstance(s, str) for s in requested_scopes_raw):
                return JSONResponse(
                    {"error": "invalid_request", "error_description": "requested_scopes must be a list of strings."},
                    status_code=400,
                    headers=HEADERS,
                )
            req_set = {s.strip() for s in requested_scopes_raw if s.strip()}
            if not req_set:
                granted = [s for s in target_spec.scopes if s in allowed_by_hub]
            else:
                unknown_req = req_set - set(target_spec.scopes)
                if unknown_req:
                    return JSONResponse(
                        {"error": "invalid_scope", "error_description": f"Unknown target scopes: {sorted(unknown_req)}"},
                        status_code=400,
                        headers=HEADERS,
                    )
                missing = req_set - allowed_by_hub
                if missing:
                    return JSONResponse(
                        {"error": "insufficient_scope", "error_description": f"Hub token lacks required scopes: {sorted(missing)}"},
                        status_code=403,
                        headers=HEADERS,
                    )
                granted = [s for s in target_spec.scopes if s in req_set]
        else:
            granted = [s for s in target_spec.scopes if s in allowed_by_hub]

        if not has_base_scope(target_spec, granted):
            return JSONResponse(
                {"error": "insufficient_scope", "error_description": f"Missing base scope for {target_spec.label}."},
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
        delegated_data = {"scopes": granted, "resource": target_spec.internal_resource}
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
            "scopes": granted,
            "client_id": hub_row["client_id"],
        },
        status_code=200,
        headers=HEADERS,
    )


def build_app():
    initialize()
    registration_enabled = bool(ALLOWED_REDIRECTS) or GEMINI_DCR_ENABLED
    routes: list[Route] = [
        Route("/internal/delegate", _internal_delegate_handler, methods=["POST"]),
    ]

    # 1. RFC 9728 Protected Resource Metadata for all registered MCP resources
    for spec in ISSUER_SPECS:
        routes.extend(
            create_protected_resource_routes(
                resource_url=AnyHttpUrl(spec.resource),
                authorization_servers=[AnyHttpUrl(spec.issuer)],
                scopes_supported=list(spec.scopes),
                resource_name=spec.label,
            )
        )

    # 2. Dedicated isolated OAuth 2.1 / RFC 8414 issuer routes for every registered MCP
    for spec in ISSUER_SPECS:
        routes.extend(_build_dedicated_issuer_routes(spec, registration_enabled=registration_enabled))

    # 3. Legacy root OAuth issuer (preserved 100% intact for existing ChatGPT clients & tokens)
    if LEGACY_ISSUER_ENABLED:
        legacy_provider = Provider(issuer_spec=None)
        legacy_routes = create_auth_routes(
            legacy_provider,
            AnyHttpUrl(ORIGIN),
            client_registration_options=ClientRegistrationOptions(
                enabled=registration_enabled,
                valid_scopes=ALL_SCOPES,
                default_scopes=ALL_SCOPES,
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
            print(
                f"[oauth-http] {scope.get('method', '')} {path} -> {status_holder[0]}",
                file=sys.stderr,
                flush=True,
            )

    return app


def _role_to_resource(role: str) -> str:
    return ROLE_TO_SPEC[role].resource


def main():
    parser = argparse.ArgumentParser(description="Manage multi-issuer Ling OAuth approvals & clients")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("issuers")
    commands.add_parser("pending")
    commands.add_parser("clients")
    approve = commands.add_parser("approve")
    approve.add_argument("request_id")
    approve.add_argument(
        "role",
        nargs="?",
        default=None,
        choices=list(ROLES),
        help="Maximum role after owner approval (e.g. L0-L3, BL1-BL3/B0-B1, DL0-DL3)",
    )
    set_role = commands.add_parser("set-role")
    set_role.add_argument("client_id")
    set_role.add_argument("role", choices=list(ROLES))
    set_scopes = commands.add_parser("set-scopes")
    set_scopes.add_argument("client_id")
    set_scopes.add_argument("--resource", required=True, choices=sorted(RESOURCES))
    set_scopes.add_argument("--scopes", required=True, help="Space-separated scope list to assign (strictly validated against target issuer)")
    revoke_tok = commands.add_parser("revoke-tokens")
    revoke_tok.add_argument("client_id")
    revoke_tok.add_argument("--resource", default="", help="Optional target resource URL to revoke")
    revoke = commands.add_parser("revoke-client")
    revoke.add_argument("client_id")
    trust = commands.add_parser("trust-reconnect")
    trust.add_argument("--client-id", default="", help="Exact registered client_id to allow seamless reconnect")
    trust.add_argument("--redirect-uri", default="", help="Exact user-bound redirect_uri to allow seamless reconnect")
    trust.add_argument("--resource", required=True, choices=sorted(RESOURCES))
    trust.add_argument("--role", required=True, choices=list(ROLES))
    trust.add_argument("--issuer", default=None, help="Issuer slug (e.g. v2, bili, desktop), full URL, or 'legacy'")
    trust.add_argument("--note", default="")
    untrust = commands.add_parser("untrust-reconnect")
    untrust.add_argument("target", help="rule_key, client_id, or redirect_uri to remove")
    commands.add_parser("trusted-reconnects")
    args = parser.parse_args()
    initialize()
    now = int(time.time())
    read_only_cmds = {"issuers", "pending", "clients", "trusted-reconnects"}
    with transaction(DATABASE, write=args.command not in read_only_cmds) as db:
        if args.command == "issuers":
            if LEGACY_ISSUER_ENABLED:
                print(json.dumps({
                    "slug": "legacy",
                    "issuer": ORIGIN + "/",
                    "metadata_url": ORIGIN + "/.well-known/oauth-authorization-server",
                    "resources": sorted(RESOURCES),
                    "scopes": ALL_SCOPES,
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
                    "roles": {k: list(v) for k, v in spec.roles.items()},
                }, ensure_ascii=False))
        elif args.command == "pending":
            rows = db.execute(
                """
                SELECT p.id, p.client_id, p.params, p.expires, p.role, p.issuer, c.data
                FROM pending p JOIN clients c ON c.id = p.client_id WHERE expires > ? ORDER BY expires
                """,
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
                    "scopes": params.scopes,
                    "remaining_seconds": row["expires"] - now,
                    "role": row["role"],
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
            for row in db.execute("SELECT id, data, issuer FROM clients ORDER BY issuer, id"):
                d = json.loads(row["data"])
                print(json.dumps({
                    "client_id": row["id"],
                    "issuer": display_issuer(row["issuer"]),
                    "name": d.get("client_name"),
                    "redirect_uris": d.get("redirect_uris", []),
                    "registered_scope": d.get("scope", ""),
                    "active_grants": grants_by_client.get(row["id"], []),
                }, ensure_ascii=False))
        elif args.command == "approve":
            row = db.execute(
                "SELECT params, issuer FROM pending WHERE id = ? AND expires > ? AND role IS NULL",
                (args.request_id, now),
            ).fetchone()
            if row is None:
                parser.error("Request missing, expired or already approved.")
            params = AuthorizationParams.model_validate_json(row["params"])
            iss_spec = ISSUER_BY_URL.get(row["issuer"])
            target = resolve_target_resource(params.resource, params.scopes, issuer_spec=iss_spec)
            target_spec = ISSUER_BY_RESOURCE[target]
            role = args.role
            if role is None:
                uri_str = str(params.redirect_uri)
                if target_spec.trusted_callback_default_role and (
                    is_chatgpt_redirect(uri_str) or urlsplit(uri_str).netloc in GOOGLE_REDIRECT_HOSTS
                ):
                    role = target_spec.trusted_callback_default_role
                else:
                    role = target_spec.default_approve_role
            if role not in target_spec.roles:
                parser.error(
                    f"Request targets {target_spec.label} ({target}); role must be one of {sorted(target_spec.roles)}."
                )
            updated = db.execute(
                "UPDATE pending SET role = ? WHERE id = ? AND expires > ? AND role IS NULL",
                (role, args.request_id, now),
            )
            if updated.rowcount != 1:
                parser.error("Request missing, expired or already approved.")
        elif args.command == "set-role":
            client_row = db.execute("SELECT data, issuer FROM clients WHERE id = ?", (args.client_id,)).fetchone()
            if client_row is None:
                parser.error(f"Client not found: {args.client_id}")
            target_spec = ROLE_TO_SPEC[args.role]
            target_resource = target_spec.internal_resource
            client_issuer = client_row["issuer"]
            if client_issuer and client_issuer != target_spec.issuer:
                parser.error(
                    f"Client {args.client_id} belongs to issuer {client_issuer}, cannot assign role {args.role} ({target_spec.issuer})."
                )
            new_scopes = list(target_spec.roles[args.role])
            cred_rows = db.execute(
                "SELECT kind, digest, data FROM credentials WHERE client_id = ? AND kind IN ('access', 'refresh') AND expires > ?",
                (args.client_id, now),
            ).fetchall()
            updated_count = 0
            for crow in cred_rows:
                cdata = json.loads(crow["data"])
                if cdata.get("resource", RESOURCE) != target_resource:
                    continue
                cdata["scopes"] = new_scopes
                db.execute(
                    "UPDATE credentials SET data = ? WHERE digest = ?",
                    (json.dumps(cdata), crow["digest"]),
                )
                updated_count += 1
            if target_spec.aggregator:
                # Immediately invalidate any active short-lived delegated tokens so downgrades take effect at once
                db.execute(
                    "DELETE FROM credentials WHERE client_id = ? AND kind = 'access' AND issuer != ?",
                    (args.client_id, target_spec.issuer),
                )
            client_data = json.loads(client_row["data"])
            if client_issuer:
                merged_scopes = list(new_scopes)
            else:
                existing_scopes = [s for s in str(client_data.get("scope") or "").split() if s]
                target_scope_set = set(target_spec.scopes)
                kept_other = [s for s in existing_scopes if s not in target_scope_set]
                merged_scopes = list(dict.fromkeys([*kept_other, *new_scopes]))
            client_data["scope"] = " ".join(merged_scopes)
            db.execute("UPDATE clients SET data = ? WHERE id = ?", (json.dumps(client_data), args.client_id))
            print(json.dumps({
                "ok": True,
                "client_id": args.client_id,
                "issuer": display_issuer(client_issuer),
                "resource": target_resource,
                "role": args.role,
                "scopes": new_scopes,
                "updated_credentials": updated_count,
            }, ensure_ascii=False))
        elif args.command == "set-scopes":
            client_row = db.execute("SELECT data, issuer FROM clients WHERE id = ?", (args.client_id,)).fetchone()
            if client_row is None:
                parser.error(f"Client not found: {args.client_id}")
            target_spec = ISSUER_BY_RESOURCE[args.resource]
            target_resource = target_spec.internal_resource
            client_issuer = client_row["issuer"]
            if client_issuer and client_issuer != target_spec.issuer:
                parser.error(
                    f"Client {args.client_id} belongs to issuer {client_issuer}, cannot set scopes for {target_spec.issuer}."
                )
            requested_scopes = list(dict.fromkeys(s.strip() for s in args.scopes.split() if s.strip()))
            unknown_scopes = set(requested_scopes) - set(target_spec.scopes)
            if unknown_scopes:
                parser.error(f"Unknown scopes for {target_spec.label}: {sorted(unknown_scopes)}")
            if not has_base_scope(target_spec, requested_scopes):
                parser.error(f"Must include at least one base scope of {target_spec.label}: {list(target_spec.base_scopes)}")
            cred_rows = db.execute(
                "SELECT kind, digest, data FROM credentials WHERE client_id = ? AND kind IN ('access', 'refresh') AND expires > ?",
                (args.client_id, now),
            ).fetchall()
            updated_count = 0
            for crow in cred_rows:
                cdata = json.loads(crow["data"])
                if cdata.get("resource", RESOURCE) != target_resource:
                    continue
                cdata["scopes"] = requested_scopes
                db.execute(
                    "UPDATE credentials SET data = ? WHERE digest = ?",
                    (json.dumps(cdata), crow["digest"]),
                )
                updated_count += 1
            if target_spec.aggregator:
                db.execute(
                    "DELETE FROM credentials WHERE client_id = ? AND kind = 'access' AND issuer != ?",
                    (args.client_id, target_spec.issuer),
                )
            client_data = json.loads(client_row["data"])
            client_data["scope"] = " ".join(requested_scopes)
            db.execute("UPDATE clients SET data = ? WHERE id = ?", (json.dumps(client_data), args.client_id))
            print(json.dumps({
                "ok": True,
                "client_id": args.client_id,
                "issuer": display_issuer(client_issuer),
                "resource": target_resource,
                "scopes": requested_scopes,
                "updated_credentials": updated_count,
            }, ensure_ascii=False))
        elif args.command == "revoke-tokens":
            target_res = (args.resource or "").strip()
            if target_res:
                rows = db.execute(
                    "SELECT digest, data FROM credentials WHERE client_id = ?",
                    (args.client_id,),
                ).fetchall()
                removed = 0
                for r in rows:
                    if json.loads(r["data"]).get("resource", RESOURCE) == target_res:
                        db.execute("DELETE FROM credentials WHERE digest = ?", (r["digest"],))
                        removed += 1
            else:
                cur = db.execute("DELETE FROM credentials WHERE client_id = ?", (args.client_id,))
                removed = cur.rowcount
            db.execute("DELETE FROM pending WHERE client_id = ?", (args.client_id,))
            print(json.dumps({"ok": True, "client_id": args.client_id, "resource": target_res or "all", "revoked": removed}))
        elif args.command == "trust-reconnect":
            if bool(args.client_id) == bool(args.redirect_uri):
                parser.error("Specify exactly one of --client-id or --redirect-uri.")
            target_spec = ISSUER_BY_RESOURCE[args.resource]
            canonical_res = target_spec.internal_resource
            if args.role not in target_spec.roles:
                parser.error(f"{target_spec.label} role must be one of {sorted(target_spec.roles)}.")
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
            if issuer_db and issuer_db != target_spec.issuer:
                parser.error(f"Issuer {issuer_db} does not match resource {args.resource} ({target_spec.issuer}).")
            rule_key = digest(f"{issuer_db}|{m_type}|{m_val}|{canonical_res}")[:16]
            db.execute(
                """
                INSERT INTO auto_approve_rules (rule_key, match_type, match_value, resource, role, created_at, note, issuer)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(rule_key) DO UPDATE SET role=excluded.role, note=excluded.note, created_at=excluded.created_at, issuer=excluded.issuer
                """,
                (rule_key, m_type, m_val, canonical_res, args.role, now, args.note[:120], issuer_db),
            )
            print(json.dumps({
                "ok": True,
                "rule_key": rule_key,
                "issuer": display_issuer(issuer_db),
                "match_type": m_type,
                "match_value": m_val,
                "resource": canonical_res,
                "role": args.role,
                "note": args.note,
            }, ensure_ascii=False))
        elif args.command == "untrust-reconnect":
            cur = db.execute(
                "DELETE FROM auto_approve_rules WHERE rule_key = ? OR match_value = ?",
                (args.target, args.target),
            )
            print(json.dumps({"ok": True, "removed": cur.rowcount}))
        elif args.command == "trusted-reconnects":
            for row in db.execute(
                "SELECT rule_key, issuer, match_type, match_value, resource, role, created_at, note FROM auto_approve_rules ORDER BY issuer, resource, match_type, match_value"
            ):
                d = dict(row)
                d["issuer"] = display_issuer(d["issuer"])
                print(json.dumps(d, ensure_ascii=False))
        else:
            for table, field in (("credentials", "client_id"), ("pending", "client_id"), ("clients", "id")):
                db.execute(f"DELETE FROM {table} WHERE {field} = ?", (args.client_id,))
            db.execute("DELETE FROM auto_approve_rules WHERE match_type = 'client_id' AND match_value = ?", (args.client_id,))


if __name__ == "__main__":
    main()
