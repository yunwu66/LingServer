import argparse
import hashlib
import json
import os
import re
import secrets
import time
from html import escape
from pathlib import Path
from urllib.parse import urlsplit

from mcp.server.auth.provider import (
    AccessToken, AuthorizationCode, AuthorizationParams, AuthorizeError,
    RefreshToken, RegistrationError, TokenError, construct_redirect_uri,
)
from mcp.server.auth.handlers.token import TokenHandler
from mcp.server.auth.middleware.client_auth import AuthenticationError, ClientAuthenticator
from mcp.server.auth.routes import cors_middleware, create_auth_routes
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from workspace import transaction


ORIGIN = os.environ.get("LING_ORIGIN", "http://127.0.0.1:8765").rstrip("/")
RESOURCE = ORIGIN + "/v2/mcp"
DATABASE = Path(os.environ.get("LING_OAUTH_DB", "state/oauth.sqlite3"))
ALLOWED_REDIRECTS = frozenset(os.environ.get("LING_REDIRECTS", "").split())
GEMINI_DCR_ENABLED = os.environ.get("LING_GEMINI_DCR") == "1"
GOOGLE_REDIRECT_HOSTS = {"oauth-redirect.googleusercontent.com", "oauth-redirect-sandbox.googleusercontent.com", "oauth-redirect-test.googleusercontent.com"}
OBSERVE = "ling:observe"
DEVELOP = "ling:dev"
OPERATE = "ling:ops"
ADMIN = "ling:admin"
SCOPES = [OBSERVE, DEVELOP, OPERATE, ADMIN]
ROLES = {
    "L0": [OBSERVE],
    "L1": [OBSERVE, DEVELOP],
    "L2": [OBSERVE, DEVELOP, OPERATE],
    "L3": SCOPES,
}
PAIR_WINDOW = 600
ACCESS_WINDOW = 900
REFRESH_WINDOW = 7 * 86400
HEADERS = {
    "Cache-Control": "no-store",
    "Referrer-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'none'; form-action 'self'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS clients (id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pending (
    id TEXT PRIMARY KEY, browser_digest TEXT NOT NULL UNIQUE, client_id TEXT NOT NULL,
    params TEXT NOT NULL, expires INTEGER NOT NULL, role TEXT
);
CREATE TABLE IF NOT EXISTS credentials (
    kind TEXT NOT NULL, digest TEXT PRIMARY KEY, client_id TEXT NOT NULL, expires INTEGER NOT NULL,
    data TEXT NOT NULL, family TEXT
);
CREATE INDEX IF NOT EXISTS credential_family ON credentials(family);
"""


def initialize():
    with transaction(DATABASE, write=True) as db:
        db.executescript(SCHEMA)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def redirect_allowed(uri: str) -> bool:
    if uri in ALLOWED_REDIRECTS:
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


def store(db, kind, secret, client_id, expires, data, family=None):
    db.execute(
        "INSERT INTO credentials VALUES (?, ?, ?, ?, ?, ?)",
        (kind, digest(secret), client_id, expires, json.dumps(data), family),
    )


def credential(db, kind, secret, client_id=None):
    row = db.execute(
        "SELECT * FROM credentials WHERE kind = ? AND digest = ? AND expires > ?",
        (kind, digest(secret), int(time.time())),
    ).fetchone()
    if row is None or (client_id is not None and row["client_id"] != client_id):
        return None
    return row


def mint(db, client_id, scopes, family, family_expires):
    now = int(time.time())
    access, refresh = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    access_expires = min(now + ACCESS_WINDOW, family_expires)
    data = {"scopes": scopes, "resource": RESOURCE}
    store(db, "access", access, client_id, access_expires, data, family)
    store(db, "refresh", refresh, client_id, family_expires, data, family)
    return OAuthToken(access_token=access, refresh_token=refresh, scope=" ".join(scopes),
                      expires_in=access_expires - now)


class Provider:
    async def get_client(self, client_id):
        with transaction(DATABASE) as db:
            row = db.execute("SELECT data FROM clients WHERE id = ?", (client_id,)).fetchone()
            return OAuthClientInformationFull.model_validate_json(row[0]) if row else None

    async def register_client(self, info):
        redirects = {str(uri) for uri in info.redirect_uris or []}
        if not redirects or not all(redirect_allowed(uri) for uri in redirects):
            raise RegistrationError("invalid_redirect_uri", "Callback address is outside the approved list.")
        with transaction(DATABASE, write=True) as db:
            if db.execute("SELECT count(*) FROM clients").fetchone()[0] >= 100:
                raise RegistrationError("invalid_client_metadata", "Client registration capacity reached.")
            db.execute("INSERT INTO clients VALUES (?, ?)", (info.client_id, info.model_dump_json()))

    async def authorize(self, client, params):
        if params.resource not in (None, RESOURCE):
            raise AuthorizeError("invalid_request", "Resource mismatch.")
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", params.code_challenge):
            raise AuthorizeError("invalid_request", "S256 PKCE challenge required.")
        if not redirect_allowed(str(params.redirect_uri)):
            raise AuthorizeError("invalid_request", "The callback is no longer approved.")
        browser_key = secrets.token_urlsafe(32)
        now = int(time.time())
        with transaction(DATABASE, write=True) as db:
            db.execute("DELETE FROM pending WHERE expires <= ?", (now,))
            db.execute("DELETE FROM credentials WHERE expires <= ?", (now,))
            pending = db.execute("SELECT count(*) FROM pending WHERE client_id = ?", (client.client_id,)).fetchone()[0]
            if pending >= 5:
                raise AuthorizeError("temporarily_unavailable", "Too many pending requests for this client.")
            db.execute(
                "INSERT INTO pending VALUES (?, ?, ?, ?, ?, NULL)",
                (secrets.token_hex(8), digest(browser_key), client.client_id, params.model_dump_json(), now + PAIR_WINDOW),
            )
        return ORIGIN + "/pair/" + browser_key

    async def load_authorization_code(self, client, code):
        with transaction(DATABASE) as db:
            row = credential(db, "code", code, client.client_id)
            return AuthorizationCode(code=code, **json.loads(row["data"])) if row else None

    async def exchange_authorization_code(self, client, code):
        with transaction(DATABASE, write=True) as db:
            row = credential(db, "code", code.code, client.client_id)
            if row is None or code.resource != RESOURCE:
                raise TokenError("invalid_grant", "Authorization code has expired or been used.")
            db.execute("DELETE FROM credentials WHERE digest = ?", (row["digest"],))
            return mint(db, client.client_id, code.scopes, secrets.token_hex(16), int(time.time()) + REFRESH_WINDOW)

    async def load_refresh_token(self, client, token):
        with transaction(DATABASE) as db:
            row = credential(db, "refresh", token, client.client_id)
            if row:
                return RefreshToken(token=token, client_id=client.client_id, scopes=json.loads(row["data"])["scopes"],
                                    expires_at=row["expires"], subject="owner")
            return None

    async def exchange_refresh_token(self, client, token, scopes):
        with transaction(DATABASE, write=True) as db:
            row = credential(db, "refresh", token.token, client.client_id)
            if row is None:
                raise TokenError("invalid_grant", "Refresh token has expired or been used.")
            if OBSERVE not in scopes or not set(scopes) <= set(token.scopes):
                raise TokenError("invalid_scope", "Requested scopes exceed the grant.")
            db.execute("DELETE FROM credentials WHERE family = ?", (row["family"],))
            return mint(db, client.client_id, scopes, row["family"], row["expires"])

    async def load_access_token(self, token):
        with transaction(DATABASE) as db:
            row = credential(db, "access", token)
            if row is None:
                return None
            data = json.loads(row["data"])
            if data["resource"] != RESOURCE:
                return None
            return AccessToken(token=token, client_id=row["client_id"], expires_at=row["expires"], subject="owner", **data)

    async def revoke_token(self, token):
        self.revoke_client_token(token.client_id, token.token)

    def revoke_client_token(self, client_id, token):
        with transaction(DATABASE, write=True) as db:
            row = db.execute(
                "SELECT family FROM credentials WHERE digest = ? AND client_id = ? AND family IS NOT NULL",
                (digest(token), client_id),
            ).fetchone()
            if row:
                db.execute("DELETE FROM credentials WHERE family = ?", (row["family"],))


async def pair(request: Request):
    with transaction(DATABASE, write=request.method == "POST") as db:
        row = db.execute(
            "SELECT * FROM pending WHERE browser_digest = ? AND expires > ?",
            (digest(request.path_params["key"]), int(time.time())),
        ).fetchone()
        if row is None:
            return HTMLResponse("<p>Pairing request expired or already completed.</p>", 404, HEADERS)
        if request.method == "GET":
            button = '<form method="post"><button>Continue to client</button></form>' if row["role"] else ""
            return HTMLResponse(
                f"<h1>LingServer pairing</h1><p>Request: <code>{row['id']}</code></p>"
                f"<p>Show the request ID to the server owner. Reload after approval.</p>{button}",
                headers=HEADERS,
            )
        if request.headers.get("origin") != ORIGIN:
            return HTMLResponse("<p>Open this form directly in the browser.</p>", 403, HEADERS)
        if not row["role"]:
            return HTMLResponse("<p>Waiting for owner approval.</p>", 403, HEADERS)
        params = AuthorizationParams.model_validate_json(row["params"])
        if not redirect_allowed(str(params.redirect_uri)):
            return HTMLResponse("<p>The callback is no longer approved.</p>", 403, HEADERS)
        requested = set(params.scopes or SCOPES)
        scopes = [scope for scope in ROLES[row["role"]] if scope in requested]
        if OBSERVE not in scopes:
            return RedirectResponse(construct_redirect_uri(str(params.redirect_uri), error="access_denied", state=params.state),
                                    status_code=303, headers=HEADERS)
        code = AuthorizationCode(
            code=secrets.token_urlsafe(32), scopes=scopes, expires_at=int(time.time()) + 90,
            client_id=row["client_id"], code_challenge=params.code_challenge, redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly, resource=RESOURCE, subject="owner",
        )
        store(db, "code", code.code, code.client_id, int(code.expires_at), code.model_dump(mode="json", exclude={"code"}))
        db.execute("DELETE FROM pending WHERE id = ?", (row["id"],))
        redirect = construct_redirect_uri(str(params.redirect_uri), code=code.code, state=params.state)
    if urlsplit(redirect).netloc in GOOGLE_REDIRECT_HOSTS:
        safe_url = escape(redirect, quote=True)
        return HTMLResponse(
            f'<meta http-equiv="refresh" content="0;url={safe_url}">'
            f'<p><a href="{safe_url}">Return to Gemini</a></p>',
            headers={**HEADERS, "Referrer-Policy": "no-referrer"},
        )
    return RedirectResponse(redirect, status_code=303, headers=HEADERS)


def build_app():
    initialize()
    provider = Provider()
    routes = create_auth_routes(
        provider, AnyHttpUrl(ORIGIN),
        client_registration_options=ClientRegistrationOptions(
            enabled=bool(ALLOWED_REDIRECTS) or GEMINI_DCR_ENABLED,
            valid_scopes=SCOPES,
            default_scopes=SCOPES,
        ),
        revocation_options=RevocationOptions(enabled=True),
    )
    authenticator = ClientAuthenticator(provider)
    token_handler = TokenHandler(provider, authenticator)

    async def token_with_resource(request: Request):
        requested = (await request.form()).getlist("resource")
        if requested and requested != [RESOURCE]:
            return JSONResponse({"error": "invalid_target"}, status_code=400, headers=HEADERS)
        response = await token_handler.handle(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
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

    routes = [route for route in routes if route.path not in {"/token", "/revoke"}]
    for path, handler in (("/token", token_with_resource), ("/revoke", revoke)):
        methods = ["POST", "OPTIONS"]
        routes.append(Route(path, cors_middleware(handler, methods), methods=methods))
    return Starlette(routes=[*routes, Route("/pair/{key}", pair, methods=["GET", "POST"])])


def main():
    parser = argparse.ArgumentParser(description="Manage local LingServer OAuth approvals")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("pending")
    approve = commands.add_parser("approve")
    approve.add_argument("request_id")
    approve.add_argument("role", choices=ROLES)
    revoke = commands.add_parser("revoke-client")
    revoke.add_argument("client_id")
    args = parser.parse_args()
    initialize()
    now = int(time.time())
    with transaction(DATABASE, write=args.command != "pending") as db:
        if args.command == "pending":
            rows = db.execute("""
                SELECT p.id, p.client_id, p.params, p.expires, p.role, c.data
                FROM pending p JOIN clients c ON c.id = p.client_id WHERE expires > ? ORDER BY expires
            """, (now,))
            for row in rows:
                params = AuthorizationParams.model_validate_json(row["params"])
                client = OAuthClientInformationFull.model_validate_json(row["data"])
                print(json.dumps({"request": row["id"], "client_id": row["client_id"], "name": client.client_name,
                                  "callback": str(params.redirect_uri), "scopes": params.scopes,
                                  "remaining_seconds": row["expires"] - now, "role": row["role"]}))
        elif args.command == "approve":
            updated = db.execute("UPDATE pending SET role = ? WHERE id = ? AND expires > ? AND role IS NULL",
                                 (args.role, args.request_id, now))
            if updated.rowcount != 1:
                parser.error("Request missing, expired or already approved.")
        else:
            for table, field in (("credentials", "client_id"), ("pending", "client_id"), ("clients", "id")):
                db.execute(f"DELETE FROM {table} WHERE {field} = ?", (args.client_id,))


if __name__ == "__main__":
    main()
