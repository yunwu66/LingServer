"""Apply the proposed changes only in a new isolated verification tree."""

import hashlib
import shutil
from pathlib import Path

from prepare import prepare

BASE = Path("/opt/lingserver-v2/app")
APP = Path("/opt/lingdesktop/app")


def pinned(p, digest):
    raw = p.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise RuntimeError("unexpected baseline " + p.name)
    return raw.decode()


def change(s, old, new):
    if s.count(old) != 1:
        raise ValueError("source drift: " + old[:25])
    return s.replace(old, new)


def guard(src):
    s = change(
        src,
        "*, on_denied: Callable",
        "*, status_only: bool = False, on_denied: Callable",
    )
    return change(
        s,
        "    return token.client_id",
        """    granted=set(token.scopes or ())
    if ADMIN_SCOPE not in granted and not (status_only and canonical==RESOURCE_DESKTOP and granted=={"desktop:status"}):
        if on_denied is not None:
            on_denied(403,"scope_denied",token.client_id)
        raise AuthorizationDeniedError("Insufficient permission.")
    return token.client_id""".replace("RESOURCE_DESKTOP", "DESKTOP_RESOURCE"),
    ).replace(
        "from oauth import ADMIN_SCOPE,",
        "from oauth import DESKTOP_RESOURCE, ADMIN_SCOPE,",
    )


def harden(s):
    s = change(
        s,
        "def resolve_target_resource(",
        """def resolve_target_resource(resource, scopes, *, issuer_spec=None):
    # Validate even when an explicit resource/issuer was provided.
    paths={LEGACY_SCOPE_HINTS[x] for x in scopes or () if x in LEGACY_SCOPE_HINTS}
    if len(paths)>1 or any(x not in ACCEPTED_SCOPES for x in scopes or ()):
        raise AuthorizeError("invalid_scope","Inconsistent resource scopes.")
    target=_resolve_base(resource,scopes,issuer_spec=issuer_spec)
    if paths and target != ORIGIN+next(iter(paths)):
        raise AuthorizeError("invalid_scope","Scope not valid for resource.")
    return target

def _preserve(scopes, target):
    if scopes==[ADMIN_SCOPE]:return [ADMIN_SCOPE]
    if target==DESKTOP_RESOURCE and scopes==["desktop:status"]:return ["desktop:status"]
    raise TokenError("invalid_grant","Unsupported grant. Reauthorize.")

def _resolve_base(""",
    )
    s = change(
        s,
        "                    scopes=[ADMIN_SCOPE],\n                    expires_at=now + 300,",
        """                    scopes=(["desktop:status"] if target_resource==DESKTOP_RESOURCE and params.scopes==["desktop:status"] else [ADMIN_SCOPE]),
                    expires_at=now + 300,""",
    )
    s = change(
        s,
        "            code = AuthorizationCode(\n                code=secrets.token_urlsafe(32),\n                scopes=[ADMIN_SCOPE],",
        """            role=row["role"]
            if target_resource==DESKTOP_RESOURCE and (role=="DL0" or (role==ADMIN_ROLE and params.scopes==["desktop:status"])):
                grants=["desktop:status"]
            elif role==ADMIN_ROLE or (role,target_resource) in {("DL3",DESKTOP_RESOURCE),("BL2",BILI_RESOURCE),("L3",RESOURCE)}:
                grants=[ADMIN_SCOPE]
            else:
                return HTMLResponse("Approval required.",403,HEADERS)
            code = AuthorizationCode(
                code=secrets.token_urlsafe(32),
                scopes=grants,""",
    )
    s = change(
        s,
        "                [ADMIN_SCOPE],\n                secrets.token_hex(16),",
        """                _preserve(json.loads(row["data"]).get("scopes"),canonical),
                secrets.token_hex(16),""",
    )
    s = change(
        s,
        '                stored_scopes = json.loads(row["data"]).get("scopes") or [ADMIN_SCOPE]',
        """                stored_scopes = json.loads(row["data"]).get("scopes") or []""",
    )
    s = change(
        s,
        "                merged = list(dict.fromkeys([*stored_scopes, *ACCEPTED_SCOPES]))",
        """                merged = list(ACCEPTED_SCOPES) if stored_scopes==[ADMIN_SCOPE] else stored_scopes""",
    )
    s = change(
        s,
        '                [ADMIN_SCOPE],\n                row["family"],',
        """                _preserve(stored.get("scopes"),target_resource),
                row["family"],""",
    )
    s = change(
        s,
        '            # Normalize active legacy or new tokens to include unified admin scope\n            scopes = list(dict.fromkeys([*(data.get("scopes") or []), ADMIN_SCOPE]))',
        """            try:
                scopes=_preserve(data.get("scopes"),canonical_expected)
            except TokenError:
                return None""",
    )
    return change(
        s,
        '        requested = form.getlist("resource")',
        """        requested = form.getlist("resource")
        if len(form.getlist("scope"))>1:
            return JSONResponse({"error":"invalid_scope"},status_code=400,headers=HEADERS)
        if form.get("grant_type")=="refresh_token" and form.get("scope"):
            with transaction(DATABASE) as db:
                existing=credential(db,"refresh",str(form.get("refresh_token")),issuer_db=issuer_db)
                if existing is not None:
                    original=json.loads(existing["data"])
                    wanted=str(form["scope"]).split()
                    if original.get("scopes")!=[ADMIN_SCOPE] and not set(wanted)<=set(original.get("scopes") or []):
                        return JSONResponse({"error":"invalid_scope"},status_code=400,headers=HEADERS)
                    try:
                        resolve_target_resource(original["resource"],wanted,issuer_spec=provider.issuer_spec)
                    except AuthorizeError:
                        return JSONResponse({"error":"invalid_scope"},status_code=400,headers=HEADERS)""",
    )


def tests(s):
    # Check both read-only enumeration and the mutating nature of the combined app tool.
    s = change(
        s,
        '"desktop_find", "desktop_apps", "desktop_diagnostics"):',
        '"desktop_find", "desktop_diagnostics"):',
    )
    s = change(
        s,
        'for wr in ("desktop_start",',
        'for wr in ("desktop_apps", "desktop_local", "desktop_start",',
    )
    s = change(
        s,
        "        def issue_token(",
        """        fixture_clients={}
        def issue_token(""",
    )
    s = change(
        s,
        '            return cid, tdata["access_token"], tdata["refresh_token"]',
        """            fixture_clients[approve_role]=(cid,csec,tdata["refresh_token"])
            if approve_role=="DL0": assert tdata["scope"]=="desktop:status"
            return cid, tdata["access_token"], tdata["refresh_token"]""",
    )
    s = change(
        s,
        "            # 4. Desktop start, resolution hot-switch, restart",
        """            assert {"desktop_wallpaper","desktop_upload","desktop_local"}<=set(tool_map) and len(tool_map)==27
            assert tool_map["desktop_apps"]["annotations"]["readOnlyHint"] is False
            listing,_=_tool_json(_mcp_call(dc,cg_dl3,"tools/call",{"name":"desktop_apps","arguments":{"action":"list"}},origin=origin))
            assert listing["ok"] is True
            for tool,args in (("desktop_apps",{"action":"list"}),("desktop_apps",{"action":"enable","app_id":"unregistered"}),("desktop_local",{"action":"stop"}),("desktop_screenshot",{}),("desktop_control",{"action":"status"})):
                denied=_mcp_call(dc,dl0_tok,"tools/call",{"name":tool,"arguments":args},origin=origin)
                assert denied.status_code==200 and denied.json()["result"].get("isError") is True
            for bad in ("ling:control","bili:watch desktop:status","desktop:status hub:use"):
                rejected=oc.get("/authorize",params=dict(response_type="code",client_id=cg_cid,redirect_uri="https://chatgpt.com/connector_platform_oauth_redirect",code_challenge=ch,code_challenge_method="S256",resource=oauth.DESKTOP_RESOURCE,scope=bad),follow_redirects=False)
                assert "error=invalid_scope" in rejected.headers.get("location","") or (rejected.status_code==400 and rejected.json()["error"]=="invalid_scope")
            client,secret,refresh=fixture_clients["DL0"]
            data=dict(client_id=client,client_secret=secret,grant_type="refresh_token",refresh_token=refresh,resource=oauth.DESKTOP_RESOURCE)
            for bad in ("ling:admin","desktop:manage","desktop:status ling:control"):
                denied=oc.post("/token",data=dict(data,scope=bad))
                assert denied.status_code==400 and denied.json()["error"]=="invalid_scope"
            wrong=oc.post("/token",data=dict(data,resource=oauth.BILI_RESOURCE))
            assert wrong.status_code==400 and wrong.json()["error"]=="invalid_target"
            rotated=oc.post("/token",data=data)
            assert rotated.status_code==200 and rotated.json()["scope"]=="desktop:status"
            assert oc.post("/token",data=data).status_code==400
            assert _mcp_call(dc,dl0_tok,"tools/list",origin=origin).status_code==401
            fresh=rotated.json()["access_token"]
            assert _tool_json(_mcp_call(dc,fresh,"tools/call",{"name":"desktop_status","arguments":{}},origin=origin))[0]["ok"]
            denied=_mcp_call(dc,fresh,"tools/call",{"name":"desktop_start","arguments":{}},origin=origin)
            assert denied.json()["result"].get("isError") is True
            _,minimal,_=issue_token(oc,client_name="Google",redirect_uri="https://oauth-redirect.googleusercontent.com/r/minimal-desktop",resource=oauth.DESKTOP_RESOURCE,scopes="desktop:status",approve_role=oauth.ADMIN_ROLE)
            assert _tool_json(_mcp_call(dc,minimal,"tools/call",{"name":"desktop_status","arguments":{}},origin=origin))[0]["ok"]
            assert _mcp_call(dc,minimal,"tools/call",{"name":"desktop_local","arguments":{"action":"stop"}},origin=origin).json()["result"]["isError"]
            report["checks"]["mixed_scope_refresh_replay_and_DL0"]="PASS"
            print(json.dumps(report["checks"]),flush=True)
            if os.environ.get("SUITE_SECTION")=="oauth":
                report["section"]="oauth_only"
                return report
            # 4. Desktop start, resolution hot-switch, restart""",
    )
    return s


def audit_fix(s):
    s = change(
        s, "import sqlite3", "import sqlite3\nfrom contextlib import contextmanager"
    )
    s = change(
        s,
        "    def _connect(self) -> sqlite3.Connection:",
        "    @contextmanager\n    def _connect(self):",
    )
    s = change(
        s,
        "        conn.row_factory = sqlite3.Row\n        return conn",
        """        try:
            conn.row_factory = sqlite3.Row
            with conn:
                yield conn
        finally:
            conn.close()""",
    )
    s = change(
        s, "duration_ms: float = 0.0) -> None:", "duration_ms: float = 0.0) -> bool:"
    )
    return change(
        s,
        "        except Exception:\n            pass\n\n    def recent_audit",
        "            return True\n        except Exception:\n            return False\n\n    def recent_audit",
    )


def build():
    if Path.cwd().is_relative_to("/opt"):
        raise ValueError("scratch only")
    root = Path("fixture")
    root.mkdir()
    auth = root / "auth"
    auth.mkdir()
    for name, digest, fn in [
        (
            "oauth.py",
            "47521eaeece4bb0e66a077723b978d44ca181f7bab8b339654f4477fa84f60c1",
            harden,
        ),
        (
            "auth_guard.py",
            "9368034c7ab922ef60a608b2751e2d6ca9851fefd6eb98659e102c5798d61020",
            guard,
        ),
    ]:
        data = fn(pinned(BASE / name, digest))
        compile(data, name, "exec")
        (auth / name).write_text(data)
    prior = root / "prior"
    prior.mkdir()
    for path in APP.glob("*.py"):
        shutil.copyfile(path, prior / path.name)
    dest = root / "candidate"
    prepare(prior, dest)
    aud = dest / "audit.py"
    aud.write_text(
        audit_fix(
            pinned(
                aud, "ca6635a1daf18204bb6aed265002f012fa0e3e92af989fbf20145100ca3e74da"
            )
        )
    )
    entry = dest / "lingdesktop_server.py"
    entry.write_text(
        change(
            entry.read_text(),
            "            DESKTOP_RESOURCE,\n            on_denied=",
            '            DESKTOP_RESOURCE, status_only=tool_name=="desktop_status",\n            on_denied=',
        )
    )
    suite = dest / "smoke_desktop.py"
    suite.write_text(
        tests(
            pinned(
                suite,
                "2d9fd470855fa6f27fe85141174748cf042d516febf7d345882752c0ff695d6d",
            )
        )
    )
    shutil.copyfile(BASE / "oauth-issuers.json", auth / "oauth-issuers.json")


if __name__ == "__main__":
    build()
