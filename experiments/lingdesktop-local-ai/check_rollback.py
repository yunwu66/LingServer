"""Restore rehearsal against source-only copies. Abort on unknown changes."""

import hashlib, shutil
from pathlib import Path
from oauth_candidate import audit_fix, BASE, APP, harden, guard, tests
from prepare import integrate, FILES


def inventory(tree):
    return {
        str(p.relative_to(tree)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in tree.rglob("*")
        if p.is_file() and "__pycache__" not in p.parts
    }


def check():
    root = Path("fixture")
    old = root / "prior"
    active = root / "candidate"
    auth = root / "auth"
    for n, fn in [("oauth.py", harden), ("auth_guard.py", guard)]:
        assert fn((BASE / n).read_text()) == (auth / n).read_text()
    assert (auth / "oauth-issuers.json").read_bytes() == (
        BASE / "oauth-issuers.json"
    ).read_bytes()
    for src in old.glob("*.py"):
        assert src.read_bytes() == (APP / src.name).read_bytes()
        original = src.read_bytes()
        if src.name == "lingdesktop_server.py":
            expected = (
                integrate(original)
                .decode()
                .replace(
                    "            DESKTOP_RESOURCE,\n            on_denied=",
                    '            DESKTOP_RESOURCE, status_only=tool_name=="desktop_status",\n            on_denied=',
                )
            )
        elif src.name == "audit.py":
            expected = audit_fix(original.decode())
        elif src.name == "smoke_desktop.py":
            expected = tests(original.decode())
        else:
            expected = original.decode()
        assert expected == (active / src.name).read_text()
    assert set(inventory(active)) == set(inventory(old)) | set(FILES)
    for f in FILES:
        assert (active / f).read_bytes() == Path(f).read_bytes()
    restored = root / "rollback"
    shutil.copytree(old, restored / "desktop")
    assert inventory(old) == inventory(restored / "desktop")
    (restored / "auth").mkdir()
    for n in ("oauth.py", "auth_guard.py", "oauth-issuers.json"):
        shutil.copyfile(BASE / n, restored / "auth" / n)
        assert (BASE / n).read_bytes() == (restored / "auth" / n).read_bytes()
    print("source-only rollback verified, desktop and auth")


if __name__ == "__main__":
    check()
