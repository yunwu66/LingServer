import sys, resource, os, sqlite3, tempfile
from pathlib import Path

sys.path.insert(0, str(Path("fixture/candidate").resolve()))
from audit import DesktopAuditDiagnostics

with tempfile.TemporaryDirectory() as tmp:
    a = DesktopAuditDiagnostics(Path(tmp) / "audit.sqlite")

    def fds():
        total = 0
        for i in range(64):
            try:
                os.fstat(i)
                total += 1
            except OSError:
                pass
        return total

    before = fds()
    for i in range(80):
        assert a.record_audit("test", "status", True, {}) is True
    after = fds()
    assert after <= before + 1
    with a._connect() as db:
        rows = db.execute("select count(*) from audit_events").fetchone()[0]
        assert rows == 80
    a._db_path = Path(tmp) / "absent" / "no.db"
    assert a.record_audit("test", "dispatch", True, {}) is False
    print("audit", before, after, rows, "failure detected")
