"""Defensive test in an already sandboxed process, no model start or live network."""

import json
import resource
from pathlib import Path

from worker_guard import isolate, limits

if __name__ == "__main__":
    before = resource.getrlimit(resource.RLIMIT_AS)
    limits()
    after = resource.getrlimit(resource.RLIMIT_AS)
    assert after[1] <= 1664 * 2**20 and (before[1] < 0 or after[1] <= before[1])
    path = Path("guard_probe")
    path.write_text("preserved")
    isolate(18787)
    try:
        path.write_text("denied")
    except PermissionError:
        pass
    else:
        raise AssertionError("guard failed")
    assert path.read_text() == "preserved"
    print(
        json.dumps(
            dict(
                original=before,
                after=after,
                fsize=resource.getrlimit(resource.RLIMIT_FSIZE),
                write_denied=True,
                filters=[
                    l.strip()
                    for l in Path("/proc/self/status").read_text().splitlines()
                    if l.startswith(("Seccomp", "NoNewPrivs"))
                ],
            )
        )
    )
