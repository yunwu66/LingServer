"""Offline admission checks. Do not allocate a model or bind a port."""

import json
from pathlib import Path

import ling_inference as svc
from infer_client import sign

a = svc.Worker(Path("unused"))
assert not a.proc and a.threads == 1
try:
    svc.cgroup = lambda: (3000 << 20, 4096 << 20)
    assert a.pressure(1120 << 20) and not a.pressure()
    svc.cgroup = lambda: (3500 << 20, 4096 << 20)
    assert a.pressure()
    assert a.busy.acquire(False)
    try:
        a.predict(b"", "label")
    except BlockingIOError:
        pass
    else:
        raise AssertionError("busy")
    a.busy.release()
    assert sign(b"a", b"b") != sign(b"a", b"c")
    print(json.dumps(dict(cold=True, pressure=True, busy=True, mac=True)))
finally:
    a.spawn.shutdown()
