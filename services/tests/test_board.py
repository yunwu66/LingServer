import asyncio
import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "board", Path(__file__).resolve().parents[1] / "linghub" / "collaboration.py"
)
board = importlib.util.module_from_spec(spec)
spec.loader.exec_module(board)
pytestmark = pytest.mark.asyncio


async def test_persistent_state(tmp_path):
    path = tmp_path / "board.db"
    a, b = board.Board(path), board.Board(path)
    request = dict(action="put", version=0, key="commit", text="one", request_id="abc")
    await a.call("a", request)
    assert (await b.call("a", request))["replayed"]
    with pytest.raises(ValueError, match="request_id_reused"):
        await b.call("a", dict(request, text="two"))
    updates = await asyncio.gather(
        *(
            x.call("editor", dict(action="put", key="commit", text="two", version=1))
            for x in (a, b)
        ),
        return_exceptions=True,
    )
    assert sum(isinstance(x, ValueError) for x in updates) == 1
    assert (await b.call("reader", dict(action="get", key="commit")))["record"][
        "version"
    ] == 2


async def test_notify_and_cancel(tmp_path):
    b = board.Board(tmp_path / "board.db")
    waiter = asyncio.create_task(b.call("reader", dict(action="events", wait_sec=10)))
    await asyncio.sleep(0.05)
    await b.call("writer", dict(action="post", channel="another", text="ignore"))
    await b.call("writer", dict(action="post", text="visible"))
    event = await asyncio.wait_for(waiter, 1)
    assert [e["text"] for e in event["events"]] == ["visible"]
    assert not (await b.call("reader", dict(action="events", cursor=event["cursor"])))[
        "events"
    ]


async def test_lease(tmp_path, monkeypatch):
    b = board.Board(tmp_path / "board.db")
    await b.call("alice", dict(action="create", key="issue", text="review"))
    await b.call("alice", dict(action="claim", key="issue", version=1))
    with pytest.raises(ValueError, match="lease_required"):
        await b.call("bob", dict(action="finish", key="issue", version=2))
    now = board.time.time()
    monkeypatch.setattr(board.time, "time", lambda: now + 601)
    assert (await b.call("bob", dict(action="claim", key="issue", version=2)))[
        "record"
    ]["version"] == 3
