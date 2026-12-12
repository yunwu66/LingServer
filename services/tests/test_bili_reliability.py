"""Offline regressions using real local cache and deterministic upstream responses."""

import asyncio
import importlib
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest


@pytest.fixture
def bili():
    root = Path(__file__).resolve().parents[1] / "lingbili"
    with (
        patch.dict(sys.modules, bilibili_api=MagicMock()),
        patch.object(sys, "path", [str(root), *sys.path]),
    ):
        yield importlib.import_module("bili_client")


@pytest.fixture
def client(bili, tmp_path):
    store = bili.BiliStore(tmp_path / "test.db", tmp_path / "cache")
    c = bili.BiliClient(store, tmp_path / "none")
    c._min_api_gap = 0
    return c


@pytest.mark.asyncio
async def test_shared_fetch_survives_leader_cancellation(client):
    ready, release = asyncio.Event(), asyncio.Event()

    async def fetch():
        ready.set()
        await release.wait()
        return b"data"

    group = client.singleflight
    first = asyncio.create_task(group.do("k", fetch))
    await ready.wait()
    second = asyncio.create_task(group.do("k", fetch))
    await asyncio.sleep(0)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    release.set()
    assert await second == b"data"
    assert group.coalesced_hits == 1 and not group._inflight


@pytest.mark.asyncio
async def test_unobserved_fetch_stops_and_retry_is_fresh(client):
    ready, stopped = asyncio.Event(), asyncio.Event()

    async def fetch():
        ready.set()
        try:
            await asyncio.Event().wait()
        finally:
            stopped.set()

    group = client.singleflight
    first = asyncio.create_task(group.do("k", fetch))
    await ready.wait()
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    await asyncio.wait_for(stopped.wait(), 1)
    assert not group._inflight
    assert await group.do("k", AsyncMock(return_value=123)) == 123


@pytest.mark.asyncio
async def test_cold_metadata_single_request(client, bili):
    video = bili.video.Video.return_value

    async def get_info():
        await asyncio.sleep(0)
        return {"cid": 42}

    video.get_info = AsyncMock(side_effect=get_info)
    items = await asyncio.gather(
        *(client._raw_video_info("BV1QjkDzQEoq") for _ in range(12))
    )
    assert items == [{"cid": 42}] * 12
    assert video.get_info.await_count == 1
    assert client.store.cache_get("vinfo:BV1QjkDzQEoq") == items[0]


@pytest.mark.asyncio
async def test_batch_preserves_order_and_counts_with_duplicates(client):
    async def fake_watch_video(**kwargs):
        return {"ok": True, "video": {"bvid": kwargs["bvid"]}}, []

    client.watch_video = AsyncMock(side_effect=fake_watch_video)
    first, second = "BV1QjkDzQEoq", "BV1xx411c7mD"
    values = [
        first,
        "invalid",
        second,
        first,
        "https://www.bilibili.com/video/" + second,
    ]
    result, images = await client.batch_watch(bvids=values, count=len(values))
    assert not images
    assert [v.get("bvid") for v in result["videos"]] == [
        first,
        None,
        second,
        first,
        second,
    ]
    assert result["failed"] == 1 and result["succeeded"] == 4
    assert client.watch_video.await_count == 2


@pytest.mark.asyncio
async def test_media_limit_on_disk_hit(client):
    url = "https://i.example.org/image"
    client.store.disk_put(url, b"x" * 20)
    with pytest.raises(RuntimeError):
        await client._fetch_bytes(url, max_bytes=19)
    assert await client._fetch_bytes(url, max_bytes=20) == b"x" * 20


@pytest.mark.asyncio
async def test_stream_limit_before_buffering(client, bili):
    class Chunks:
        count = 0

        async def iter_chunked(self, _n):
            for _ in range(10):
                self.count += 1
                yield b"xyz"

    response = MagicMock(status=200, content=Chunks(), content_length=None)
    response.read = AsyncMock(return_value=b"x" * 30)
    with patch.object(bili.aiohttp, "ClientSession") as session:
        session.return_value.__aenter__.return_value = MagicMock()
        session.return_value.__aenter__.return_value.get.return_value.__aenter__.return_value = response
        with pytest.raises(RuntimeError):
            await client._fetch_bytes("https://i.example.org/image", max_bytes=5)
        response.read.assert_not_awaited()
        assert response.content.count == 2


def test_subtitle_cursor_reconstructs_long_line_with_changing_budgets(bili):
    text = "[00:03] " + "云端🚀开源" * 175
    lines = [{"line": text, "from": 3, "to": 8}]
    cursor, chunks = 0, []
    for size in (257, 300, 600, 850, 1000):
        page = bili.slice_subtitle_by_budget(lines, cursor=cursor, max_bytes=size)
        chunks.append(page["text"])
        assert page["returned_bytes"] <= size and page["cursor"] == cursor
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert "".join(chunks) == text
    assert page["total_bytes"] == len(text.encode())
    assert cursor is None


@pytest.mark.asyncio
async def test_wrong_page_never_returns_first_page_data(client):
    bv = "BV1QjkDzQEoq"
    client.store.cache_set(f"sub:{bv}:10:auto", {"body": []})
    with pytest.raises(ValueError):
        await client._load_subtitle_cached(
            bv, {"cid": 10, "pages": [{"cid": 10}]}, page=2
        )


@pytest.mark.asyncio
async def test_coalescing_keeps_comment_page_and_sort_distinct(client, bili):
    async def get_comments(**kw):
        await asyncio.sleep(0)
        return {"page": kw["page_index"]}

    bili.comment.get_comments = AsyncMock(side_effect=get_comments)
    data = await asyncio.gather(
        *(
            client._raw_comments_cached("BV1QjkDzQEoq", 17, page=page, api_sort=sort)
            for page, sort in [(1, "hot"), (2, "hot"), (1, "time"), (1, "hot")]
        )
    )
    assert [item["page"] for item in data] == [1, 2, 1, 1]
    assert bili.comment.get_comments.await_count == 3


@pytest.mark.asyncio
async def test_failed_fetch_fans_out_but_does_not_poison_future_reads(client):
    async def fail():
        await asyncio.sleep(0)
        raise ValueError("upstream reply failed")

    group = client.singleflight
    outcomes = await asyncio.gather(
        *(group.do("resource", fail) for _ in range(10)), return_exceptions=True
    )
    assert all(isinstance(item, ValueError) for item in outcomes)
    assert group.coalesced_hits == 9
    assert not group._inflight and not group._waiters
    assert (
        await group.do("resource", AsyncMock(return_value="recovered")) == "recovered"
    )


def test_multiline_cursor_roundtrip_preserves_legacy_line_indices(bili):
    source = ["第一个", "汉字" * 245, "短句", "🙋" * 125, "last"]
    lines = [{"from": i, "to": i + 1, "line": text} for i, text in enumerate(source)]
    cursor = 0
    combined = ""
    for _ in range(15):
        page = bili.slice_subtitle_by_budget(lines, cursor=cursor, max_bytes=260)
        if combined and not page["continued_line"]:
            combined += "\n"
        if cursor == 0:
            assert page["next_cursor"] == 1
        combined += page["text"]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert cursor is None
    assert combined == "\n".join(source)


@pytest.mark.asyncio
async def test_batch_keeps_image_indices_for_duplicate_items(client):
    client.watch_video = AsyncMock(return_value=({"ok": True}, [b"frame"]))
    bv = "BV1QjkDzQEoq"
    result, images = await client.batch_watch(bvids=[bv, bv], include_frames=True)
    assert images == [b"frame", b"frame"]
    assert [row["image_indices"] for row in result["images_index"]] == [[0], [1]]
    assert client.watch_video.await_count == 1
