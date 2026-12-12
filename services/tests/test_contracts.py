"""Tests for the reconstructed cloud contracts. No network or GUI operations."""

import asyncio
import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from mcp import types as mt

with (
    patch.dict(sys.modules),
    patch.object(
        sys,
        "path",
        [str(Path(__file__).resolve().parents[1] / "lingserver-v2"), *sys.path],
    ),
):
    from batch_engine import (
        BatchJobManager,
        BatchValidationError,
        evaluate_condition,
        format_job_payload,
        parse_and_validate_steps,
        resolve_templates,
    )
    from mcp_compat import (
        compact_json,
        make_error_result,
        make_tool_result,
        normalize_call_result,
        sanitize_tool_schema,
    )


def test_clients_do_not_mutate_shared_metadata():
    tool = mt.Tool(
        name="read", inputSchema={"type": "object"}, outputSchema={"type": "object"}
    )
    assert sanitize_tool_schema(tool, client_family="chatgpt").outputSchema is None
    assert (
        sanitize_tool_schema(tool, client_family="claude").outputSchema
        == tool.outputSchema
        == {"type": "object"}
    )
    original = make_tool_result({"content": "雪"}, images=[(b"test", "image/jpeg")])
    normalized = normalize_call_result(original, wrap_top_level_content=True)
    assert (
        json.loads(normalized.content[0].text)
        == normalized.structuredContent
        == {"result": {"content": "雪"}}
    )
    assert normalized.content[1] == original.content[1]
    assert original.structuredContent == {"content": "雪"}
    assert normalize_call_result(normalized, wrap_top_level_content=True) == normalized
    assert (
        make_error_result("missing", "message", extra={"ok": True}).structuredContent[
            "ok"
        ]
        is False
    )


def test_legacy_text_only_results():
    for text, expected in [
        ('{"ok":false}', {"ok": False}),
        ("hello", {"result": "hello"}),
        ("[1]", {"result": [1]}),
    ]:
        obj = mt.CallToolResult(content=[mt.TextContent(type="text", text=text)])
        assert normalize_call_result(obj).structuredContent == expected


@pytest.mark.parametrize(
    "raw",
    [
        [],
        [{"tool": "x"}] * 31,
        [{"id": "q", "tool": "x"}, {"id": "q", "tool": "x"}],
        [{"tool": "x", "depends_on": ["s1"]}],
        [
            {"tool": "x", "args": {"ref": "${steps.s2.result}"}},
            {"tool": "y", "when": "steps.s1.ok"},
        ],
        [{"tool": "x", "depends_on": ["z"]}],
        [{"tool": "x", "when": {"ref": "steps.s1.ok", "foo": True}}],
        [{"tool": "x", "delay_sec": float("nan")}],
        [{"tool": "x", "timeout_sec": 0}],
        [{"tool": "x", "args": []}],
        [{"tool": "svc_deploy"}],
    ],
)
def test_reject_before_scheduling(raw):
    with pytest.raises(BatchValidationError):
        parse_and_validate_steps(raw, blocked_ops={"svc_deploy"})


def test_typed_templates_without_eval():
    ctx = {"steps": {"a": {"result": {"items": [1, 2, None], "q": "${steps.a.ok}"}}}}
    assert resolve_templates(
        ["${steps.a.result.items.1}", "q=${steps.a.result.q}"], ctx
    ) == [2, "q=${steps.a.ok}"]
    assert evaluate_condition({"ref": "steps.a.result.items.2", "exists": True}, ctx)[0]
    assert evaluate_condition({"ref": "steps.a.result.none", "exists": False}, ctx)[0]
    assert evaluate_condition({"ref": "steps.a.result.items", "contains": 2}, ctx)[0]
    with pytest.raises(BatchValidationError):
        resolve_templates("${steps.a.result.items.append}", ctx)


@pytest.mark.asyncio
async def test_result_scope_pagination_and_retention():
    manager = BatchJobManager(max_jobs=1)

    async def echo(spec, args):
        return True, {"value": "你" * 900}, ""

    specs = parse_and_validate_steps([{"tool": "x"}] * 3)
    job = await manager.submit(client_id="one", specs=specs, executor=echo)
    payload = format_job_payload(job, max_bytes=1500)
    assert payload["truncated"] and payload["next_cursor"] == 0
    assert len(compact_json(payload).encode()) <= 1500
    page = manager.get_job("one", job.job_id, max_bytes=payload["required_max_bytes"])
    assert (
        page["steps"][0]["result"]["value"] == "你" * 900 and page["next_cursor"] == 1
    )
    assert not manager.list_jobs("two")
    with pytest.raises(KeyError):
        await manager.cancel_job("two", job.job_id)
    await manager.submit(client_id="one", specs=specs, executor=echo)
    with pytest.raises(KeyError):
        manager.get_job("one", job.job_id)


@pytest.mark.asyncio
async def test_partial_failures_and_recovery():
    manager = BatchJobManager()

    async def run(spec, args):
        if spec.id == "a":
            raise OSError("sensitive details")
        return True, args, ""

    specs = parse_and_validate_steps(
        [
            {"tool": "x", "id": "a", "on_error": "continue"},
            {"tool": "y", "depends_on": ["a"]},
            {
                "tool": "z",
                "when": {"ref": "steps.a.ok", "eq": False},
                "args": {"type": "${steps.a.error}"},
            },
        ]
    )
    job = await manager.submit(client_id="one", specs=specs, executor=run)
    assert job.status == "partial_failed"
    assert [r["status"] for r in job.rows] == ["error", "skipped", "ok"]
    assert job.rows[-1]["result"] == {"type": "OSError"}
    assert "sensitive" not in compact_json(format_job_payload(job))


@pytest.mark.asyncio
async def test_cancellation_and_capacity():
    manager = BatchJobManager(max_active=2, max_per_client=1)
    starts = []
    gate = asyncio.Event()

    async def run(spec, args):
        starts.append(spec.id)
        gate.set()
        await asyncio.Event().wait()

    async def launch(owner):
        specs = parse_and_validate_steps([{"tool": "desktop"}])
        specs[0].concurrency_group = "gui"
        return await manager.submit(
            client_id=owner,
            specs=specs,
            executor=run,
            wait_sec=0,
            group_concurrency={"gui": 1},
        )

    first = await launch("a")
    await asyncio.wait_for(gate.wait(), 1)
    with pytest.raises(BatchValidationError):
        await launch("a")
    other = await launch("b")
    await asyncio.sleep(0.02)
    assert starts == ["s1"]
    gate.clear()
    assert (await manager.cancel_job("a", first.job_id))["status"] == "cancelled"
    await asyncio.wait_for(gate.wait(), 1)
    assert starts == ["s1", "s1"]
    assert other.status == "running"
    await manager.aclose()
    assert other.status == "cancelled" and not manager.jobs


@pytest.mark.asyncio
async def test_pre_start_cancel_and_timeout():
    manager = BatchJobManager()

    async def run(spec, args):
        await asyncio.Event().wait()

    specs = parse_and_validate_steps([{"tool": "x", "timeout_sec": 1}, {"tool": "y"}])
    queued = await manager.submit(client_id="a", specs=specs, executor=run, wait_sec=0)
    assert (await manager.cancel_job("a", queued.job_id))["counts"]["cancelled"] == 2
    job = await manager.submit(
        client_id="a", specs=specs, executor=run, max_concurrency=1
    )
    assert job.status == "failed"
    assert [r["status"] for r in job.rows] == ["timeout", "skipped"]


@pytest.mark.asyncio
async def test_serial_group_stops_before_next_action():
    manager = BatchJobManager()
    calls = []

    async def run(spec, args):
        calls.append(spec.id)
        return False, {}, "failure"

    specs = parse_and_validate_steps([{"tool": "desktop"}] * 3)
    for spec in specs:
        spec.concurrency_group = "gui"
    job = await manager.submit(
        client_id="one", specs=specs, executor=run, group_concurrency={"gui": 1}
    )
    assert calls == ["s1"]
    assert [r["status"] for r in job.rows] == ["error", "skipped", "skipped"]


@pytest.mark.asyncio
async def test_sequential_continues_without_hard_dependency():
    manager = BatchJobManager()

    async def run(spec, args):
        return spec.id != "s1", {}, ""

    specs = parse_and_validate_steps(
        [{"tool": "x", "on_error": "continue"}, {"tool": "y"}], default_sequential=True
    )
    job = await manager.submit(client_id="a", specs=specs, executor=run)
    assert [r["status"] for r in job.rows] == ["error", "ok"]
