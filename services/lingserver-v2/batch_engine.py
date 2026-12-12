"""Cloud implementation of LingHub's process-local batch and template contracts."""

from __future__ import annotations

import asyncio
import math
import re
import secrets
import time
from collections import Counter
from copy import deepcopy
from dataclasses import dataclass, field
from graphlib import CycleError, TopologicalSorter
from typing import Any

from mcp_compat import compact_json

DEFAULT_MAX_BYTES = 32000
DEFAULT_WAIT_SEC = 20
MAX_DATA = 1 << 20
MAX_PAGE = 2 * MAX_DATA
_STEP_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_TEMPLATE = re.compile(r"\$\{(steps\.[^{}]+)\}")
_PATH = re.compile(r"steps\.[A-Za-z0-9_-]{1,64}(?:\.[A-Za-z0-9_-]+){1,32}")
_MISSING = object()


class BatchValidationError(ValueError):
    pass


def _size(value):
    return len(compact_json(value).encode())


def _lookup(path, ctx):
    if not isinstance(path, str) or not _PATH.fullmatch(path):
        raise BatchValidationError("Invalid step reference")
    value = ctx
    for key in path.split("."):
        if isinstance(value, dict):
            value = value.get(key, _MISSING)
        elif (
            isinstance(value, list)
            and key.isdigit()
            and len(key) <= 8
            and int(key) < len(value)
        ):
            value = value[int(key)]
        else:
            return _MISSING
    return value


def resolve_templates(value, ctx):
    """JSON path substitution only. No expression execution or recursive expansion."""
    remaining = MAX_DATA

    def read(match):
        nonlocal remaining
        item = _lookup(match[1], ctx)
        if item is _MISSING:
            raise BatchValidationError("Missing template reference")
        remaining -= _size(item)
        if remaining < 0:
            raise BatchValidationError("Resolved arguments exceed limit")
        return deepcopy(item)

    def replace(match):
        item = read(match)
        return item if isinstance(item, str) else compact_json(item)

    def walk(obj):
        if isinstance(obj, dict):
            return {k: walk(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [walk(v) for v in obj]
        if isinstance(obj, str):
            match = _TEMPLATE.fullmatch(obj)
            return read(match) if match else _TEMPLATE.sub(replace, obj)
        return obj

    return walk(value)


def _guard(condition):
    if isinstance(condition, str):
        condition = {"ref": condition, "truthy": True}
    if not isinstance(condition, dict) or "ref" not in condition or len(condition) != 2:
        raise BatchValidationError(
            "Expected a step reference and one condition operator"
        )
    op = next(key for key in condition if key != "ref")
    if op not in {"exists", "truthy", "eq", "ne", "in", "contains", "gt", "lt"}:
        raise BatchValidationError("Unknown condition operator")
    if op in ("truthy", "exists") and not isinstance(condition[op], bool):
        raise BatchValidationError("Boolean operand required")
    return condition["ref"], op, condition[op]


def evaluate_condition(condition, ctx):
    if condition is None:
        return True, ""
    path, op, rhs = _guard(condition)
    value = _lookup(path, ctx)
    if value is _MISSING and op != "exists":
        return False, "missing_reference"
    try:
        passed = {
            "exists": lambda: (value is not _MISSING) == rhs,
            "truthy": lambda: bool(value) == rhs,
            "eq": lambda: value == rhs,
            "ne": lambda: value != rhs,
            "in": lambda: value in rhs,
            "contains": lambda: rhs in value,
            "gt": lambda: value > rhs,
            "lt": lambda: value < rhs,
        }[op]()
    except TypeError as exc:
        raise BatchValidationError("Incompatible condition operands") from exc
    return passed, "" if passed else "condition_false"


@dataclass
class BatchStepSpec:
    id: str
    op: str
    args: dict
    depends_on: tuple[str, ...]
    when: Any = None
    delay_sec: float = 0
    timeout_sec: float | None = None
    on_error: str | None = None
    concurrency_group: str = ""
    prerequisites: tuple[str, ...] = ()


def _number(value, minimum, maximum):
    if (
        type(value) not in (int, float)
        or not minimum <= value <= maximum
        or not math.isfinite(value)
    ):
        raise BatchValidationError(f"Expected a number from {minimum} to {maximum}")
    return value


def _references(obj, depth=0):
    if depth > 32:
        raise BatchValidationError("Step arguments exceed maximum depth")
    if isinstance(obj, (dict, list)):
        for child in obj.values() if isinstance(obj, dict) else obj:
            yield from _references(child, depth + 1)
    elif isinstance(obj, str):
        for match in _TEMPLATE.finditer(obj):
            yield match[1]


def parse_and_validate_steps(raw_steps, *, blocked_ops=(), default_sequential=False):
    if not isinstance(raw_steps, list) or not 1 <= len(raw_steps) <= 30:
        raise BatchValidationError("Expected 1-30 steps")
    try:
        size = _size(raw_steps)
    except (RecursionError, ValueError, TypeError) as exc:
        raise BatchValidationError("Expected a JSON batch") from exc
    if size > MAX_DATA:
        raise BatchValidationError("Batch input exceeds limit")
    specs = {}
    for i, step in enumerate(raw_steps, 1):
        if not isinstance(step, dict):
            raise BatchValidationError("Expected a step object")
        sid = step.get("id", f"s{i}")
        op = step.get("tool")
        if not isinstance(sid, str) or not _STEP_ID.fullmatch(sid) or sid in specs:
            raise BatchValidationError("Invalid or duplicate step id")
        if not isinstance(op, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", op):
            raise BatchValidationError("Invalid tool name")
        if op in blocked_ops:
            raise BatchValidationError(f"Tool {op} blocked in batch")
        deps = step.get(
            "depends_on",
            [next(reversed(specs))] if default_sequential and specs else [],
        )
        if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
            raise BatchValidationError("depends_on must list step ids")
        args, when = step.get("args", {}), step.get("when")
        if not isinstance(args, dict):
            raise BatchValidationError("Expected a step arguments object")
        refs = list(_references(args))
        if when is not None:
            refs.append(_guard(when)[0])
        deps = list(deps)
        for ref in refs:
            _lookup(ref, {})
            deps.append(ref.split(".")[1])
        policy = step.get("on_error")
        if policy not in (None, "stop", "continue"):
            raise BatchValidationError("Invalid on_error")
        specs[sid] = BatchStepSpec(
            sid,
            op,
            args,
            tuple(dict.fromkeys(deps)),
            when,
            _number(step.get("delay_sec", 0), 0, 30),
            _number(step["timeout_sec"], 1, 120) if "timeout_sec" in step else None,
            policy,
            prerequisites=tuple(step.get("depends_on", ())),
        )
    graph = {spec.id: spec.depends_on for spec in specs.values()}
    if any(d not in specs for deps in graph.values() for d in deps):
        raise BatchValidationError("Unknown dependency")
    try:
        TopologicalSorter(graph).prepare()
    except CycleError as exc:
        raise BatchValidationError("Cyclic dependencies") from exc
    return list(specs.values())


@dataclass
class _Job:
    client_id: str
    rows: list[dict]
    job_id: str = field(default_factory=lambda: "batch-" + secrets.token_hex(12))
    status: str = "queued"
    error: str = ""
    started: float = field(default_factory=time.monotonic)
    ended: float = 0
    task: asyncio.Task | None = None
    size: int = 0

    def finish(self, status):
        self.ended = time.monotonic()
        self.status = status
        for row in self.rows:
            if row["status"] in ("pending", "running"):
                row["status"] = (
                    status if status in ("timeout", "cancelled") else "skipped"
                )
        self.task = None


def format_job_payload(
    job, *, max_bytes=DEFAULT_MAX_BYTES, cursor=0, limit=30, include_results=True
):
    counts = Counter(row["status"] for row in job.rows)
    data = {
        "ok": job.status in {"running", "queued", "done"},
        "job_id": job.job_id,
        "status": job.status,
        "counts": {
            "total": len(job.rows),
            **{
                key: counts[key]
                for key in (
                    "ok",
                    "error",
                    "skipped",
                    "running",
                    "pending",
                    "cancelled",
                    "timeout",
                )
            },
        },
        "duration_ms": round(((job.ended or time.monotonic()) - job.started) * 1000, 2),
    }
    if job.error:
        data["error"] = job.error
    if include_results:
        budget = min(MAX_PAGE, max(1024, max_bytes))
        rows = []
        cursor = max(cursor, 0)
        remaining = budget - _size(data) - 100
        for row in job.rows[cursor : cursor + max(1, limit)]:
            size = _size(row) + 1
            if size > remaining:
                if not rows:
                    data["required_max_bytes"] = min(MAX_PAGE, size + _size(data) + 100)
                break
            rows.append(deepcopy(row))
            remaining -= size
        data["steps"] = rows
        data["truncated"] = cursor + len(rows) < len(job.rows)
        if data["truncated"]:
            data["next_cursor"] = cursor + len(rows)
    return data


class BatchJobManager:
    """Bound admission before creating tasks. All mutable state belongs to one event loop."""

    def __init__(self, max_active=8, max_per_client=4, max_jobs=64, ttl_sec=600):
        self.jobs = {}
        self.max_active, self.max_per_client = max_active, max_per_client
        self.max_jobs, self.ttl_sec = max_jobs, ttl_sec
        self.groups = {}
        self.group_limits = {}
        self.closed = False

    def _prune(self):
        cutoff = time.monotonic() - self.ttl_sec
        for key, job in list(self.jobs.items()):
            if job.ended and job.ended <= cutoff:
                del self.jobs[key]

    def _owned(self, client_id, job_id):
        self._prune()
        job = self.jobs.get(job_id)
        if job is None or job.client_id != client_id:
            raise KeyError(job_id)
        return job

    def list_jobs(self, client_id, *, limit=20):
        self._prune()
        return [
            format_job_payload(j, include_results=False)
            for j in reversed(self.jobs.values())
            if j.client_id == client_id
        ][: max(1, limit)]

    def get_job(self, client_id, job_id, **kwargs):
        return format_job_payload(self._owned(client_id, job_id), **kwargs)

    async def cancel_job(self, client_id, job_id):
        job = self._owned(client_id, job_id)
        if job.task:
            job.task.cancel()
            await asyncio.gather(job.task, return_exceptions=True)
            if not job.ended:
                job.finish("cancelled")  # cancelled before coroutine started
        return format_job_payload(job, include_results=False)

    async def aclose(self):
        self.closed = True
        await asyncio.gather(
            *(
                self.cancel_job(j.client_id, j.job_id)
                for j in tuple(self.jobs.values())
                if j.task
            )
        )
        self.jobs.clear()

    async def submit(
        self,
        *,
        client_id,
        specs,
        executor,
        max_concurrency=4,
        stop_on_error=True,
        step_timeout_sec=45,
        total_timeout_sec=120,
        wait_sec=DEFAULT_WAIT_SEC,
        group_concurrency=None,
    ):
        _number(max_concurrency, 1, 8)
        _number(step_timeout_sec, 1, 120)
        _number(total_timeout_sec, 2, 300)
        _number(wait_sec, 0, 300)
        self._prune()
        active = [j for j in self.jobs.values() if not j.ended]
        if (
            self.closed
            or len(active) >= min(self.max_active, self.max_jobs)
            or sum(j.client_id == client_id for j in active) >= self.max_per_client
        ):
            raise BatchValidationError("Batch capacity unavailable")
        if len(self.jobs) >= self.max_jobs:
            del self.jobs[next(k for k, v in self.jobs.items() if v.ended)]
        for name, slots in (group_concurrency or {}).items():
            _number(slots, 1, 8)
            if self.group_limits.setdefault(name, slots) != slots:
                raise BatchValidationError("Inconsistent group concurrency")
            self.groups.setdefault(name, asyncio.Semaphore(slots))
        job = _Job(
            client_id,
            [{"id": s.id, "op": s.op, "ok": False, "status": "pending"} for s in specs],
        )
        self.jobs[job.job_id] = job
        job.task = asyncio.create_task(
            self._run(
                job,
                specs,
                executor,
                max_concurrency,
                stop_on_error,
                step_timeout_sec,
                total_timeout_sec,
            )
        )
        if wait_sec:
            await asyncio.wait([job.task], timeout=wait_sec)
        return job

    async def _run(
        self, job, specs, executor, slots, stop, step_timeout, total_timeout
    ):
        ctx = {"steps": {row["id"]: row for row in job.rows}}
        running = {}
        remaining = list(specs)
        done_ids = set()
        failed = halted = False
        job.status = "running"

        async def perform(spec):
            row = ctx["steps"][spec.id]
            start = time.monotonic()

            async def invoke():
                row["status"] = "running"
                async with asyncio.timeout(spec.timeout_sec or step_timeout):
                    if spec.delay_sec:
                        await asyncio.sleep(spec.delay_sec)
                    return await executor(spec, resolve_templates(spec.args, ctx))

            try:
                passed, reason = evaluate_condition(spec.when, ctx)
                if not passed or (
                    spec.when is None
                    and any(not ctx["steps"][x]["ok"] for x in spec.prerequisites)
                ):
                    row.update(
                        status="skipped", skipped_reason=reason or "dependency_failed"
                    )
                    return False
                group = self.groups.get(spec.concurrency_group)
                if group:
                    async with group:
                        ok, result, error = await invoke()
                else:
                    ok, result, error = await invoke()
                size = _size(result)
                if job.size + size > MAX_DATA:
                    row.update(status="error", error="result_limit_exceeded")
                else:
                    job.size += size
                    row.update(ok=ok, status="ok" if ok else "error", result=result)
                    if error:
                        row["error"] = str(error)[:256]
            except TimeoutError:
                row.update(status="timeout", error="step_timeout")
            except BatchValidationError as exc:
                row.update(status="error", error=str(exc)[:256])
            except Exception as exc:  # noqa: BLE001 - isolate plugin failures, omit raw details
                row.update(status="error", error=type(exc).__name__)
            finally:
                row["duration_ms"] = round((time.monotonic() - start) * 1000, 2)
            return not row["ok"]

        try:
            async with asyncio.timeout(total_timeout):
                while running or (remaining and not halted):
                    # Keep queued GUI work outside task slots. A failed GUI step
                    # must be observed before the next interaction is scheduled.
                    occupied = Counter(s.concurrency_group for s in running.values())
                    for spec in list(remaining):
                        if halted or len(running) >= slots:
                            break
                        group = spec.concurrency_group
                        if occupied[group] >= self.group_limits.get(group, slots):
                            continue
                        if done_ids.issuperset(spec.depends_on):
                            occupied[group] += 1
                            remaining.remove(spec)
                            running[asyncio.create_task(perform(spec))] = spec
                    if not running:
                        raise BatchValidationError("Unresolvable steps")
                    finished, _ = await asyncio.wait(
                        running, return_when=asyncio.FIRST_COMPLETED
                    )
                    for task in finished:
                        spec = running.pop(task)
                        done_ids.add(spec.id)
                        if task.result():
                            failed = True
                            halted |= spec.on_error == "stop" or (
                                spec.on_error is None and stop
                            )
            if failed:
                status = (
                    "partial_failed" if any(r["ok"] for r in job.rows) else "failed"
                )
            else:
                status = "done"
        except TimeoutError:
            status = "timeout"
        except asyncio.CancelledError:
            status = "cancelled"
        except Exception as exc:  # noqa: BLE001 - retain terminal status for asynchronous callers
            status, job.error = "failed", type(exc).__name__
        finally:
            for task in running:
                task.cancel()
            try:
                await asyncio.gather(*running, return_exceptions=True)
            finally:
                job.finish(status)
