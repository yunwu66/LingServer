"""Composite tools backed by the same stores, ownership checks and queue as single calls."""

from __future__ import annotations

from mcp_compat import compact_json
from mcp_contract import MODIFY, READ_ONLY, require
from workspace import checked_path, transaction

MAX_ITEMS = 64
MAX_RESPONSE_BYTES = 1024 * 1024


def _target(scope: str, service: str):
    if scope not in {"workspace", "service"} or bool(service) != (scope == "service"):
        raise ValueError(
            "Specify scope=workspace without service or scope=service with a service name."
        )


def _required(edit, field):
    value = edit.get(field)
    if not isinstance(value, str):
        raise TypeError(f"{field} must be a string.")
    return value


def _apply(actor, workspace, services, service, edit):
    action = _required(edit, "action")
    path = _required(edit, "path")
    if action == "create":
        content = _required(edit, "content")
        if service:
            return services.create_file(actor, service, path, content)
        return workspace.create(actor, path, content)

    key = "expected_version" if service else "expected_revision"
    version = edit.get(key)
    if type(version) is not int or version < 0:
        raise ValueError(f"{key} must be a nonnegative integer.")
    if action == "write":
        content = _required(edit, "content")
        if service:
            return services.write_file(actor, service, path, content, version)
        return workspace.write(actor, path, content, version)
    if action == "patch":
        if service:
            return services.patch_file(
                actor,
                service,
                path,
                _required(edit, "old_text"),
                _required(edit, "new_text"),
                version,
            )
        return workspace.replace(
            actor,
            path,
            _required(edit, "original"),
            _required(edit, "replacement"),
            version,
        )
    if action == "move" and not service:
        return workspace.move(actor, path, _required(edit, "destination"), version)
    if action == "revert" and service:
        return services.revert_file(actor, service, path, version)
    raise ValueError(
        "Invalid edit. Use create/write/patch, workspace move or service revert."
    )


def register_cloud_tools(mcp, workspace, control, operations, queue, services):
    @mcp.tool(annotations=READ_ONLY)
    def v2_status(
        sections: list[str] | None = None,
        include_processes: bool = False,
        include_profiles: bool = False,
        include_services: bool = False,
    ) -> dict[str, object]:
        """Read health, executor, service_status and shell_policy or select optional sections."""
        actor = require()
        readers = {
            "health": lambda: {"ok": True, "workspace": "development"},
            "executor": control.status,
            "service_status": queue.service_status,
            "shell_policy": queue.policy,
            "processes": lambda: queue.process_list(actor),
            "profiles": queue.package_profiles,
            "services": lambda: services.list_services(actor)["services"],
        }
        names = dict.fromkeys(
            sections or ["health", "executor", "service_status", "shell_policy"]
        )
        optional = {
            "processes": include_processes,
            "profiles": include_profiles,
            "services": include_services,
        }
        names.update({name: None for name, enabled in optional.items() if enabled})
        if names.keys() - readers.keys():
            raise ValueError(f"Unknown section. Choose from {', '.join(readers)}.")
        return {"ok": True, **{name: readers[name]() for name in names}}

    @mcp.tool(annotations=READ_ONLY)
    def v2_files_read(
        paths: list[str] | None = None,
        scope: str = "workspace",
        service: str = "",
        source: str = "draft",
        directory: str = "",
        max_bytes: int = 131072,
    ) -> dict[str, object]:
        """List a directory or read up to 64 exact paths. max_bytes bounds the UTF-8 JSON files array."""
        actor = require()
        _target(scope, service)
        if source not in {"live", "draft"}:
            raise ValueError("Unknown source.")
        if not 256 <= max_bytes <= MAX_RESPONSE_BYTES:
            raise ValueError("max_bytes must be between 256 and 1048576.")
        if paths and len(paths) > MAX_ITEMS:
            raise ValueError("Read up to 64 paths at once.")
        listing = not paths
        if listing:
            entries = (
                services.list_files(actor, service, prefix=directory)["files"]
                if service
                else workspace.list(directory)
            )
        else:
            entries = paths
        files = []
        used = 2
        for item in entries:
            if listing:
                row = item
            else:
                try:
                    path = checked_path(item)
                    record = (
                        services.read_file(actor, service, path, source)
                        if service
                        else workspace.read(path)
                    )
                    row = {"ok": True, **record}
                except ValueError as exc:
                    row = {"ok": False, "path": item, "error": str(exc)}
            size = len(compact_json(row).encode()) + int(bool(files))
            if used + size > max_bytes:
                break
            files.append(row)
            used += size
        failures = sum(f.get("ok") is False for f in files)
        return {
            "ok": not failures,
            "scope": scope,
            "service": service,
            "count": len(files),
            "ok_count": len(files) - failures,
            "fail_count": failures,
            "used_bytes": used,
            "truncated": len(files) < len(entries),
            "files": files,
        }

    @mcp.tool(annotations=MODIFY)
    def v2_files_edit(
        edits: list[dict],
        scope: str = "workspace",
        service: str = "",
        stop_on_error: bool = True,
    ) -> dict[str, object]:
        """Sequential edits. Earlier successes persist. Use expected_revision or service expected_version."""
        actor = require()
        _target(scope, service)
        if not 1 <= len(edits) <= MAX_ITEMS:
            raise ValueError("Supply 1 to 64 edits.")
        rows = []
        for i, edit in enumerate(edits):
            row = {"index": i, "action": edit.get("action"), "path": edit.get("path")}
            try:
                result = _apply(actor, workspace, services, service, edit)
                rows.append({**row, "ok": True, "result": result})
            except (ValueError, TypeError, OSError) as exc:
                rows.append(
                    {
                        **row,
                        "ok": False,
                        "error": str(exc)
                        if isinstance(exc, (TypeError, ValueError))
                        else type(exc).__name__,
                    }
                )
                if stop_on_error:
                    break
        failures = sum(not r["ok"] for r in rows)
        return {
            "ok": not failures,
            "scope": scope,
            "service": service,
            "total": len(edits),
            "completed": len(rows),
            "ok_count": len(rows) - failures,
            "fail_count": failures,
            "aborted": len(rows) < len(edits),
            "results": rows,
        }

    @mcp.tool(annotations=MODIFY)
    def v2_dev_flow(
        read_paths: list[str] | None = None,
        edits: list[dict] | None = None,
        scope: str = "workspace",
        service: str = "",
        directory: str = "",
        max_bytes: int = 131072,
        stop_on_error: bool = True,
        verify: bool = True,
        admit: bool = False,
        run_smoke: bool = True,
    ) -> dict[str, object]:
        """Read, edit and verify a project or draft. Failed edits skip admission. Never deploys."""
        actor = require()
        _target(scope, service)
        if directory:
            checked_path(directory)
        result = {"ok": True, "scope": scope, "service": service}
        if read_paths:
            read = v2_files_read(read_paths, scope, service, max_bytes=max_bytes)
            result["read"] = read
            if not read["ok"] or read["truncated"]:
                return {**result, "ok": False, "error": "incomplete_read"}
        if edits:
            written = v2_files_edit(edits, scope, service, stop_on_error)
            result["edit"] = written
            if not written["ok"]:
                return {**result, "ok": False, "error": "edit_failed"}
        if verify:
            check = (
                services.test_service(
                    actor, service, target="draft", run_smoke=run_smoke
                )
                if service
                else operations.project_check(directory, actor=actor, admit=admit)
            )
            result.update(verify=check, ok=check["ok"])
        return result

    @mcp.tool(annotations=MODIFY)
    def v2_task(
        action: str = "list",
        kind: str = "all",
        job_id: int = 0,
        offset: int = 0,
        path: str = "",
    ) -> dict[str, object]:
        """Own jobs only. list/status/cancel for shell and control, output/artifact for shell."""
        actor = require()
        if action == "list" and kind in {"all", "shell", "control"}:
            result = {"ok": True}
            if kind != "control":
                result["shell"] = queue.process_list(actor)
            if kind != "shell":
                with transaction(control.database) as db:
                    result["control"] = [
                        dict(r)
                        for r in db.execute(
                            "SELECT id, operation, state, created FROM control_jobs WHERE actor = ? ORDER BY id DESC LIMIT 64",
                            (actor,),
                        )
                    ]
            return result
        if job_id < 1 or kind not in {"shell", "control"}:
            raise ValueError("Specify kind shell or control and a positive job_id.")
        if action == "status":
            return (queue.status if kind == "shell" else control.job)(actor, job_id)
        if action == "cancel":
            return (queue.cancel if kind == "shell" else control.cancel)(actor, job_id)
        if kind == "shell" and action == "artifact":
            return queue.artifact(actor, job_id, path, offset)
        if kind == "shell" and action == "output":
            return queue.output(actor, job_id, offset)
        raise ValueError("Unsupported action for this task kind.")
