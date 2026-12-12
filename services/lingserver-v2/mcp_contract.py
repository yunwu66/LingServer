"""Shared MCP tool annotations and unified admin authorization hook for LingServer v2."""
import inspect
import json
from functools import partial, wraps

import anyio

from mcp.server.fastmcp import FastMCP
from mcp.types import TextContent, ToolAnnotations

from auth_guard import require_admin
from oauth import RESOURCE


READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
CREATE_ONLY = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
MODIFY = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)


class LingMCP(FastMCP):
    def __init__(self, *args, **kwargs):
        # Keep slow writes (e.g. deploy) serialized. Independent reads must
        # still be able to serve status queries during a long operation.
        self._read_slots = anyio.CapacityLimiter(8)
        self._write_slot = anyio.CapacityLimiter(1)
        super().__init__(*args, **kwargs)

    def add_tool(self, fn, *args, **kwargs):
        if inspect.iscoroutinefunction(fn):
            return super().add_tool(fn, *args, **kwargs)

        annotations = kwargs.get("annotations")
        limiter = self._read_slots if annotations and annotations.readOnlyHint else self._write_slot

        @wraps(fn)
        async def dispatched(*pos, **kw):
            # Preserve the MCP request context, including its verified principal.
            return await anyio.to_thread.run_sync(partial(fn, *pos, **kw), limiter=limiter)

        return super().add_tool(dispatched, *args, **kwargs)

    async def call_tool(self, name, arguments):
        result = await super().call_tool(name, arguments)
        if not isinstance(result, tuple):
            return result
        blocks, structured = result
        if isinstance(structured, dict) and isinstance(structured.get("result"), list) and all(
            isinstance(block, TextContent) for block in blocks
        ):
            return [TextContent(type="text", text=json.dumps(structured["result"], ensure_ascii=False))], structured
        return result


def require(*_ignored) -> str:
    """Unified admin authorization check (L0-L3 tiering removed)."""
    return require_admin(RESOURCE)
