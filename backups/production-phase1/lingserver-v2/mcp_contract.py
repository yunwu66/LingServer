"""Shared MCP tool annotations and unified admin authorization hook for LingServer v2."""
import json

from mcp.server.fastmcp import FastMCP
from mcp.types import TextContent, ToolAnnotations

from auth_guard import require_admin
from oauth import RESOURCE


READ_ONLY = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)
CREATE_ONLY = ToolAnnotations(readOnlyHint=False, destructiveHint=False, idempotentHint=False, openWorldHint=False)
MODIFY = ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=False, openWorldHint=False)


class LingMCP(FastMCP):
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
