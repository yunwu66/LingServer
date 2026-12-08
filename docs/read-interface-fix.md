# Workspace read compatibility fix (2026-12-08)

Observed: direct workspace_read returns an empty object for existing files; a nonexistent file produces File not found. Workspace source export and SHA-256 verification via the isolated project runner succeeded. This suggests a successful-response serialization or connector decoding issue, but the live MCP response has not been inspected and the exact cause is unconfirmed.

Staged development workspace server.py revision 5 (baseline revision 3): import json and add the read-only workspace_read_text tool alongside the unchanged workspace_read tool. Require the existing OBSERVE scope and return `{"text": json.dumps(workspace.read(path), ensure_ascii=False)}`. The inner JSON preserves path, revision and content. The old API remains available to existing clients.

Isolated regression job 37 passed six tests: Unicode, empty file, revision, missing file, traversal rejection and mocked permission rejection. Python syntax check passed. These tests exercised the actual staged adapter function with the baseline SQLite workspace and a mocked authorization check, not MCP transport or live OAuth.

Production deployment and connector schema refresh are pending. The available MCP tools cannot replace the running MCP service; do not deploy the older baseline server.py over the live server, because the current live service exposes additional tools. Apply the small adapter change to the actual deployed source via authorized maintenance, confirm the raw tools/call response and refresh connector tools. Test both read routes end to end. Preserve current authorization and path checks. GitHub main source backup remains the previously verified baseline.
