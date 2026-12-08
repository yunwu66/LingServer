# LingServer v2 development baseline

This directory contains copies of the files deployed on ai1. The code uses Python, FastMCP and MCP Python SDK 1.29.0. OAuth roles: L0 (`ling:observe`), L1 (`ling:dev`), L2 (`ling:ops`, controlled status and redacted log reading), and L3 (`ling:admin`, per-operation owner-approved management actions via `python ops.py approve <request_id>`). See `ROLLBACK.md` for pre-deploy checks and rollback steps.

Caddy listens on 127.0.0.1:8765 behind the Altare HTTPS tunnel. /v2/mcp, /v2/healthz and the protected-resource OAuth metadata go to 127.0.0.1:18770. The authorization-server metadata, /register, /authorize, /token, /revoke and /pair/* go to 127.0.0.1:18773. Supervisor manages ling-mcp, ling-oauth, ling-caddy and ling-tunnel.

Run python smoke.py from this directory in a test environment with requirements.txt installed. This workspace is for review and patches. Deployment happens separately through the Altare management console after owner approval.
