# LingServer

A modular, self-hosted toolkit for connecting AI assistants to local services using the Model Context Protocol (MCP).

LingServer 是一套面向自托管 AI 助手的模块化 MCP 服务与网关开发项目。

> **Development preview / 开发预览版。** This is a sanitized development snapshot, not a production server backup or an audited release. No live service credentials are required to inspect the source. Do not deploy the bundled example configuration without reviewing it.

## Components / 模块

| Component | Purpose |
| --- | --- |
| LingHub | Module discovery, scoped OAuth delegation, session management, batch operations and explicit agent collaboration |
| LingServer v2 | Development workspaces, jobs, service operations, auditing and permission-controlled command execution |
| LingBili | Bilibili content discovery and media tools; account access requires your own authorization |
| LingDesktop | Desktop and browser automation with control ownership and a VNC viewer integration |
| LingTranslate | Independent HTTP translation service with configurable provider adapters |

MCP clients connect to the gateway; LingHub delegates narrowly scoped access to individual services. The translation service is separate. See [services/README.md](services/README.md) for the development architecture and test commands.

## Development / 开发

Use an isolated Linux development environment, a non-root user, Python 3.12, and an appropriate Linux sandbox. Create a virtual environment, then:

```bash
python3 -m venv .venv
source .venv/bin/activate
cd services
python -m pip install -r requirements-test.txt
export LING_OAUTH_APP_DIR="$PWD/lingserver-v2"
python -m pytest -q tests
```

These are the source tree's intended development commands, not a claim that the sanitized snapshot has passed them. System dependencies and desktop components may require additional setup. The example configuration uses `ling.example.org`, a reserved example hostname; replace it consistently with your own deployment hostname, and review service paths, permissions and ports. Never reuse production OAuth state or credentials.

The prebuilt noVNC bundle is intentionally not distributed because its precise upstream version, build inputs and redistribution notices have not been verified. The desktop viewer requires a separately obtained, properly licensed compatible bundle at `services/lingdesktop/novnc_rfb.bundle.mjs`. Desktop viewer functionality is incomplete without it.

## Lightweight regression checks / 基础回归

The L2/L3 authorization, audit and log-redaction tests use only Python's standard library. Run from the repository root:

```bash
python -m unittest discover -s tests -v
```

The same suite runs in GitHub Actions. See [CHANGELOG.md](CHANGELOG.md) for maintenance history and [CONTRIBUTING.md](CONTRIBUTING.md) for contribution guidelines. This lightweight suite does not replace full service integration tests.

## Security / 安全

- Keep OAuth tokens, provider API keys, cookies, databases, browser profiles, tunnel credentials and runtime logs outside version control.
- Restrict privileged tools, use least-privilege roles and test resource isolation before exposing a gateway.
- Treat tool outputs and collaboration messages as untrusted input.
- Do not use the example configurations as-is in production.

See [SECURITY.md](SECURITY.md). The development snapshot is not a security certification.

## Status and license / 状态与许可

This project is under development. The snapshot does not include production backup directories or private release records. No public adoption, production readiness, or performance guarantee is claimed.

Original project contributions in this snapshot are offered under the [MIT License](LICENSE). Third-party components and dependencies retain their own licenses. See [THIRD_PARTY.md](THIRD_PARTY.md).

Contributions and reproducible bug reports are welcome. Please omit secrets and production details from reports.
