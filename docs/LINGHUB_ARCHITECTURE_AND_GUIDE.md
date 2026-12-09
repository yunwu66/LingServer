# LingHub 统一模块化 MCP 聚合网关架构与扩展指南

## 1. 背景与设计目标

Google Gemini 自定义 MCP 连接器在底层 Google Account Linking 中按**完整主机名**计算 `gal_service_id`（`user_bound_custom-mcp-<hash>`），同一主机名下的多个独立 MCP 端点（即便使用不同 RFC 8414 Issuer 路径）会被合并到同一授权槽位，导致后绑定覆盖先绑定。

**LingHub** 在不购买域名、不增加多余隧道、不改动且不重启现有业务 MCP（`LingServer` / `LingBili` / `LingDesktop`）及 ChatGPT 授权的前提下，提供统一的、配置化、模块化的 MCP 聚合网关：

- **MCP 入口**：`https://t-eqf4pcxs.go.altare.global/hub/mcp`（健康检查 `/hub/healthz`）
- **独立 OAuth 2.1 Issuer**：`https://t-eqf4pcxs.go.altare.global/oauth/hub`（RFC 8414 + RFC 9728）
- **独立服务进程**：Supervisor 托管 `[program:ling-hub]`，监听 `127.0.0.1:18778`，常驻内存约 `68 MB`（`RSS 70044 KB`）
- **零侵入兼容**：ChatGPT 继续直连原有 `/v2/mcp`、`/bili/mcp`、`/desktop/mcp` 与根 Issuer，三个底层业务服务零修改、零重启

---

## 2. 架构与安全模型

```mermaid
flowchart LR
    G["Gemini Web (单次绑定 LingHub)"] -->|Bearer Hub Token| C["Caddy :8765"]
    CG["ChatGPT (保留原有 3 个独立连接器)"] -->|Legacy Tokens| C
    C -->|/oauth/hub/* & /.well-known/*| O["ling-oauth :18773"]
    C -->|/hub/mcp (SSE flush -1)| H["ling-hub :18778"]
    C -->|/v2/mcp, /bili/mcp, /desktop/mcp| U["独立上游 MCP"]
    H -->|"POST 127.0.0.1:18773/internal/delegate (仅环回)"| O
    H -->|"<=45s 单资源最小权限委托 Token"| S["ling-mcp :18770 (60 tools)"]
    H -->|"<=45s 单资源最小权限委托 Token"| B["ling-bili :18776 (22 tools)"]
    H -->|"<=45s 单资源最小权限委托 Token"| D["ling-desktop :18777 (24 tools)"]
```

### 核心安全边界
1. **独立 Resource 与跨资源拒绝**：发给 Gemini 的 Hub Token 的 `issuer = .../oauth/hub`、`resource = .../hub/mcp`。直接携带 Hub Token 访问 `/v2/mcp`、`/bili/mcp`、`/desktop/mcp` 会被后端全部 `401` 拒绝；反向用单模块 Token 访问 `/hub/mcp` 也会被 `401` 拒绝。
2. **短生命周期单资源最小权限委托（禁止透传原始 Token / 禁止永久超级密钥）**：
   - `ling-oauth` 仅在环回地址 `127.0.0.1:18773/internal/delegate` 暴露委托接口（Caddy 不路由，公网返回 `404`）。
   - 每次 `tools/call` 时，`ling-hub` 先对 Hub Token 做实时数据库验权、查限流、查会话加载状态、查 `tool_scope_map` 单工具最小 scope 要求，再向 `ling-oauth` 申请一枚 **TTL <= 45 秒（上限 60 秒）、单资源绑定、仅含该工具所需最小 scope、保留原 `client_id`、关联原 `family`** 的临时访问令牌调用下游。
   - 例如即便 Hub 客户端拥有 `HUB-ALL`（`L3 + BL3 + DL3`），调用 `v2_health` 仅委托 `["ling:observe"]`，调用 `bili_discover` 仅委托 `["bili:browse"]`，调用 `desktop_status` 仅委托 `["desktop:status"]`。
3. **实时撤销与单模块降级**：
   - 撤销 Hub 令牌（`/oauth/hub/revoke` 或 `oauth.py revoke-tokens`）会按 `family` 级联清除该会话派生的所有委托令牌。
   - 使用 `oauth.py set-role` 或 `oauth.py set-scopes <client_id> --resource https://t-eqf4pcxs.go.altare.global/hub/mcp --scopes "..."` 可实时撤销/降级单个模块权限并立即清除旧委托令牌。
4. **新增模块不自动继承权限**：Hub 授权记录为显式 scope 集合，后续新增第 4 个模块（如 `notes:read`）时，现有 Hub Token 因不含新 scope 会被拒绝加载与调用，必须明确重新授权或通过管理员 `set-scopes` 显式追加。
5. **会话隔离与故障隔离**：
   - 会话状态按 `(client_id, mcp_session_id)` 隔离存储，无全局共享模块加载状态。
   - 每个上游模块拥有独立 `asyncio.Semaphore` 并发上限、独立超时控制与独立熔断器（`failure_threshold` / `cooldown_sec`），单一模块异常不会拖垮其他模块。
   - 所有调用写入脱敏结构化审计日志 `/opt/linghub/state/audit.jsonl`（权限 `0600`），附带按 `client_id` 滑动窗口限流（默认每 `60s` 最多 `120` 次调用）。

---

## 3. 模块管理模式说明（按需模式 vs 全量模式）

`LingHub` 常驻 `hub_modules` 工具（支持 `discover`、`list`、`load`、`unload`、`switch`、`status`、`refresh` 及会话级 `mode` 切换），保留全部 106 个原生工具名称、参数 Schema、描述、注解（`ToolAnnotations`）及完整返回结构（`TextContent`、`ImageContent`、`structuredContent`、`isError`）。

| 运行模式 | 适用客户端 | 行为说明 |
|---|---|---|
| `on_demand` | 支持持久 `Mcp-Session-Id` 与 `notifications/tools/list_changed` 的 MCP 客户端（如 Claude Desktop、Codex、MCP Inspector） | 新会话默认只暴露 `hub_modules`；调用 `hub_modules(action="load", modules=["lingbili"])` 后通过 Streamable HTTP SSE 内联下发 `notifications/tools/list_changed` 动态加载对应模块工具 |
| `full`（当前 Gemini 生产配置） | **Gemini Web**（实测每次工具调用均建立临时 `Mcp-Session-Id`，且仅在连接器同步时拉取 `tools/list`，不会在对话中途响应 `notifications/tools/list_changed`） | 直接向 Gemini 同步全部 **107 个工具**（`hub_modules` + 60 LingServer + 22 LingBili + 24 LingDesktop；只读 57 + 写入/删除 50），`hub_modules` 仍可用于查询模块健康状态与热重载配置 |

> **Gemini Web 兼容性补充说明**：实测 `bili_cover` 调用时 `LingHub` 已返回包含 JPEG base64 图像块在内的完整 `21,959` 字节 `CallToolResult`，但 Gemini Web 前端/后端会对自定义 MCP 的 `ImageContent` 二进制图像块进行过滤，只把文本 JSON 元数据呈现给模型。文本与结构化内容通道均完全正常。

---

## 4. 如何接入新 MCP 模块（扩展指南）

未来新增第 4 个 MCP（假设为 `LingNotes`，本地监听 `127.0.0.1:18779/notes/mcp`，scope 为 `notes:read` / `notes:write`），**Gemini 无需新增连接器也无需重新绑定主机名**，只需 3 步配置：

### 步骤 1：在 `oauth-issuers.json` 注册上游 Issuer 并在 `hub` 的允许 scope 中声明
1. 在 `/opt/lingserver-v2/app/oauth-issuers.json` 的 `issuers` 数组新增 `notes` 条目（含 `resource_path: "/notes/mcp"`, `issuer_path: "/oauth/notes"`, `base_scopes`, `scopes`, `roles`）。
2. 将 `notes:read`、`notes:write` 加入 `hub` 条目的 `scopes` 与对应角色中。
3. 重载 `ling-oauth`：`supervisorctl -c /opt/lingserver-v2/app/supervisord.conf restart ling-oauth`。
   > **安全提醒**：此时已有 Hub 客户端**不会**自动获得 `notes:*` 权限，避免权限隐式扩散。

### 步骤 2：在 `hub-modules.json` 注册上游模块
在 `/opt/linghub/app/hub-modules.json` 的 `modules` 数组中追加：
```json
{
  "id": "lingnotes",
  "name": "LingNotes",
  "aliases": ["notes"],
  "description": "Notes read/write tools.",
  "upstream_url": "http://127.0.0.1:18779/notes/mcp",
  "health_url": "http://127.0.0.1:18779/notes/healthz",
  "resource": "https://t-eqf4pcxs.go.altare.global/notes/mcp",
  "base_scopes": ["notes:read"],
  "scopes": ["notes:read", "notes:write"],
  "default_tool_scopes": {"required": ["notes:read", "notes:write"]},
  "tool_scope_map": {
    "notes_list": {"required": ["notes:read"]},
    "notes_write": {"required": ["notes:read", "notes:write"]}
  },
  "timeout_sec": 30,
  "max_concurrency": 4,
  "circuit_breaker": {"failure_threshold": 5, "cooldown_sec": 15},
  "enabled": true
}
```
调用一次 `hub_modules(action="refresh")` 或重载 `ling-hub` 即可热加载新模块配置与工具 Schema。

### 步骤 3：显式授权新模块权限
由服务器所有者显式为目标 Hub 客户端授予新 scope（无需重新绑定连接器）：
```bash
su -s /bin/bash lingserver -c '
export LING_OAUTH_DB=/opt/lingserver-v2/state/oauth.sqlite3
export LING_ORIGIN=https://t-eqf4pcxs.go.altare.global
export LING_GEMINI_DCR=1
/opt/lingserver-v2/venv/bin/python /opt/lingserver-v2/app/oauth.py set-scopes <HUB_CLIENT_ID> \
  --resource https://t-eqf4pcxs.go.altare.global/hub/mcp \
  --scopes "hub:use ling:observe ... notes:read notes:write"
'
```
下一次在 Gemini 中发起新对话时，Gemini 会自动同步新增的工具。

---

## 5. 部署与一键回滚

- **部署脚本**：`linghub/deploy_linghub.sh`（自动先做 SHA-256 校验与 SQLite 在线备份到 `/root/lingserver-upgrade-backups/20261210-linghub-pre/`，仅重载 `ling-oauth`、`ling-hub`、`ling-caddy`，绝不重启 `ling-mcp`、`ling-bili`、`ling-desktop` 或 Firefox）。
- **一键回滚命令**（默认保留最新 OAuth DB；如需连同数据库回滚可加 `RESTORE_DB=1`）：
  ```bash
  /root/lingserver-upgrade-backups/20261210-linghub-pre/rollback.sh
  # 或连同数据库一起回滚：
  RESTORE_DB=1 /root/lingserver-upgrade-backups/20261210-linghub-pre/rollback.sh
  ```
