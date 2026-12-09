# LingHub 统一模块化 MCP 聚合网关验收测试报告

**日期**：2026-12-10（UTC 2026-12-09 16:15–17:23）  
**目标入口**：`https://t-eqf4pcxs.go.altare.global/hub/mcp`（OAuth Issuer：`https://t-eqf4pcxs.go.altare.global/oauth/hub`）  
**状态**：全部验收项通过，冗余资源已清理，原有 3 个独立 MCP、ChatGPT 授权、LingDesktop 与 Firefox 全程零重启

---

## 1. 自动化安全与功能测试（`linghub/test_linghub.py`）

在 `ai1` 临时隔离目录与生产 `oauth.sqlite3` 副本上运行，**10/10 套件全部通过**：

| # | 测试项 | 验证结果 |
|---|---|---|
| 1 | RFC 9728 与 RFC 8414 元数据发现 | `/hub/mcp` 指向 `/oauth/hub`，`/oauth/hub` 元数据端点完整 |
| 2 | DCR + PKCE + 2 轮 Refresh 轮换 | `/oauth/hub/register` -> `201`，`/token` -> `200`，连续 2 轮刷新均签发全新 Access/Refresh Token |
| 3 | 跨资源令牌拒绝与 401 质询 | Hub Token 访问 `/v2/mcp`、`/bili/mcp` 均被 `401` 拒绝；未鉴权访问 `/hub/mcp` 返回 RFC 9728 `WWW-Authenticate` |
| 4 | 会话能力与按需默认模式 | `capabilities.tools.listChanged == True`；新会话默认仅暴露 `hub_modules` |
| 5 | 动态加载、通知与会话隔离 | 会话 A 加载 `lingbili` 触发 SSE `notifications/tools/list_changed`；会话 B 仍仅见 `hub_modules`，直接越权调用被 `module_not_loaded` 拒绝 |
| 6 | 最小权限委托与富媒体透传 | 下游收到的令牌 `!=` Hub Token 且仅含单工具所需最小 scope（`["bili:browse"]`）；`bili_cover` `ImageContent` 块完整透传 |
| 7 | 新模块不继承权限 / 切换 / 全量兜底 | 未授权第 4 模块 `lingfuture` 被 `Permission denied` 拒绝；`switch` 与 `mode="full"` 正常生效 |
| 8 | 故障隔离与熔断保护 | 异常上游触发 `circuit_open` 后，健康模块 `lingserver` 调用零影响 |
| 9 | 实时降权与撤销级联 | `set-scopes` 降级立即拦截高权限工具与未授权模块；`/oauth/hub/revoke` 后 `/hub/mcp` 立即 `401` |
| 10 | 脱敏审计与 ChatGPT 兼容性 | 审计日志（15 条）0 明文令牌泄露；副本库中全部活跃 ChatGPT 客户端与授权完整保留 |

---

## 2. Gemini Web 线上实测记录

### 2.1 绑定与全量工具同步
- 在 Gemini（账号 `tbdyunwu66@gmail.com`）仅绑定 1 个自定义应用 `@LingHub`（`client_id`: `773d8d83-3b10-4c01-bb9d-de95dad803a0`，角色 `HUB-ALL`）。
- **按需动态刷新实测（重要兼容性发现）**：
  - 在 `default_mode: "on_demand"` 下，Gemini 成功调用了 `hub_modules(action="discover")` 与 `hub_modules(action="load", modules=["lingbili"])`（`audit.jsonl` 记录 `ok: true`, `loaded_tool_count: 23`, `list_changed_notified: true`），但 **Gemini Web 宿主每次调用均使用全新临时 `Mcp-Session-Id`**，且不会在单次对话中途因 `notifications/tools/list_changed` 热重载函数列表。
- **全量加载模式验证**：
  - 将 `/opt/linghub/app/hub-modules.json` 切换为 `default_mode: "full"` 后，Gemini 自动同步全部 **107 个原生工具**（只读 57 + 写入/删除 50：`hub_modules` + 60 LingServer + 22 LingBili + 24 LingDesktop），无工具上限报错。

### 2.2 三模块真实业务工具调用与最小权限委托审计
来自生产审计日志 `/opt/linghub/state/audit.jsonl`（前缀均脱敏）验证了按工具最小权限签发短期委托令牌：

| 模块 | 调用工具 | 结果 | `delegated_scopes`（实际委托最小权限） | 耗时 | 响应字节 |
|---|---|---|---|---|---|
| LingServer | `v2_health` | `ok: true` | `["ling:observe"]` | `143.38 ms` | `178` |
| LingServer | `svc_list` | `ok: true` | `["ling:observe","ling:dev","ling:ops","ling:control"]` | `939.56 ms` | `1022` |
| LingBili | `bili_status` | `ok: true` | `["bili:browse","bili:account"]` | `1508.65 ms` | `3226` |
| LingBili | `bili_discover` | `ok: true` | `["bili:browse"]` | `532.67 ms` | `1350` |
| LingBili | `bili_cover` | `ok: true` | `["bili:browse","bili:watch"]` | `2109.50 ms` | `21959` |
| LingDesktop | `desktop_status` | `ok: true` | `["desktop:status"]` | `1031.21 ms` | `5244` |

> **说明**：`bili_cover` 在 `audit.jsonl` 记录响应为 `21,959` 字节，证明 `LingHub` 已将包含 JPEG base64 图像块在内的完整 MCP 结果返回给 Google；Gemini Web 前端/服务端会在渲染自定义 MCP 结果时自行剥离二进制 `ImageContent`，仅保留文本 JSON 元数据给模型。

---

## 3. 两轮真实自然令牌刷新验证（`/oauth/hub/token`）

| 轮次 | UTC 时间 | 触发方式 | 服务端日志 | 数据库摘要轮换（`sha256` 前 16 位） | 刷新后三模块调用 |
|---|---|---|---|---|---|
| 初始授权 | `16:55` 前后 | OAuth Authorize + Token Exchange | `POST /oauth/hub/token -> 200` | — | 全绿 |
| **第 1 轮刷新** | `17:02:26Z` | Gemini 首次后台主动刷新 | `POST /oauth/hub/token -> 200` | `access`: `682e3117c300f8f4`<br>`refresh`: `f2688521e71141f7` | `desktop_status` -> `200` |
| 窗口中复测 | `17:10:17Z`–`17:10:46Z` | Token 尚未过期（剩余 `336s`），沿用缓存令牌 | `/hub/mcp -> 200` | 沿用 `682e3117c300f8f4` | `v2_health` + `bili_cover` + `desktop_status` 全绿 |
| **第 2 轮刷新** | `17:18:29Z` | 等 `682e3117c300f8f4` 于 `17:17:41Z` 自然到期后发起新对话 | `POST /oauth/hub/token -> 200` | `access`: `adb074969e239e51`<br>`refresh`: `cd8c7bc7e47debee` | 无感刷新（0 弹窗），`v2_health` + `bili_status` + `desktop_status` 全部 `ok: true` |

两轮刷新均产生全新 `access` 与 `refresh` 哈希摘要，且 Gemini 全程无需重新授权。

---

## 4. 生产隔离、低功耗与零重启验收快照

- **零重启与进程存活**：
  - `ling-mcp`（PID `9095`，uptime `1 day 0:22:34`）未重启
  - `ling-bili`（PID `10374`，uptime `1 day 0:18:36`）未重启
  - `ling-desktop`（PID `12276`，uptime `12:48:08`）未重启；`desktop_running: true`，`browser_running: true`（Firefox 与挂机页未受任何影响）
- **低功耗指标**：
  - `ling-hub` 进程（PID `17378`）常驻 `RSS 70,044 KB`（约 `68.4 MB`）
- **ChatGPT 现有授权保留**：
  - 4 个既有客户端（`08c73231` DL3、`1894b59b` BL3、`8bd42bb6` L3、`16846707`）及其活跃 Refresh Grant 全部原封不动。
  - `/opt/lingserver-v2/app/trusted-project-clients.json` 保留 ChatGPT 客户端哈希与当前活跃 LingHub 客户端 `773d8d83` 哈希。
- **公网边界**：
  - `POST https://t-eqf4pcxs.go.altare.global/internal/delegate` 返回 `HTTP 404`（仅允许本机环回访问）。
  - `GET https://t-eqf4pcxs.go.altare.global/hub/healthz` 返回全部 3 个上游模块 `healthy: true`、`circuit_open: false`。
- **清理情况**：
  - 已停止并移除 `ling-tunnel-bili` 与临时 Altare 隧道 `t-km2vvg3f`（恢复单隧道 `t-eqf4pcxs`）。
  - 已撤销 8 个测试/中间过程 Google 客户端及过时规则，仅保留活跃 `773d8d83`（`HUB-ALL`）。
  - 注：此前排查过程中尝试创建的测试边缘函数 `ling-desktop-mcp` 删除时需向账号邮箱发送 6 位验证码，未自动强删，可在 Altare 控制台按需删掉，不影响任何服务或隧道配额。
