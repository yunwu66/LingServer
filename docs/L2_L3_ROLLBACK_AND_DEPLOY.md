# LingServer v2 L2/L3 接入、验收与回滚方案（Altare ai1）

> **原则**：保留现有 OAuth 认证链、Caddy（`127.0.0.1:8765`）与公网 HTTPS `/v2/mcp` 入口，**不修改 Caddyfile 与 shared-tunnel**，仅在 `ling-ctrl` / `ling-gw` 内部增量挂载 L2/L3 模块。

---

## 1. 模块结构（已准备于 `development` 工作区）

| 文件 | 职责 |
|---|---|
| `ling_v2_ops/models.py` | 权限层级 `L0/L1/L2/L3`、`AuthContext`、L3 **逐项操作独立授权**（`l3_granted_actions`）校验与 401/403 结构化错误 |
| `ling_v2_ops/audit_store.py` | SQLite 审计表 `ops_audit`，记录每次允许/拒绝/执行结果 |
| `ling_v2_ops/l2_ops.py` | **L2 只读受控运维**：白名单 Supervisor 状态查看 + loopback 健康检查 + 白名单日志尾部读取（防 `..` 穿越、防符号链接越界、自动脱敏 Bearer/secret/token） |
| `ling_v2_ops/l3_admin.py` | **L3 管理操作（每项单独授权、一步直达）**：无任意 Shell，仅开放固定命令模板（`service.restart`、`caddy.validate`、`caddy.reload`、`backup.state_snapshot`）；校验客户端令牌的 `l3_granted_actions` 后直接执行并落审计 |
| `ling_v2_ops/mcp_adapter.py` | 4 个 MCP 工具注册与分发（`v2_ops_status`、`v2_ops_read_log`、`v2_admin_list_actions`、`v2_admin_execute_action`），工具注解严格按真实副作用申报 |
| `tests/test_l2_l3_ops.py` | 10 项单元测试（401 未认证/吊销、403 越权、L2 日志脱敏与越界拦截、L3 逐项授权隔离、一步直达执行、目标白名单拦截、注解校验、审计记录） |

---

## 2. 部署前备份（通过 Altare 管理入口执行）

在改动生产目录 `/root/.local/share/ling-v2/` 前，先打一份完整时间戳快照：

```bash
TS=$(date +%Y%m%d-%H%M%S)
BACKUP_DIR="/root/.local/share/ling-v2/backups/pre-l2-l3-${TS}"
mkdir -p "${BACKUP_DIR}"
cp -a /root/.local/share/ling-v2/app "${BACKUP_DIR}/app"
cp -a /root/.local/share/ling-v2/state "${BACKUP_DIR}/state"
cp -a /root/.local/share/ling-v2/supervisord-v2.conf "${BACKUP_DIR}/"
```

---

## 3. 接入与验收步骤（经用户确认后执行）

1. **在 `development` 中运行单元测试（零依赖，仅用 Python 标准库）**
   ```bash
   cd /root/.local/share/ling-v2/workspace/development
   python3 -m unittest discover -s tests -v
   ```
   预期：全部 10 项测试 `OK`。

2. **增量挂载到 `ling-ctrl` / `ling-gw`**
   - 将 `ling_v2_ops/` 复制到 `/root/.local/share/ling-v2/app/ling_v2_ops/`。
   - 在现有 OAuth 令牌解析处，把客户端角色映射到 `Role`（默认仅 L1；按客户端显式授予 `L2_OPS` 或 `L3_ADMIN` + `l3_granted_actions` 集合，如 `frozenset({"service.restart"})`）。
   - 在 `ling-gw` 的 MCP `tools/list` 与 `tools/call` 中追加 `L2L3ToolRouter.tool_definitions()` 与 `dispatch()`；**不改动**现有 L1 工具、OAuth issuer/回调路由与 Caddyfile。
   - 仅重启 v2 业务进程，**不重启 Caddy 和 shared-tunnel**：
     ```bash
     supervisorctl -c /root/.local/share/ling-v2/supervisord-v2.conf restart ling-ctrl ling-gw
     ```

3. **实测八项对齐验收**
   - [ ] `/v2/healthz` 返回 200，`ling-gw` / `ling-ctrl` / `ling-exec` 全部 `RUNNING`。
   - [ ] 未携带或已吊销 OAuth 令牌调用 `v2_ops_status` 返回 `401`。
   - [ ] 仅 L1 令牌调用 `v2_ops_status` 返回 `403`。
   - [ ] L2 令牌调用 `v2_ops_status` 与 `v2_ops_read_log` 成功，且日志中无明文 Bearer/secret。
   - [ ] L2 令牌调用 `v2_admin_execute_action` 返回 `403`。
   - [ ] 仅授权 `service.restart` 的 L3 令牌调用 `caddy.reload` 返回 `403`（逐项授权生效）。
   - [ ] 授权的 L3 操作单步直接执行成功，越界目标返回 `400`。
   - [ ] SQLite `ops_audit` 表完整记录上述允许与拒绝事件。

---

## 4. 快速回滚方案（目标 < 30 秒恢复）

若接入后出现任何异常，无需触碰 Caddy 或公网隧道，直接恢复备份并重启 v2 进程：

```bash
# 1. 指定部署前的备份目录
BACKUP_DIR="/root/.local/share/ling-v2/backups/pre-l2-l3-<TIMESTAMP>"

# 2. 原子替换回旧版 app（保留已产生的审计记录，或按需恢复 state）
mv /root/.local/share/ling-v2/app "/root/.local/share/ling-v2/app.failed-$(date +%H%M%S)"
cp -a "${BACKUP_DIR}/app" /root/.local/share/ling-v2/app

# 3. 重启 ling-ctrl 与 ling-gw
supervisorctl -c /root/.local/share/ling-v2/supervisord-v2.conf restart ling-ctrl ling-gw

# 4. 校验回滚后 L1 与 /v2/healthz 恢复正常
supervisorctl -c /root/.local/share/ling-v2/supervisord-v2.conf status
```

如需在 `development` 工作区层回滚单个文件，也可直接调用 LingServer v2 L1 的 `workspace_versions` 与 `workspace_rollback` 恢复任意历史版本。
