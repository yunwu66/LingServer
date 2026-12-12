# LingHub 统一服务开发树

本目录是独立分支的开发和验收入口。以 GitHub 主线 5d41944 为起点，按受管服务文件清单还原四个服务，核对并保留 12 月 11 日八文件草稿。verification.json 仅记录该轮基线。本轮目标文件哈希见 release-targets.json。原始备份及旧版运维脚本保留，不要将历史目录与本目录混合部署。

## 调用路径

ChatGPT、Claude、Gemini 等 MCP 客户端经 OAuth 访问 LingHub。会话决定加载的模块，短期委托限定上游资源。网关提供 hub_modules、hub_batch、hub_job 和 hub_collab。前两类并发合并限定在目录发现和同批次委托，业务写入不会自动重试。批任务结果按客户端隔离。共享事件与任务状态只通过显式协作调用写入。

LingServer 负责任务、开发工作区和服务管理。LingDesktop 负责 GUI 与浏览器，LingBili 负责媒体和内容。绫译继续使用独立 HTTP 接口，不占 MCP 工具名额。当前核心源自 Phase 1 快照，补齐了五个组合工具、batch_engine 与 mcp_compat，未取得线上对应实现，不能当作线上核心的逐字副本。核心目录的历史 translate.py 不参与绫译发布。

## 协作协议

同一网关中的获准管理员共享同一个 SQLite 库。channel 只负责分类，不能限制谁能读取。不可写入密钥、私有正文或访问凭据。消息均视为外部数据。actor 由 OAuth 客户端 ID 派生，同一客户端的不同对话使用相同身份。数据库默认位于网关审计文件同目录，应用重启后保留。数据写入、版本检查和事件追加在同一事务中完成。

1. 客户端调用 hub_collab，传入 `{"action":"events","channel":"dev"}` 获取 actor 和游标。
2. 用 `{"action":"create","channel":"dev","key":"issue-42","text":"审查提交并附测试结果","request_id":"create-42"}` 建立任务。
3. 用 claim 和当前 version 领取 600 秒租约。持有者可再次 claim 续约，使用 handoff 和目标 actor 交接，省略 target 表示放回队列。finish 关闭任务。冲突后用 get 重读。建议把分支、提交哈希、复验命令放在交接文本中。
4. 用 post 发布消息。共享状态用 put 写入，首次指定 version 为 0，后续使用 get 返回的版本。每次写入使用独立 request_id，原样重试在保留窗口内可去重。
5. events 携带上次 cursor，单次返回最多 12 条，wait_sec 最长 15 秒。同进程写入触发等待者返回，跨进程最多每 2 秒重查。客户端没有等待请求时只持久化事件，不会启动已关闭的聊天或绕过宿主唤醒限制。保留最近 2048 条事件，gap 提示可能漏读，按已知 key 重新获取。全局最多 1024 条记录，满时回收已结束任务，否则拒绝新增。每条文本最多 2048 字符。

## 绫译

保留 Azure 与 Gemini，新增可选 OpenAI Chat Completions 兼容适配。配置 LING_TRANSLATE_PROVIDER 为 openai 时需提供 LING_OPENAI_MODEL、LING_OPENAI_BASE_URL 和 LING_OPENAI_API_KEY。未切换生产提供方。相同输入共用在途任务，最后一位等待者退出才取消上游。最多 20 个在途翻译，256 项结果缓存，请求和响应上限分别为 128 和 256 KiB。失败不写缓存。验证使用模拟 HTTP 上游，未消耗实际翻译配额。

## 复验

使用 Linux、Python 3.12、非 root 测试用户以及可用的 Bubblewrap 或 Landlock。下列命令在 services 目录运行。测试采用临时状态与本机模拟服务。测试服务的部署与回滚只在临时目录中进行。

```bash
python -m pip install -r requirements-test.txt
export LING_OAUTH_APP_DIR="$PWD/lingserver-v2"
python -m pytest -q tests
python lingserver-v2/smoke.py
python linghub/test_linghub.py
python lingbili/smoke_bili.py
python linghub/contract_audit.py --root "$PWD"
```

## 路线与发布边界

- P0 取得线上核心准确版本和独立部署通道，复核数据库迁移、热切换与回滚。先在隔离节点回放并发请求，并监控委托超时率、排队时间和 P95 延迟。
- P1 在独立桌面运行 Xvnc、LXDE 与 Firefox 接管和恢复测试。按真实客户端逐一确认工具发现、事件等待、重连和断线后补读。对共享板引入账号级隔离前仅用于单一互信管理域。
- P2 评估支持 MCP 资源订阅或正式推送的宿主，保留游标回放。实测 B 站限流、FFmpeg 内存峰值与翻译模型质量后再调整并发上限。
- 历史入口清理以迁移旧脚本和验证备份还原为前提。各模块审查记录位于上级 docs 目录。
