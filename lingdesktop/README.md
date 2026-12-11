# LingDesktop 共享桌面

## 手机使用

1. 用 Android Chrome 打开 [LingDesktop](https://t-eqf4pcxs.go.altare.global/desktop/vnc/)，输入原来的远程桌面口令。选择观察模式会保留当前控制方。选择人工接管会在画面连接后尝试取得控制权。
2. 横持手机或点「全屏」。画面按可用区域缩放。点「隐藏」收起控制栏，右上角的「控制」按钮可恢复。
3. 点「接管」后，单指点按可点击，单指拖动可拖拽，双指移动可滚动。点「键盘」打开软键盘。输入密码等凭据可用「凭据输入」。
4. 点「交还 AI」释放输入权。各观看窗口继续接收画面。在 AI 操作期间也能一直观看。
5. 页面断开后会自动重连，也可以点「重连」。控制窗口断开时会释放输入权。重连后可重新接管。

原有独立口令和一次性短链仍可登录。MCP 的 `desktop_control(action="vnc_link", mode="view_only")` 生成只读观看链接，`mode="human"` 允许接管。多个 AI 仍可通过截图、窗口列表和浏览器观察工具查看同一个桌面。人工持有输入权时，AI 的输入请求返回结构化的控制冲突。AI 间继续使用独占租约，默认闲置 120 秒后释放。

## 黑屏与会话机制

noVNC 与现有 TigerVNC 使用 RFB 3.8。旧代理在只读模式丢弃了 ClientFence 和 EnableContinuousUpdates，导致浏览器声称握手成功却收不到后续桌面像素。现在所有窗口都可以完成正常的画面协商，只有当前控制窗口的键鼠和剪贴板输入会送达 Xvnc。交还、退出或断开时会清理该窗口的已按键。

页面继续走现有 HTTPS 隧道。长连接凭已登录 Cookie 或短期单次 WebSocket 票据认证。生产入口仍保留 OAuth 所有者审批，MCP 工具和调用参数沿用现有契约。

受管 Firefox 使用同一持久化配置目录。浏览器进程关闭时，LingDesktop 会清理失效的 Playwright 会话标记。下一次需要浏览器的调用可按需重新连接或启动。桌面连接恢复时会先复用仍在线的虚拟桌面。实际关闭过的浏览器标签和未提交页面内容取决于 Firefox 的会话恢复。

## 测试与发布

- 协议单元测试可在仓库根目录运行 `python -B -m unittest discover -s lingdesktop/tests -v`。
- 在 ai1 用现有 LingDesktop Python 环境执行 `smoke_desktop.py`。该测试固定使用独立显示器 :88 和临时状态目录。
- `release-ai1.sh deploy <目录>` 接受已验证的应用源码、4 个原文件的 `baseline.sha256` 和 7 个发布文件的 `release.sha256`。部署过程先核验当前源码，再备份并重启 `ling-desktop`。健康检查失败时恢复原文件。
- `release-ai1.sh verify <备份目录>` 核对备份和线上文件。手工回滚用备份中的 `release-ai1.sh rollback <备份目录>`。首次发布和手工回滚会重新启动 LingDesktop 服务，适合安排在桌面无人操作且已保存工作时。
