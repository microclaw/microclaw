# 编排外部编程智能体：1.4–1.7 路线图

日期：2026-12-02。调研报告：[`../reports/coding-agent-orchestration-2026-12-cn.md`](../reports/coding-agent-orchestration-2026-12-cn.md)。

## 定位

MicroClaw 是 coding agent 队伍的调度室：在聊天里派活、审批、引导、叫停、看进度和花费。
写代码的是外部 agent（Claude Code、Codex、Gemini CLI、OpenCode，以后是云端 agent）。

不做：

- OpenClaw / Hermes 迁移导入（2026-12-02 决定放弃）。
- 自己的 coding agent 或它的前端（`mccode` 已在 0.32.0 移除）。
- 以 tmux / PTY 抓屏作为主控制通道（只作为没有协议的 agent 的兜底）。

## 版本

| 版本 | 内容 | 退出标准 |
|---|---|---|
| 1.4.0 一个外部写手 | ACP 客户端（`agent-client-protocol` 0.10 → 2.x，线上仍是 ACP v1），接 Claude Code / Codex / Gemini CLI / OpenCode；每个 run 一个 git worktree，跑在本地沙箱里；agent 的权限请求转成聊天审批按钮（绑定到具体请求、有过期时间、只生效一次）；进度和 diff 推到聊天，`/stop` 与 steer；用量进预算和工具审计；禁止 agent 改写自己和其他 agent 的配置文件（`.mcp.json`、`.claude/`、`.codex/`、`.gemini/` 等）；所有平台按进程树杀（Windows 用 Job Object kill-on-close） | 在 Telegram、Slack、Web 上完成派活 / 审批 / 引导 / 取消；重启后能恢复或明确报告中断的 run |
| 1.5.0 并行 | 声明文件范围，串行合并队列，热点文件处理；持久化审批，超时即拒绝；只读 review agent；`/agents` 命令；仓库 / 聊天 / 全局三级并发上限；任务树预算；Windows 原生沙箱（MXC，`mxc-sdk`），Win10 和旧版 Win11 上拒绝运行并指向 WSL2 / Docker | 3 个 agent 并行，串行合并后测试通过；`kill -9` 后不丢任何状态 |
| 1.6.0 分层 | 由 MicroClaw 代理的层级：lead agent 通过 MicroClaw 工具申请 worker，由 MicroClaw 创建；深度 ≤ 2；worker 的权限在创建时固定；强制结构化回报 | 聊天里能看到任务树和每层花费；重复派发被拒绝 |
| 1.7.0 云端与深度适配 | 云端 agent（Devin、Copilot coding agent、Cursor Cloud、Jules），交付物是 PR；Codex app-server、OpenCode HTTP 适配器；评估 Claude Agent SDK 直连 | 至少一个云端 agent 从聊天派活到 PR 合并的完整链路 |

## 关键设计约束

- 外部 agent 的一次运行是不可重放的步骤：记录输入、worktree、产物和结束状态，恢复时不重跑，只报告或接续。
- 共享记忆放在仓库文件里（任务说明、交接摘要、决策记录），不是把 MicroClaw 的记忆塞进 agent 上下文。
- 同一组文件只有一个写手；树要浅。多 agent 运行约耗 15 倍 token，并行要有明确收益才开。
- agent 的配置文件是提权通道，一律视为受保护路径。

## Windows 沙箱

现状：没有原生沙箱；`sandbox.mode: all` 在没有 Docker 的 Windows 上启动即拒绝。

计划：

1. 1.4：Job Object kill-on-close，保证进程树能被杀干净（不是隔离）。
2. 1.5：MXC 后端（AppContainer + PSEC + WFP，无需管理员，Rust crate `mxc-sdk`），放在 cargo feature 后面；要求 Win11 24H2/25H2 x.9278+，更旧的系统拒绝运行。
3. 不做：沙箱用户 + WFP、低完整性级别重标、Windows Sandbox（wsb）。

## 推迟

- 跨渠道身份：1.5 / 1.6 之间做，因为审批需要确认操作者身份。
- 梦境的"反思"部分：1.7 之后。
- 真人多人群聊实测：随时可做，不绑版本。

## 风险

- 嵌套沙箱冲突（外部 agent 自带沙箱 + MicroClaw 沙箱）：目前是推断，1.4 实测。
- 并行写手的合并冲突；1.6 的分层模式业内没有成熟验证。
- 各家 CLI / API 变化快，云端 agent API 多为 alpha。
- MXC 需要新版 Win11 硬件来测试。
