# 编排外部编程智能体：1.5–1.7 路线图

日期：2026-12-03（替换 2026-12-02 的 1.4–1.7 版本）。调研报告：[`../reports/coding-agent-orchestration-2026-12-cn.md`](../reports/coding-agent-orchestration-2026-12-cn.md)。

## 定位

MicroClaw 是 coding agent 队伍的调度室：在聊天里派活、审批、引导、叫停、看进度和花费。
写代码的是外部 agent（Claude Code、Codex，以后是 Gemini CLI、OpenCode 和云端 agent）。

不做：

- OpenClaw / Hermes 迁移导入（2026-12-02 决定放弃）。
- 自己的 coding agent 或它的前端（`mccode` 已在 0.32.0 移除）。
- 以 tmux / PTY 抓屏作为主控制通道（只作为没有协议的 agent 的兜底）。

## 1.4 已经有的

1.4.0 / 1.4.1 没有按原计划做"一个外部写手"，做的是记忆仓、去掉人为上限、沙箱默认开和角色（见 [`v1.4.0-plan-cn.md`](./v1.4.0-plan-cn.md)）。和本路线图有关的部分：

- ACP 子 agent（`sessions_spawn(runtime="acp")`），按命名目标选择外部 agent。
- 外部 agent 的权限请求存入 `pending_approvals`，在聊天里用按钮回答；30 分钟不回答即拒绝，一次请求只生效一次；重启后未回答的请求关闭为 `interrupted`。
- 停止 run 时按进程树杀（Unix 进程组，Windows Job Object）。
- 子 agent 没有步数、token、时间上限；长时间没有进展时先报警再取消。
- 安装脚本 `install.sh` 和 `microclaw gateway install`（Linux 上是 `systemd --user` 服务）。

## 1.4 实测结论（2026-12-03，DeepSeek + Telegram + Claude Code）

- **外部 agent 的权限请求大多到不了聊天。** Claude Code 的 ACP 适配器（`claude-agent-acp`）在没有设置 `permissions.defaultMode` 时用 `auto` 模式，自己放行大部分写文件和联网。`auto_approve: false` 只管得到 agent 主动来问的请求。把模式设为 `default` 后，审批按钮才出现。
- 子 agent 够用：71 步的任务完成并核对无误，`/stop` 按钮和 Telegram 报警都有效。
- 生活助理基本可用：记录、到点提醒、次日跟进都跑通；日期说错过一次（1.4.1 已修）。
- 体验问题：点"停止"后聊天里不留记录；审批提示的语言跟全局配置走，不跟聊天；群里有人提问没人答时，模型该不该开口，结果不稳定。

## 版本

| 版本 | 内容 | 退出标准 |
|---|---|---|
| 1.5.0 日常可用（约 1 周） | 停止后在聊天里留一条"已停止 N 个运行"；审批等系统提示按聊天语言选中文或英文（复用 `task_notify::chat_speaks_chinese`）；调准群聊里该不该主动开口；在一台真实的 Debian 服务器上用 `install.sh` 和 `gateway install` 装一遍，只修暴露的问题；`microclaw eval` 增加子 agent 类，收入 60 步以上的长任务 | 服务器上连续运行一周，没有需要手工处理的故障；主动开口评测连续 5 次全过；子 agent 评测进入发版检查 |
| 1.6.0 一个外部写手 | 每个 ACP 目标可设权限模式（`permission_mode`），由 MicroClaw 在建会话时指定；每个 run 一个 git worktree；diff 和进度推到聊天；`/agents` 总览（谁在跑、花了多少、在等谁审批）；只接 Claude Code | 在 Telegram 和 Web 上完成派活、审批、看 diff、取消；agent 的每次写文件和执行命令都经过聊天审批或明确的自动批准规则 |
| 1.6.x 补齐 | 接 Codex（`codex-acp` 适配器）；中途引导（steer） | Codex 通过和 Claude Code 同一组用例 |
| 1.7.0 并行 | 2–3 个 agent 同时干活，声明文件范围，按顺序合并，合并后跑测试；只读 review agent；任务树预算和花费；重启后恢复 run | 3 个 agent 并行，串行合并后测试通过；重启后 run 恢复或明确报告中断 |
| 之后，等数据 | 分层（lead agent 通过 MicroClaw 申请 worker，深度 ≤ 2）；云端 agent（Devin、Copilot coding agent、Cursor Cloud、Jules），交付物是 PR；Gemini CLI、OpenCode；Codex app-server、Claude Agent SDK 专用适配器；Windows 原生沙箱（MXC） | — |

顺序的理由：权限请求到不了聊天时，"在聊天里管 agent"不成立，所以权限模式先于并行；先让一个写手稳定可控，再并行，分层和云端看 1.6 / 1.7 的使用数据再定。

生活助理方向的小项（更多角色、梦境的"反思"部分）穿插在各版本里，不单独占版本。

## 开工前先验证

- **权限模式的做法（1.6 第一步，约半天）。** 首选 ACP 协议自带的会话模式切换，在建会话时指定。要确认 `claude-agent-acp` 和 `codex-acp` 是否按这个接口工作。不行时的退路是由 MicroClaw 写 agent 的配置文件，但那只对单个 agent 有效，并且会改动用户的工作区。
- **重启后恢复 run（1.7）。** 重启时外部 agent 的进程已经被杀，保留审批没有接收方。恢复要靠 ACP 的会话恢复把 agent 重新拉起来，再重新发出审批。先确认两个适配器是否支持；不支持就保持现状：明确报告中断。

## 关键设计约束

- 外部 agent 的一次运行是不可重放的步骤：记录输入、worktree、产物和结束状态，恢复时不重跑，只报告或接续。
- 共享记忆放在仓库文件里（任务说明、交接摘要、决策记录），不是把 MicroClaw 的记忆塞进 agent 上下文。
- 同一组文件只有一个写手；树要浅。多 agent 运行约耗 15 倍 token，并行要有明确收益才开。
- agent 的配置文件是提权通道，一律视为受保护路径。
- 外部 agent 默认不放进 MicroClaw 的沙箱（它自带沙箱，嵌套常常出错）；目标上设 `sandbox: true` 才套。

## Windows 沙箱

现状：没有原生沙箱；进程树靠 Job Object kill-on-close 杀干净（不是隔离）。

MXC 后端（AppContainer + PSEC + WFP，无需管理员，Rust crate `mxc-sdk`）是独立的一条线，不绑版本；要求 Win11 24H2/25H2 x.9278+，更旧的系统拒绝运行并指向 WSL2 / Docker。Claude Code 和 Codex 在 Windows 上已经自带沙箱。不做：沙箱用户 + WFP、低完整性级别重标、Windows Sandbox（wsb）。

## 风险

- 各家 ACP 适配器的行为不一致，变化也快；权限模式和会话恢复都依赖适配器。
- 并行写手的合并冲突；分层模式业内没有成熟验证。
- 云端 agent 的 API 多为 alpha。
- 群聊主动开口的判断依赖模型，调准后仍可能随模型变化。
