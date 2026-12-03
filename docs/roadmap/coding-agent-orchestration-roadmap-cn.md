# 编排外部编程智能体：路线图

日期：2026-12-03。1.5.0 和 1.6.0 已发布；1.6.0 合并了原计划的 1.6 和 1.7。调研报告：[`../reports/coding-agent-orchestration-2026-12-cn.md`](../reports/coding-agent-orchestration-2026-12-cn.md)。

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

## 已发布

| 版本 | 内容 | 验证 |
|---|---|---|
| 1.5.0 日常可用 | 停止后留记录；系统提示跟随聊天语言；群聊主动开口调准；安装冒烟测试（Debian 12 / 13、Ubuntu 24.04、systemd 服务）；子 agent 评测 | 真模型评测全过；安装包在三个发行版上通过。没有做：在真实服务器上连续运行一周 |
| 1.6.0 外部写手和并行 | 每个 ACP 目标的权限模式（`permission_mode`，建会话后用 `session/set_mode` 设置）；每个 run 一个 git worktree 和分支；声明文件范围，范围不重叠才能同时写；`/agents`（总览、diff、合并、引导、停止、丢弃）；按顺序合并，每次合并后跑 `test_command`，失败的退回；只读 review 运行；中途引导；重启后在原会话和原 worktree 里恢复；进度和 diff 推到聊天；外部 agent 的 token 用量 | 用 Claude Code 实测：单个写手从派活到合并；3 个 agent 并行后串行合并、测试通过；只读 review 的写入被拒绝；中途引导；强杀进程后重启恢复 |

## 1.6.0 实测结论（2026-12-03，DeepSeek 主 agent + Claude Code）

- `session/set_mode("default")` 之后，Claude Code 的每次写文件和有副作用的命令都来聊天审批，只读命令不问。不设模式时它开局是 `auto`，直接写。
- Claude Code 自己会在分支上提交；没提交的改动由 MicroClaw 在结束时提交。
- Claude Code 把长命令放到后台后会结束当前这一轮，run 随之结束。需要等后台命令的任务目前要在任务说明里要求它前台等待。
- 外部 agent 每轮结束才报告 token，所以预算只能在轮末检查，不能中途截断。
- 主 agent（DeepSeek）有时先自己跑 shell 看仓库，而不是直接派活；明确说"用 sessions_spawn"后稳定。

## 接下来

| 版本 | 内容 | 退出标准 |
|---|---|---|
| 1.6.x | Codex：用可用的账号实测模式切换后的审批，通过同一组用例；Web 控制台里的 agents 面板（现在只有聊天里的 `/agents`）；`/agents` 的按钮（合并、停止） | Codex 通过和 Claude Code 同一组实测 |
| 1.7.0 分层 | lead agent 通过 MicroClaw 申请 worker（深度 ≤ 2），任务树的预算和花费汇总；合并冲突时把冲突交回给写手 | 一个 lead 带两个 worker 完成一个跨模块改动 |
| 之后，等数据 | 云端 agent（Devin、Copilot coding agent、Cursor Cloud、Jules），交付物是 PR；Gemini CLI、OpenCode；Codex app-server、Claude Agent SDK 专用适配器；Windows 原生沙箱（MXC） | — |

生活助理方向的小项（更多角色、梦境的"反思"部分）穿插在各版本里，不单独占版本。

## 已验证的做法

- **权限模式：ACP 自带的 `session/set_mode`（2026-12-03 验证）。**
  - Claude Code（`@agentclientprotocol/claude-agent-acp` 0.114.0；旧包名 `@zed-industries/claude-agent-acp` 已弃用）：`session/new` 返回 `default` / `acceptEdits` / `plan` / `auto` / `bypassPermissions`，开局是 `auto`。
  - Codex（`@zed-industries/codex-acp` 0.16.0）：模式是 `read-only` / `auto` / `full-access`，开局取用户自己的 Codex 配置，`set_mode` 被接受。切换后是否真的发审批请求没有测到（本机的 ChatGPT 账号不能用适配器列出的模型）。
  - 两家的模式名不同，所以 `permission_mode` 直接填 agent 自己的模式 id；不在 agent 报出的列表里就不启动 run。
- **重启后恢复：ACP 的 `session/resume`（没有时用 `session/load`）。** Claude Code 实测可用：恢复后它知道之前的任务，重新发起审批。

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
