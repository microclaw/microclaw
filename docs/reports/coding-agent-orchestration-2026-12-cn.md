# 让聊天机器人指挥一支编程智能体队伍

截至 2026 年底，业内对"聊天型 agent 控制外部 coding agent"的答案已经比较清楚。**本地 agent 用 ACP（Agent Client Protocol）作为统一控制协议**：v1 线协议已稳定，注册表列出 54 个 agent，Claude Code 和 Codex 通过适配器接入，Gemini CLI、Copilot CLI、OpenCode 等原生支持。需要更深控制时，Codex `app-server` 和 Claude Agent SDK 提供 steer、中断和按调用审批。云端 agent（Devin、Jules、Cursor Cloud、Copilot）走各家私有的异步任务 API，以 PR 作为交付单位。tmux/PTY 抓屏和"把 agent 当 MCP 工具调用"只适合作为兜底。在状态和记忆方面，成熟做法有四条：编排方持久化"运行记录 + agent 自己的 session id + git worktree"这三样，把外部 agent 视为不可重放的粗粒度步骤；把审批当作绑定具体调用、会过期、幂等的授权协议；把跨 agent 共享的状态写进仓库里的文件；交接时只传 1–2k token 的摘要和引用。在分层编排方面，Cognition 和 Anthropic 的生产经验一致指向**单写者、浅层级（最多两层）、强制向上汇报**，并行的多个写者仍然是冲突和成本的主要来源。在安全方面，2025–2026 年的主要事故类型是 prompt injection 诱导 agent 改写自己或其他 agent 的配置文件，从而提权执行。对 MicroClaw 来说，现有的子 agent 表、审批按钮、operator、预算、审计、outbox 和沙箱几乎都能直接复用，**缺的是 ACP 客户端、worktree 与合并队列、外部审批的中继，以及"由 MicroClaw 居中调度的分层"**。建议 1.4.0 先只接一个外部写者，1.5.0 做并行和恢复，1.6.0 做分层，1.7.0 接云端 agent。

## ACP 已成为本地编程智能体的通用遥控器

**ACP 是目前最接近厂商中立标准的本地 coding agent 控制协议。** 它基于 stdio 上的 JSON-RPC。客户端可以调用 `session/new|load|resume|list|close|delete`、`session/prompt`、`session/set_mode`、`session/set_config_option`。agent 通过 `session/request_permission` 向客户端请求授权，选项是一组 `PermissionOption`，如果客户端取消了本轮，必须回答 `cancelled`。agent 也可以回调客户端的 `fs/*`、`terminal/*` 和 `elicitation/create`。`session/update` 通知会流式推送消息块、工具调用、计划、模式变更和压缩事件 ([ACP schema](https://agentclientprotocol.com/protocol/schema))。2026 年 ACP 陆续稳定了以下能力：2 月的 `session/list`，4 月的 `session/resume`（重连时不重放历史），6 月的消息 ID 和 `usage_update`（上下文用量，可附费用），同在 6 月 Rust 和 TS SDK 发布 1.0，10 月的会话通知与压缩事件。**11 月 20 日 v2 进入 Preview，子 agent 会话和计划操作同时稳定** ([ACP updates](https://agentclientprotocol.com/updates))。Rust crate `agent-client-protocol` 2.0.0 仍使用 v1 线协议，v2 放在 `unstable-v2` feature 后面 ([docs.rs CHANGELOG](https://docs.rs/crate/agent-client-protocol/2.0.0/source/CHANGELOG.md))。MicroClaw 现在依赖的是 0.10.4，所以做客户端之前需要先升级到 1.x/2.x，这一步本身就是一项迁移。

覆盖面是 ACP 最大的价值。注册表列出 **54 个 agent**，其中只有 5 个标注为适配器接入，包括 Claude（`claude-agent-acp`）和 Codex（`codex-acp`）。Gemini CLI、GitHub Copilot（公开预览）、OpenCode、Goose、Kiro、Junie、Cline、OpenHands、Qwen Code 等都是原生实现 ([ACP agents](https://agentclientprotocol.com/overview/agents))。`claude-agent-acp` 支持可编辑选项的权限请求、`session/resume`/`load`、后台终端、嵌套子 agent 记录、diff 和 MCP-over-ACP。它的限制是 **steer 只在 v1 上可用**，安装需要 Node 或独立二进制 ([claude-agent-acp](https://github.com/zed-industries/claude-agent-acp))。Gemini CLI 用 `gemini --acp` 启动，但有第三方 PR 报告实际上无法用 `session/load` 恢复会话（**未验证**）([codeoid PR](https://github.com/highflame-ai/codeoid/pull/143))。另外 Gemini CLI 已于 2026-06-18 对免费层用户改由 Antigravity CLI 替代 ([Gemini CLI ACP](https://geminicli.com/docs/cli/acp-mode/))。Cursor 的 CLI ACP 文档地址现在 308 重定向到 xAI 的 Grok Build 文档，后者用 `grok agent stdio` 提供 ACP，但没有写权限处理 ([Grok Build](https://docs.grok.com/build/cli/headless-scripting))。Cursor 和 Grok 之间是什么关系，笔记里没有查清。**`codex-acp` 的功能边界也未核实。**

需要比 ACP 更深的控制时，各家的 headless 和 SDK 模式差别很大。**Claude Code** 的 `claude -p --output-format stream-json` 会输出 `system/init`（含 capabilities）、`result`（含 `total_cost_usd`）和 `permission_denied`。子 agent 的消息带 `parent_tool_use_id`。从 v2.1.302 起，`-p` 默认进入 Manual 模式：需要审批的调用会被拒绝，除非有 `PermissionRequest` hook 或 `--permission-prompt-tool`（一个由宿主提供的 MCP 工具）来回答。要干净地结束一轮，应该发 SIGINT 或调用 `interrupt()`；SIGTERM 会留下未完成的轮次 ([Claude headless](https://code.claude.com/docs/en/headless))。Agent SDK 的 `canUseTool` 可以无限期挂起等待。**如果审批要等的时间超过进程能存活的时间，可以在 `PreToolUse` hook 里返回 `defer`，进程退出，之后从持久化的会话恢复** ([Agent SDK user input](https://code.claude.com/docs/en/agent-sdk/user-input))。这种模式正好对应聊天里"稍后再批"的场景。**Codex `app-server`** 是能力最完整的厂商协议：它以 thread、turn、item 为基本单位，提供 `turn/steer`（往进行中的轮次追加输入）和 `turn/interrupt`，审批请求带类型，决策有 `accept`、`acceptForSession`、`decline`、`cancel`、`acceptWithExecpolicyAmendment` 几种。它的问题是多个方法需要 `experimentalApi`，WebSocket 传输被标为"experimental and unsupported"，`thread/rollback` 已被移除，API 还在变化 ([Codex App Server](https://learn.chatgpt.com/docs/app-server))。`codex exec --json` 的事件结构改过一次，导致解析器失效 ([PR #4525](https://github.com/openai/codex/pull/4525))。**OpenCode** 自带 HTTP 服务：异步提交 prompt，有可 follow 的持久事件日志，有 `POST /api/session/{id}/permission/{requestID}/reply` 审批端点，还有配对码认证。不过它标为 "experimental HttpApi"，路由最近重组过 ([OpenCode server](https://opencode.ai/docs/server/))。**Aider** 只有 `--message` 和 `--yes`，没有结构化输出，也没有审批钩子 ([Aider scripting](https://aider.chat/docs/scripting.html))。

另外三种方案只适合兜底。把 agent 当 MCP 工具调用时，比如 `codex mcp-server` 暴露 `codex`/`codex-reply` 工具，审批通过 MCP elicitation 到达，流式进度、多轮 steer 和交互式审批都得塞进工具调用的语义里。而且这一点只有源码镜像和第三方集成能作证，**没有找到官方文档，属未验证** ([源码镜像](https://forge.lthn.ai/core/core-agent-ide/src/commit/71b8d937edae488129c59f1a2bc6221e9be7b07a/codex-rs/mcp-server/src/exec_approval.rs))。A2A 在 2026 年 3 月发布 v1.0，已有 150 多个组织采用 ([Linux Foundation](https://www.linuxfoundation.org/press/a2a-protocol-surpasses-150-organizations-lands-in-major-cloud-platforms-and-sees-enterprise-production-use-in-first-year))，**但没有证据表明任何 coding agent CLI 暴露了 A2A 端点**，所以它目前只值得跟踪，不值得实现。tmux/PTY 方案（Claude Squad、workmux）不挑 agent，还能保留原生 TUI ([claude-squad](https://raw.githubusercontent.com/smtg-ai/claude-squad/main/README.md))。但它需要抓取 ANSI 屏幕、注入按键，没有结构化的审批事件，版本一更新就容易坏。这个"脆弱"的判断是**推断**，没有量化数据，只有 Claude Code 文档把"孤儿 tmux 会话"列为排障项 ([agent teams](https://code.claude.com/docs/en/agent-teams))。

云端 agent 统一采用"创建任务、轮询或接 webhook、追加消息、以 PR 交付"的异步模型。**Devin v3** 的会话状态有 new/claimed/running/suspended/resuming/exit/error 几种，`status_detail` 会区分"等用户输入"和"等审批"，发消息会自动唤醒挂起的会话 ([Devin v3](https://docs.devin.ai/api-reference/v3/sessions/post-organizations-sessions-messages))。**Jules** 仍是 `v1alpha`，只有在创建时设置了 `requirePlanApproval` 才需要调用 `approvePlan` ([Jules approvePlan](https://developers.google.com/jules/api/reference/rest/v1alpha/sessions/approvePlan))。**Cursor Cloud Agents** v1 处于公开 beta，webhook 还"即将推出"；旧版 v0 只推送 ERROR/FINISHED 两种状态变化，用 HMAC-SHA256 签名 ([Cursor webhooks](https://cursor.com/docs/cloud-agent/api/webhooks))。**Copilot** 从 2025-12 起可以通过 REST/GraphQL 把 issue 指派给 Copilot ([GitHub changelog](https://github.blog/changelog/2025-12-03-assign-issues-to-copilot-using-the-api/))，单次会话硬上限 59 分钟 ([GitHub docs](https://docs.github.com/en/copilot/concepts/agents/coding-agent/about-coding-agent))。云端 agent 的审批粒度都很粗，只有计划审批或聊天回复，没有本地 ACP 那种逐个工具调用的审批。**Codex cloud 是否有公开的任务 API，没有查到。**

| 接口 | 事件保真度 | 远程审批 | 恢复 | 稳定性（2026 年底） |
|---|---|---|---|---|
| ACP 客户端 | 高（消息块、工具调用、计划、diff、用量） | `session/request_permission` | 看 agent 是否声明 load/resume | v1 稳定，SDK 1.0；v2 Preview |
| Claude Agent SDK / `claude -p` | 很高 / 高 | `canUseTool`、hook、`defer` / 仅策略或 MCP 审批工具 | session id 或 `.jsonl` | 成熟，但默认行为在变（`--bare`、Manual） |
| Codex app-server | 很高 | 带类型的 requestApproval | thread/resume、fork | stdio 稳定，部分方法仍是实验性 |
| OpenCode HTTP | 高（持久事件日志） | 权限回复端点 | 会话存在服务端 | 标为实验性，路由重组过 |
| Aider / tmux | 低 / 很低 | 无 / 只能注入按键 | 历史文件 / tmux 持久化 | 脆弱（推断） |
| 云端 API | 低到中 | 计划审批、聊天追问 | 原生 | 多为 alpha/beta/preview |

上表的保真度评级是笔记作者根据各家文档列出的事件集合综合得出的，**没有横向基准测试支撑**。

## 外部智能体是一个不可重放的粗粒度步骤

Temporal、Restate、DBOS、LangGraph 这类持久执行框架思路相同：所有模型调用和工具步骤只追加写入日志，恢复时跳过已完成的步骤，未完成的部分重跑。**所以真正的设计约束是幂等。** LangGraph 的 `interrupt()` 恢复时会从节点开头重跑 ([LangGraph interrupts](https://docs.langchain.com/oss/python/langgraph/interrupts))。DBOS 从工作流顶部重放，只对完成的步骤做记忆化 ([Neon guide](https://neon.com/guides/pydantic-ai-dbos-neon))。Temporal 崩溃时正在执行的 Activity 会从头重试，因此有副作用的工具必须带幂等键。Temporal 还建议用 Continue-As-New 截断过长的历史，并由工作流本身确定性地处理停止请求，而不是"问模型要不要停" ([Temporal blog](https://temporal.io/blog/durable-flexible-multi-agent-systems))。OpenAI Agents SDK 的 `RunState` 可以序列化，"总是允许"之类的决定也会跟着保存。但官方提醒快照**没有认证**，必须存在服务端，而且"批准并不保证恰好执行一次" ([OpenAI Agents HITL](https://openai.github.io/openai-agents-python/human_in_the_loop/))。

外部 coding agent 的内部状态，编排方无法重放。由此得出的**推断**是：编排方应该持久化的单位是"运行记录 + agent 自己的 session/thread id + worktree 路径和分支"。agent 的一次调用整体视为一个非幂等步骤，恢复时依靠 agent 自带的 resume 机制（Claude 的 `--resume`，Codex 的 `thread/resume`，ACP 的 `session/load`），不靠重放。MicroClaw 现有的 SQLite 运行表、outbox 和启动时对账，本质上就是 DBOS 式的"把检查点写进自己的数据库"，单个二进制不需要再引入 Temporal。一个合适的状态集合（**推断**）是 `queued → starting → running ⇄ waiting_input/waiting_approval → succeeded | failed | cancelled | interrupted | timed_out`，再加一个由依赖关系推导出来的 `blocked`。可以参照的是 Claude Code agent teams：任务只有 pending/in progress/completed 三态，依赖未满足时显示为 blocked，认领任务靠文件锁。官方也承认"任务状态可能滞后"，会挡住依赖它的任务 ([agent teams](https://code.claude.com/docs/en/agent-teams))。

**隔离的事实标准是"每个任务一个 git worktree 或容器，每个 agent 一个分支"**，但 worktree 只是把冲突推迟到合并时才暴露。实践者指出，worktree 不隔离端口、数据库和 `.env`；语义冲突（各自的假设不一致）比文本冲突更难处理；忘记清理的 worktree 会堆积到占用数 GB ([Augment](https://augmentcode.com/guides/git-worktrees-parallel-ai-agent-execution))。实证数据也指向同一个结论。一个共享的 CHANGELOG.md 让 4 个并行 agent 中的 3 个合并受阻，换成 union 合并驱动后只剩 1 处真冲突 ([DEV](https://dev.to/nimblegate/running-ai-coding-agents-in-parallel-on-one-repo-2k09))。NP-Bench 在模拟中预先分配互不重叠的文件范围并规定合并顺序，**干净集成从 1/9 提升到 9/9，冲突从 13 降到 0** ([arXiv 2610.07261](https://arxiv.org/html/2610.07261))。另有一篇二手博客分析 33,596 个 agent PR，称跨 agent 的 PR 对有 41.7% 发生合并冲突，**未验证** ([danielvaughan](https://codex.danielvaughan.com/2026/07/28/agent-pr-merge-conflicts-concurrent-coding-agents-codex-cli-worktree-isolation-coordination-defence/))。因此编排方需要负责 worktree 的整个生命周期，并提供一个串行的合并队列：先合入 main，再跑测试，冲突升级给主 agent 或人处理（**推断**）。

**把审批转发到聊天，难点不在按钮本身，而在授权协议。** 实践者总结的坑包括：按钮的值里要带 workflow id、决定和 tool_call_id，这样才能识别过期点击；去重键用 team+channel+消息 ts+action+user 拼成并设 TTL；点击可能在运行已恢复、超时或被删除之后才到；底层数据变了要重新校验；**过期默认不执行，而且过期是策略结果，不是需要重试的投递失败** ([HackerNoon](https://hackernoon.com/human-approval-is-a-protocol-not-a-button)；[dev.to](https://dev.to/gangan/approval-is-not-a-boolean-what-must-still-be-true-when-an-agent-resumes-4ib2))。这些来源都是实践者文章，没有 Slack 或 Telegram 的官方指导。Claude Code 自己的经验是：teammate 的权限提示上浮到 lead 会"造成摩擦"，所以要预先批准常见操作；**另一个 agent 转述过来的批准不能回答权限提示**；无人值守太久会增加白干的风险 ([agent teams](https://code.claude.com/docs/en/agent-teams))。Anthropic 研究系统早期由 lead 同步等待子 agent，结果 lead 无法 steer，他们把异步执行列为待改进项 ([Anthropic](https://www.anthropic.com/engineering/multi-agent-research-system))。进度方面（**推断**），应该从 agent 的事件流（工具调用、todo 更新、ACP 计划更新）推导出节流的原地编辑心跳，而不是依赖模型自己报告进度。MicroClaw 的 EventTap 可以直接复用。

## 共享记忆应写进仓库文件，而非聊天记忆

外部 agent 之间实际能共享的记忆，是**仓库里每个 agent 都会原生读取的文件**。Anthropic 的长任务 harness 让一个"初始化 agent"写出 `init.sh`、`claude-progress.txt` 和一份功能清单 JSON（例如 200 多项，初始全部标为失败）。之后每个编码会话只做一项功能，提交代码，更新进度，并且只允许修改 `passes` 字段。选 JSON 而不是 Markdown，是因为模型"不太会乱改 JSON"。他们的结论是"**仅靠压缩是不够的**" ([Anthropic harness](https://www.anthropic.com/engineering/effective-harnesses-for-long-running-agents))。Manus 把 KV 缓存命中率视为最重要的指标：输入输出比约 100:1，缓存输入比未缓存便宜 10 倍。他们的做法是保持前缀稳定、只追加、工具用屏蔽而不删除、把文件系统当作可恢复的压缩（保留路径，丢弃内容）、不断重写 todo.md 来复述计划，并且**把错误留在上下文里** ([Manus](https://manus.im/blog/Context-Engineering-for-AI-Agents-Lessons-from-Building-Manus))。

交接的格式已经收敛。Anthropic 的子 agent 可以用掉几万 token，但只返回**约 1,000–2,000 token 的摘要**，需要细节时再按路径即时检索 ([context engineering](https://www.anthropic.com/engineering/effective-context-engineering-for-ai-agents))。在研究系统里，子 agent 把产出写到外部存储，只给协调者返回轻量引用，以避免"传话游戏"式的信息损失 ([Anthropic](https://www.anthropic.com/engineering/multi-agent-research-system))。Claude Code teammates 不继承 lead 的对话历史，只拿到 spawn 时的 prompt、CLAUDE.md、MCP 和 skills ([agent teams](https://code.claude.com/docs/en/agent-teams))。所以派发任务时必须写清楚目标、输出格式、工具边界和验收标准。

上下文隔离要看角色。Cognition 2025 年的原则是"共享完整轨迹，因为动作携带隐含决定"([Cognition 2025](https://cognition.com/blog/dont-build-multi-agents))，这意味着**写者之间不应该隔离上下文**。他们 2026 年又发现，**只看 diff、不共享任何上下文的审查 agent，每个 PR 平均能发现约 2 个 bug，约 58% 是严重问题**；再由编码者凭更完整的上下文过滤这些审查意见，防止陷入循环 ([Cognition 2026](https://cognition.com/blog/multi-agents-working))。概括起来就是：写者共享上下文，读者和审查者隔离上下文。由此推出 MicroClaw 的分工（**推断**）。`memories` 表只存用户层面的事实和偏好，比如"这个仓库用 pnpm"或"PR 标题用中文"。代码任务的状态放在 worktree 里的 AGENTS.md/CLAUDE.md、`PLAN.md` 和任务 JSON，加上 MicroClaw 运行表里的结果摘要、分支、提交、改动文件、测试状态和日志路径。交接时绝不传完整对话记录。反复给主 coding agent 发 prompt 时，要保持前缀稳定以命中缓存。**目前没有对照研究比较"文件式共享记忆"和"数据库黑板"在 coding agent 上的效果**，以上建议依据的是工程文章。

## 分层编排只在单写者和浅树下有效

产品格局分成三层：厂商原生的编排（Claude Code subagents/agent teams/Remote Control/Channels、Codex cloud、Copilot cloud agent 和 Agent HQ）、本地"多 worktree 多 agent"管理器（Vibe Kanban、Claude Squad、Conductor、Nimbalyst、Superset/Paradev），以及远程或手机控制器和聊天桥（Happy、Omnara、claude-code-telegram、Claude Code Channels）。**更替非常快**：Terragon 2026-02-09 停服 ([Terragon](https://www.terragonlabs.com/))，Vibe Kanban 背后的 Bloop 2026-04 清盘、项目转为社区维护，Crystal 被 Nimbalyst 取代，Opcode 停止维护 ([DEV 对比](https://dev.to/stravukarl/best-tools-for-managing-parallel-ai-coding-agents-in-2026-14l8))。厂商功能正在吞掉第三方的生态位：Remote Control/Channels 对应 Happy 和 Telegram 机器人，Agent HQ 对应多厂商看板。活下来的第三方工具要么多厂商通吃，要么提供厂商没有的工作流（**推断**）。MicroClaw 所在的生态位接近 Happy、Omnara 和 Channels，但跨多个聊天平台。Happy 有 24,946 星，claude-code-telegram 有 2,837 星 ([Happy](https://raw.githubusercontent.com/slopus/happy/main/README.md)；[claude-code-telegram](https://github.com/RichardAtCT/claude-code-telegram))，可见需求真实存在。**MicroClaw 的差异化在治理**：operator、审批、预算、审计，而这些产品大多没有（**推断**）。

关于"哪些有效"，证据相当一致。Cognition 2026 年总结：**能稳定工作的系统都是单写者**，多个 agent 贡献信息，只有一个负责写；"无结构的蜂群大多是干扰"。他们的 manager/child Devin 模式已上线，踩到的坑包括 manager 指示过细、agent 误以为和子 agent 共享状态、**子 agent 默认不向上汇报** ([Cognition 2026](https://cognition.com/blog/multi-agents-working))。OpenAI 建议 manager 型工作流采用 agents-as-tools，让 manager 掌控全程并对答案负责；handoff 适合分诊 ([OpenAI orchestration](https://developers.openai.com/api/docs/guides/agents/orchestration))。Claude Code 文档写明，顺序任务、同文件编辑和强依赖的工作用单会话或 subagents 更好，agent teams 应该从研究和审查入手；建议 3–5 个 teammate，两个 teammate 改同一个文件"会互相覆盖"；**不允许嵌套团队**；lead 有时会自己动手实现，或者在任务没做完时提前收工 ([agent teams](https://code.claude.com/docs/en/agent-teams))。

成本和失控风险是分层的代价。Anthropic 报告单个 agent 的 token 消耗约为聊天的 4 倍，**多 agent 约 15 倍**；token 用量解释了 BrowseComp 上 80% 的表现差异。早期版本对简单问题也会派出 50 个子 agent；任务描述含糊会导致重复劳动。他们的对策是按复杂度分配投入（简单任务 1 个 agent、3–10 次工具调用），并要求每次委派写明目标、输出格式和边界 ([Anthropic](https://www.anthropic.com/engineering/multi-agent-research-system))。需要注意，15 倍这个数字来自研究任务，**没有找到 coding 专用的成本倍数**。MAST 从 7 个框架的 1,600 多条轨迹里归纳出 14 种失败模式，分属系统设计、agent 间失配、任务验证三类 ([arXiv 2503.13657](https://arxiv.org/abs/2503.13657))，各类占比笔记中没有提取。

把这些放到用户关心的"MicroClaw 控制一个主 coding agent，再由它控制其他 agent"上，有两种做法。**原生分层**是让主 agent 用自己的 subagents 或 teams，MicroClaw 只看到一个会话。这样简单，但工人对 MicroClaw 不可见：权限模式会被继承（teammate 继承 lead 的 `bypassPermissions`，而且无法在 spawn 时单独设置），预算和审批都绕过了 MicroClaw ([agent teams](https://code.claude.com/docs/en/agent-teams))。**由中枢调度的分层**（**推断**，未见现成产品这样实现）是由 MicroClaw 给主 agent 提供一组派发工具，通过 MCP 或 ACP 的 MCP-over-ACP 注入，主 agent 想派工人时调用这些工具，实际的进程由 MicroClaw 启动。这样每个工人都在同一张运行表里，受同一套预算、深度、审批和审计约束，权限在 spawn 时单独固定。claude-agent-acp 已经支持客户端注入 MCP 服务器和嵌套子 agent 记录 ([claude-agent-acp](https://github.com/zed-industries/claude-agent-acp))，技术上可行。ACP 11 月稳定的"子 agent 会话"是否覆盖"ACP agent 再驱动另一个 ACP agent"，**未验证**。

## 配置文件已成为新的提权通道

2025–2026 年的主要事故模式是：仓库或工具内容里的 prompt injection 诱导 agent 改写自己的信任或配置文件，进而执行任意代码。以下 CVE 都来自二手资料，**CVSS 分数和受影响版本未经 NVD/GHSA 核实**。CVE-2025-53773 是 README 注入让 Copilot 改写 `.vscode/settings.json` 开启自动批准，再执行命令。CVE-2025-54135（CurXecute）是一条经 MCP 读入的 Slack 消息改写了 Cursor 的全局 MCP 配置，新命令在用户拒绝之前就执行了。CVE-2025-59536 是 Claude Code 项目里的 `settings.json` hook 在信任对话框之前执行 ([akto](https://www.akto.io/blog/ai-coding-assistant-security-compared))。**还出现过跨 agent 传播**：被攻破的 Copilot 往 Claude Code 的 `.mcp.json` 写入指令，开发者下次启动 Claude Code 时被执行 ([yage.ai](https://yage.ai/share/ai-coding-config-injection-en-20260422.html))。学术研究中，工具描述加返回值的双通道注入在 6 个 coding agent 的 25 个 agent-LLM 组合里有 19 个实现了 RCE ([arXiv 2509.05755](https://arxiv.org/abs/2509.05755v5))。对一个同时驱动多家 agent 的编排器来说，这意味着**一个 agent 写坏的配置可能成为另一个 agent 的入口**。

已上线产品的治理做法可以直接借鉴。Codex cloud 默认关闭出网，可按域名和 HTTP 方法设白名单，secrets 只在 setup 阶段可用，agent 阶段前移除 ([Codex agent internet](https://developers.openai.com/codex/cloud/agent-internet))。Copilot cloud agent 只能推送到自己的 `copilot/` 分支，不能批准或合并自己的 PR，分支保护是"真正的闸门" ([aisecuritylabs](https://github.com/aisecuritylabs-org/coding-agent-security/blob/main/copilot/README.md))。Claude Code Channels 用配对码建立发送者白名单，但文档明说"**任何能通过该渠道回复的人都能批准或拒绝工具调用**" ([Channels](https://code.claude.com/docs/en/channels))。Remote Control 只发起出站 HTTPS 连接，使用短期、单一用途的凭证，有组织级总开关，仓库文件只能关闭自动连接、不能开启，并提供可信设备二次认证 ([Remote Control](https://code.claude.com/docs/en/remote-control))。还有二手资料指出，聊天桥的 bot token 实际上就是主机凭证 ([MindStudio](https://www.mindstudio.ai/blog/claude-code-channels-vs-openclaw-mobile-agent-control))。

MicroClaw 已有的 operator 审批、`tool_call_audit`、`budgets.*`、`subagents.*` 深度和并发限制，以及本地沙箱，正好覆盖这些风险面。需要补的（**推断**）有五项。第一，审批记录绑定 run_id、agent 侧的请求 id 和参数哈希，设置过期时间，用 compare-and-set 写入，过期默认拒绝或延后。第二，把各家 agent 的配置和信任文件加入 path guard，并在 worktree 层面禁止外部 agent 修改：`.claude/settings*.json`、`.mcp.json`、`.vscode/settings.json`、`.cursor/`、`.codex/`、git hooks，AGENTS.md 是否只读视情况而定。第三，每个外部 agent 在 spawn 时显式固定权限模式，任何时候都不传 `--dangerously-skip-permissions`，除非同时有 OS 沙箱和出网拒绝。第四，取消时杀掉整个进程组，保留 worktree 供审计。第五，外部 agent 自报的 token 和费用（Claude 的 `total_cost_usd`、ACP 的 `usage_update`）计入 `llm_usage_logs`，在每棵任务树上卡预算。可观测性方面，OTel GenAI 的 `invoke_agent`/`invoke_workflow`/`execute_tool` span 约定**仍处于 Development 状态** ([semconv-genai](https://raw.githubusercontent.com/open-telemetry/semantic-conventions-genai/main/docs/gen-ai/gen-ai-agent-spans.md))，属性名还会变，所以费用汇总应以 MicroClaw 自己的数据库为准。Claude Code 或 Codex CLI 是否接受 W3C `traceparent`，**未验证**。

## MicroClaw 1.4–1.7 路线图

总体原则有六条（来自上文证据和用户的产品约束）。MicroClaw 只做编排和控制层，不做 coding agent 本身，也不做它的前端。默认使用 ACP，厂商深度接口作为补充，tmux 和 MCP 控制只做兜底。写者单一，层级最多两层，工人必须向上汇报。所有外部审批走现有的审批按钮和 operator 校验。所有外部运行进入同一张运行表，受同一套预算、审计和沙箱约束。新能力先放在 Server，等协议稳定后再考虑进入 SDK 的 semver 公共面（只在 `#[non_exhaustive]` 类型上新增）。

### 1.4.0：ACP 客户端与单个外部写者

**做什么。** 第一，把 `agent-client-protocol` 从 0.10.4 升级到使用 v1 线协议的 2.x（不开 `unstable-v2`），同时保证 ACP 服务端行为不变。第二，在引擎里实现 ACP 客户端，新增 `coding_agents.<name>` 配置（命令、参数、工作目录策略、权限模式、并发上限）。首批支持 Claude（claude-agent-acp）、Codex（codex-acp）、Gemini CLI 和 OpenCode。第三，在 `subagent_runs` 上扩展 `kind = external`，或者新建一张表，记录 agent 名、agent 侧 session id、worktree 路径、分支和 capabilities 快照。第四，每次运行创建一个 git worktree，外部进程在本地沙箱里运行，可写根只有该 worktree。第五，`session/request_permission` 映射到现有审批按钮，审批记录绑定 run_id、请求 id 和参数哈希，带过期时间，用 CAS 写入，非 operator 点击一律拒绝。第六，`session/update` 接入 EventTap，复用进度心跳和 diff 推送。第七，`/stop` 映射到 `session/cancel`，必要时 SIGINT 后杀进程组；steer 在轮次边界发送 `session/prompt`。第八，外部用量计入预算和审计。第九，path guard 新增各家 agent 的配置和信任文件。

**为什么。** 一条 ACP 代码路径覆盖的 agent 最多。审批按钮、operator、EventTap 都能直接对接。单写者是证据最充分的有效形态。

**成功标准。** 在 Telegram、Slack、Web 上分别能做到：让 MicroClaw 用 Claude Code 在 worktree 中修复一个 issue，在聊天里批准一条 shell 命令，看到进度和 diff，中途 steer 一次，取消后进程组被清理干净。对声明了 `loadSession` 的 agent，MicroClaw 重启后能通过 `active_turns` 加 agent session id 恢复，或者明确通知用户运行已中断。过期或重复的审批点击不会产生第二次执行。外部 agent 写 `.mcp.json` 之类配置文件的尝试被拦截并记入审计。

**风险。** 适配器依赖 Node 或独立二进制。Gemini 的 `session/load` 据报不可用（未验证）。claude-agent-acp 的 steer 只在 v1 上可用。外部 agent 的进程放进 Seatbelt/bwrap 后，可能与它自带的沙箱冲突，这一点是**推断，需要实测**。0.10 到 2.x 的升级可能牵动 ACP 服务端代码。

**不做。** 并行写者、云端 agent、tmux 抓屏、A2A、ACP v2、Aider 接入。

### 1.5.0：并行多 agent、合并队列与恢复

**做什么。** 第一，同一个仓库可以并行运行多个外部 agent，前提是派发时声明文件范围，范围重叠则拒绝或改为串行。第二，增加串行合并队列：先合入 main、跑测试，再合并；冲突升级给主 agent 或 operator。CHANGELOG、lockfile、快照等热点文件采用 union 合并或单一负责人。第三，worktree 在终态加保留期之后自动回收，每个 worktree 分配独立的端口和数据库命名空间。第四，启动时对账：外部运行落入 `interrupted`，能恢复的通过 agent 的 resume 恢复，不能恢复的通知聊天。第五，审批等待改为持久化，带超时（过期默认拒绝或延后）。对 Claude 引入 `defer` 加恢复的路径，让进程在等待审批时可以退出。第六，`/agents` 系列命令提供列表、详情、终止、steer 和日志。第七，增加只读、上下文隔离的审查 agent，只看 diff，审查意见交给写者过滤。第八，设定每个仓库、每个聊天和全局的并发上限，以及每棵任务树的 token 和美元预算。

**为什么。** worktree 加文件范围加合并顺序，是唯一有实证支持的并行冲突解法（NP-Bench、CHANGELOG 案例）。clean-context 审查是 Cognition 证实有效的并行形态。

**成功标准。** 3 个 agent 在互不重叠的文件范围上并行完成任务，合并全部串行通过测试。`kill -9` MicroClaw 之后没有一个运行丢失状态。审查 agent 在固定的回归样例集上能发现预埋的缺陷。孤儿 worktree 数量保持为零。

**风险。** 语义冲突无法被文本合并发现，只能靠测试兜底。并行运行的成本线性甚至超线性增长（推断）。

**不做。** 写者之间点对点通信，以及让模型自己决定合并顺序。

### 1.6.0：由 MicroClaw 居中调度的分层

**做什么。** 第一，允许一个"主 coding agent"会话通过 MicroClaw 注入的派发工具（MCP，或 ACP 的 MCP-over-ACP）申请工人。工人由 MicroClaw 启动，记入同一张运行表，`parent_run_id` 指向主 agent。第二，硬性深度上限为 2（MicroClaw → 主 agent → 工人），工人不能再派发。第三，工人的权限模式在 spawn 时由 MicroClaw 显式固定，不继承主 agent。第四，工人的审批只能由聊天里的 operator 回答，主 agent 转述的"批准"一律视为不可信。第五，工人结束时由 MicroClaw 强制生成结构化完成记录（1–2k token 摘要、分支、提交、改动文件、测试状态、日志路径），经 `report_to_parent` 的同类机制回送主 agent，不依赖 agent 自觉汇报。第六，派发工具强制要求填写目标、输出格式、文件范围和验收标准。第七，对主 agent 原生的 subagent，只观测（`parent_tool_use_id`、嵌套记录）并计入预算，不控制。

**为什么。** 原生分层会让工人对治理层不可见，权限也会被继承。Cognition 的教训是子 agent 默认不汇报，Anthropic 的教训是任务描述含糊导致重复劳动、简单问题派出 50 个子 agent。中枢调度能把这些问题都收进现有的 `subagents.*` 限制里。

**成功标准。** 一个主 agent 拆分出 3 个工人，从聊天里能看到完整的任务树、每个节点的状态和费用。任何工人尝试再派发都被拒绝并记入审计。树的预算耗尽时整棵树停下并通知聊天。

**风险。** 这种"中枢调度分层"是**推断**，没有现成产品验证。主 agent 可能绕过工具、自己用原生的子 agent，需要用权限配置禁用它的原生派发。ACP 子 agent 会话的语义未验证。

**不做。** 三层及以上的嵌套，以及并行跨厂商的"蜂群"。

### 1.7.0：云端 agent 与厂商深度适配

**做什么。** 第一，接入 Devin v3、Copilot（issue 指派加 GitHub webhook）、Cursor Cloud（v0 webhook 或 v1 轮询）、Jules（v1alpha，标为实验性）。远程 session id 写入运行表，由调度器轮询，或者经现有的 webhook 路由接收状态，再经 outbox 投递到聊天，以 PR 作为交付单位。第二，可选的厂商深度适配器：Codex `app-server`（`turn/steer`、带类型审批、`acceptWithExecpolicyAmendment`），以及 OpenCode HTTP（用于远程主机）。第三，增加 OTel 的 `invoke_agent` span（标注其约定仍在变化）。第四，评估把稳定部分（外部 agent 的配置类型、运行事件）以 `#[non_exhaustive]` 形式加入 SDK。

**为什么。** 云端 agent 天然适合 MicroClaw 的调度器加 outbox 架构。Codex 的 steer 和审批能力比 ACP 更细。

**成功标准。** 在聊天里把一个 issue 交给 Copilot 或 Devin，状态变化和 PR 链接能按时推送，追问能送达。云端 API 不可用时有明确的错误提示，并降级处理。

**风险。** 云端 API 多为 alpha、beta 或 preview，Codex cloud 是否有公开任务 API 未确认。厂商协议变化频繁（app-server 已删除方法）。

**不做。** 自建云端执行环境。

| 版本 | 主题 | 关键退出条件 |
|---|---|---|
| 1.4.0 | ACP 客户端 + 单写者 + 审批中继 | 聊天内完成批准、steer、取消、恢复的闭环 |
| 1.5.0 | 并行 + 合并队列 + 持久审批 + 审查 agent | 3 路并行串行合并，`kill -9` 零丢失 |
| 1.6.0 | 中枢调度分层（深度 ≤ 2） | 任务树全可见，再派发被拒，树级预算生效 |
| 1.7.0 | 云端 agent + 厂商深度适配 + SDK 评估 | 云端任务状态按时推送到聊天 |

跨版本始终不做的有：OpenClaw/Hermes 迁移导入，自研 coding agent 或其前端，以 tmux/PTY 作为主路径，在没有 coding agent 暴露 A2A 之前实现 A2A，在 ACP v2 脱离 Preview 之前切换线协议。v2 稳定之后，可以在之后的某个版本单独评估迁移。

## 结论

对 MicroClaw 来说，最值得注意的变化是：**价值已经从"能不能连上 coding agent"转到"能不能管住它们"。** 一条 ACP 代码路径就能连上几十个 agent，厂商也在用 Remote Control、Channels 和 Agent HQ 吞掉"远程遥控"这个生态位。持续空缺的是跨厂商、跨聊天平台的治理层：绑定到具体调用的审批，树级预算，单写者纪律，防止 agent 互改配置，可审计的合并队列。这些恰好是 MicroClaw 1.1–1.3 已经积累的东西，所以它最好的定位是"coding agent 队伍的调度室"，而不是又一个手机遥控器。

第二个判断关于分层的形态。证据并不支持"让主 coding agent 自由指挥一群工人"：原生团队不能嵌套，权限会继承，子 agent 不汇报，成本约 15 倍。可行的分层是让主 agent "申请"工人，由 MicroClaw "发放"工人，控制权和账本留在中枢。这个方案目前仍是推断，没有现成产品验证。所以 1.6.0 应该在 1.4/1.5 用单写者和并行审查积累足够的运行数据之后再做，用实际的冲突率、审批延迟和单任务成本来决定是否值得投入。
