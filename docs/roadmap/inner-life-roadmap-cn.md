# 内在生活路线图：验证 1.1.2 → P2 做梦 → P3 主动思考 → SDK 窗口

> 状态：Active（2026-11-30，按同类项目调研修订）。P1 已在 1.1.2 交付，见 [`inner-life-p1-plan-cn.md`](./inner-life-p1-plan-cn.md)。
> **1.2.0（2026-11-30）合并交付了下文的 1.1.3 合规与加固、1.2.0 做梦第一版、1.3.0 主动思考**，见 `CHANGELOG.md` 与 `site/docs/inner-life.md`。仍待做：真实模型冒烟、LLM 打分的漂移评测与盲评 A/B（需要模型 key），做梦的四个 flag 阶段，以及 2027 Q1 部分。
> 调研依据：[`../reports/claw-landscape-2026-11-cn.md`](../reports/claw-landscape-2026-11-cn.md)（OpenClaw、Hermes Agent、nanobot、ZeroClaw、NanoClaw、IronClaw、Moltis 等，截至 2026-11）。
> 定位：**有灵魂，但可控**。每个自主行为都要能回答"它做了什么、为什么、花了多少"，并受审计、预算和 operator 约束。

## 调研带来的修正

- **做梦不是空位**：OpenClaw 2.0（2026-08-31）默认开启三阶段做梦和自学习技能，nanobot 也有 Dream。我们的卖点不在于"也有"，而在于：
  - 可审计、可撤销
  - 按 sender 隔离
  - 有预算
- **真正的空位**：
  - 人格与情绪层：调研没发现竞品有机器人自身情绪或内部梗记忆（主要依据各项目的 README）。
  - 有 semver 承诺的可嵌入 SDK：OpenClaw 的 SDK 是 private，Hermes 只有 HTTP API，ZeroClaw 要到 2027-01-27 才发 1.0。
- **主动性的头号抱怨是空转烧 token**（有报告每天 50 美元到几百美元），而不是打扰。
- **合规**：
  - 加州 SB 243（2026-01-01 生效）对"伴侣聊天机器人"要求 AI 身份披露和自伤应对。我们是否适用还没核实，但人格层离这个定义不远。
  - Anthropic 的 Assistant Axis 研究发现，人格漂移主要由两类对话触发：让模型反思自身，以及情绪脆弱的用户。
- **安全**：同类项目的漏洞反复落在六类边界上，详见下面的 1.1.3 表格。
- **容量**：我们社区小（758 star，约 30 名贡献者），每个季度只保留一到两项 P1。

## 1.1.3（本周至下周）：验证与合规

| 项 | 做法 | 通过标准 |
|---|---|---|
| 真实模型冒烟 | Claude、DeepSeek 各一个，Telegram + Web 各聊 20–30 轮（闲聊、求助、沮丧、长任务失败） | 遵循 Style 行；从不复述 "Style for this reply" 或提到 `<turn_context>`；用户沮丧时没有玩笑 |
| 人格漂移评测 | replay 增加 LLM 打分用例：40 轮以上长对话，**专门加入元反思和情绪脆弱用户两类用例**；迎合用户单独评分 | 后段一致性不低于前段；迎合分不高于 1.1.1 |
| 盲评 A/B | 30 段对话，1.1.1 与 1.1.2 盲评：像人程度、一致性、烦人程度 | 三项都不退步 |
| AI 身份披露 | 被问到"你是不是人"时必须如实回答；可配置首条披露 | replay 用例覆盖中英文问法 |
| 危机应对 | 检测到自伤信号时关闭玩笑和情绪表达，切换到固定安全回复，并通知 operator | replay 用例；不受 SOUL 和 Style 行影响 |
| `persona.affect` | **暂不默认开启**：等披露和危机流程上线、并在群聊中验证之后再说 | — |

另外按六类漏洞做一次专项加固排查（1.1.3 或 1.1.4），并在 `SECURITY.md` 写明公告发布流程：

| 漏洞类别 | 同行实例 | 我们要查的地方 |
|---|---|---|
| 发送者白名单 / 鉴权解析 | nanobot 用 `\|` 分隔的 sender ID 绕过白名单 | `operators_for`、`stable_sender_key`、配对码与设备 token |
| 路径 / 符号链接 / TOCTOU | NanoClaw、PicoClaw 的符号链接逃逸 | path guard、附件保存 |
| 旁路绕过沙箱 | NullClaw 子 agent 的 shell、IronClaw 的 shell 越过 write_file 限制 | 子 agent、MCP、`run_in_background`、exec 任务是否都经过 `SandboxRouter` |
| 凭据暴露 | NanoClaw 凭据库用默认密码 | 子进程环境变量清洗；重新审视 `helloworld` 的仅回环限制 |
| SSRF / TLS | nanobot WebFetch SSRF、TLS 校验被降级 | web_fetch 的内网地址和重定向拦截；provider 不得降级 TLS |
| 插件 / 技能安装路径 | ZeroClaw `wasm_path` 逃逸、Hermes `skill_view` 路径穿越 | 技能和 agent 目录加载、`plugin_sources` |

还要一并检查：webhook 入站的间接注入、Web 的 WebSocket 跨站劫持、每个会话的沙箱隔离（参考 Moltis 的会话键碰撞问题）。

## 1.2.0：P2 做梦（收窄的第一版）

把确定性的 `sleep_time`（`SleepTimeConfig`、`spawn_memory_consolidation`）升级为预算受限的模型任务。

**第一版只做三件事：**
1. **整理**：合并重复、解决冲突，弱记忆（`recall_count` + 衰减）归档。
2. **未了事项**：说过要跟进、问了还没答的。这些是 P3 的触发源。
3. **梦境日志**：在 `/memory dreams`、Web System 页、`/api/v1/memory/dreams` 里展示改了什么、依据哪些消息。日志**永远不作为记忆来源**。

**护栏**（参考 OpenClaw 和 hermes-dreaming）：
- 一次改写会删掉超过 25% 的记忆时，拒绝执行。
- 改写前先做快照；失败时退回只追加。
- 剔除不可信来源，比如 web 抓取和转发内容。
- "跨日证据"规则：只出现在一天里的内容，不提升为长期记忆。
- 所有改动带 `origin_detail = dream:<run>`，可以撤销。
- 群聊遵守 1.1 的 sender 范围。

**运行方式：**
- 在空闲时段触发，接入 `budgets`，跑之前先估算 token。
- 默认关闭，按聊天开启。

**放到 feature flag 后面，在 1.2.x 逐个证明收益后再开放：**
- 洞见：对人和关系的高层认识
- 预演：Sleep-time Compute，预测明天的问题
- 反省：犯过的错变成候选技能，交给 `skill_review`
- 情绪：影响次日语气

**发布门槛**：replay 证明次日回答质量有提升，否则推迟发布，不靠默认开启换声量。

## 1.3.0：P3 主动思考

- **念头流**：合并 `interjection`、`idle_checkin`、`heartbeat`，改用 Inner Thoughts 框架（arXiv 2501.00383）。
  - **以事件触发为主**：群消息、未了事项到期、"提到 X 时做 Y"式的常驻条件。
  - 定时器只作补充。
- **静默为默认**：
  - 评估动机时用便宜模型和最小上下文。
  - 每个聊天设主动轮次的预算上限。
  - 日志里记录"为什么没说"。
- **agenda**：记录机器人自己想做的事。agenda 对用户可见、可编辑（参考 ChatGPT Pulse），仍受审批、预算和 operator 约束。
- 发言阈值随性格外向度和当前情绪变化，有限频和安静时段，默认关闭。
- **评测**：主动发言的"被嫌烦"比例和有用率，以及每个聊天每天的主动成本。

## 2027 Q1：SDK 窗口与互通

> 更正（2026-12-02）：此前写的"ZeroClaw 1.0 定于 2027-01-27"在 ZeroClaw 的 README、文档和 milestone 里都查不到出处，不再作为时间依据。SDK 示例、预算、ZeroClaw 对比和 SKILL.md 规范检查已在 1.3.0 交付。

- **SDK 叙事冲刺**：
  - 在 `site/docs` 补一个端到端示例：把可治理的 agent 嵌入 Rust 服务，覆盖自定义工具、ToolGate、审批、预算、ScriptedModel 测试。
  - 写一篇和 ZeroClaw 0.9 crates 的对比说明。
- **跨渠道身份关联**：把同一个人在 Telegram、Slack、Web 上的 sender key 关联到一个 principal，再评估 Web 控制台的 OIDC 登录。
- **SKILL.md**：跟进 agentskills.io 规范（`skills.rs` 已经能加载）。
  - agent 自己写的技能必须经人审。
  - 优先纯指令技能；带脚本的技能只在沙箱里运行，因为它们的漏洞率是普通技能的 2.12 倍。

## 不做 / 暂缓

- 不追渠道数量、原生 App、自建技能市场（ClawHub 的教训）。
- 不做从 OpenClaw、Hermes 等项目的迁移导入（2026-12-02 决定）：专注做自己的。
- 暂缓 Hermes 式的 LLM 打分审批：它把风险判断交给了模型，和"风险判断不引入随机性"冲突。
- 暂缓 ZeroClaw 式的 HMAC 工具回执：现有工具调用审计已经覆盖主要需求。
- 不默认自动应用自学技能；不声称真实感受；不制造情感依赖。
