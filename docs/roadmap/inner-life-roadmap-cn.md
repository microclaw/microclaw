# 内在生活路线图：验证 1.1.2 → P2 做梦 → P3 主动思考

> 状态：Active（2026-11-30）。P1 已在 1.1.2 交付，见 [`inner-life-p1-plan-cn.md`](./inner-life-p1-plan-cn.md)。
> 背景：用户希望 MicroClaw 更像人（做梦、记忆、幽默、性格、人格、一定的随机性、自主思考与行动、决策）。
> 定位：**有灵魂，但可控**。每个自主行为都要能回答"它做了什么、为什么"，并受审计、预算和 operator 约束。

## 第一步：验证 1.1.2（目标：1.1.3 patch，约 1–2 天）

P1 的测试都是离线脚本，还没用真实模型跑过。

| 项 | 做法 | 通过标准 |
|---|---|---|
| 真实模型冒烟 | Claude、DeepSeek 各一个，Telegram + Web 各聊 20–30 轮（闲聊、求助、沮丧、长任务失败） | 模型遵循 Style 行；从不复述 "Style for this reply" 或提到 `<turn_context>`；用户沮丧时没有玩笑 |
| 人格漂移评测 | replay 增加 LLM 打分用例：40 轮以上长对话，前后段人格一致性评分；迎合用户（sycophancy）单独评分 | 后段一致性不低于前段；迎合分不高于 1.1.1 |
| 盲评 A/B | 30 段对话，1.1.1 与 1.1.2 盲评：像人程度、一致性、烦人程度 | 三项都不退步 |
| 默认值 | 以上全部通过 | `persona.affect.enabled` 改为默认开 |

需要：一个可用的模型 key（放进环境变量）。replay 的 LLM 打分需要给 `src/eval/replay.rs` 加评分步骤。

## 第二步：P2 做梦（目标：1.2.0）

把确定性的 `sleep_time`（`config/autonomy.rs` 的 `SleepTimeConfig`，`scheduler.rs` 的 `spawn_memory_consolidation`）升级为预算受限的夜间模型任务。每个聊天在其时区的低活跃时段最多跑一次。

| 阶段 | 内容 | 产出 |
|---|---|---|
| 整理 | 合并重复记忆，解决冲突，弱记忆（`recall_count` + 衰减）归档 | 记忆改动，全部带 `origin_detail = dream:<run>`，可撤销 |
| 洞见 | 对人和关系的高层认识（Generative Agents 式反思），按 sender 隔离 | `KNOWLEDGE` / `PROFILE` 候选，置信度低于手写记忆 |
| 未了事项 | 说过要跟进、问了还没答的 | 新的 open-loop 记录，是 P3 的触发源 |
| 预演 | 预测明天可能被问什么（Sleep-time Compute, arXiv 2504.13171） | 预加载到次日第一轮的 `<turn_context>` |
| 反省 | 当天的错误与失败 | 候选技能交给 `skill_review`，审核后才生效 |
| 情绪 | 当天的总体感受 | 写入 `affect:<chat>`，影响次日语气 |

可见性：
- 新表或 runtime meta 记录梦境日志：每次运行改了什么、依据哪些消息。
- 在 `/memory dreams`、Web System 页和 `/api/v1/memory/dreams` 里可以查看。

约束：
- 走 `budgets`，跑之前先估算 token；超出预算就跳过并记录。
- 默认关闭，按聊天开启。
- 群聊的洞见遵守 1.1 的 sender 范围。

评测：
- 离线 replay：写一段多天对话，跑一次梦，检查记忆和 open-loop。
- 在线：对比有梦和无梦时，次日回答的命中率。

## 第三步：P3 主动思考（目标：1.3.0）

- **念头流**：合并 `interjection`、`idle_checkin`、`heartbeat` 三个轮询器（`scheduler.rs`），改用 Inner Thoughts 框架（arXiv 2501.00383）：
  - 触发：群消息、空闲、open-loop 到期
  - 检索 → 形成想法
  - 评估动机：相关性、信息差、预期价值、场合
  - 决定是否发言
- **发言阈值**：随性格外向度和当前情绪变化；有限频和安静时段。
- **agenda**：记录机器人自己想做的事（答应过的、好奇的、想跟进的人）。它可以给自己排计划任务，但仍受审批、预算和 operator 约束。
- **可见性**：每个念头和"为什么没说"都有记录，可以查看。
- **默认关闭**：由 operator 按聊天开启。

评测：主动发言的"被嫌烦"比例（被静音、无人回应、负面反应），以及有用率。

## 不做

- 追渠道数量、原生 App、自建技能市场。
- 在工具选择或风险判断里引入随机性。
- 声称真实感受，或制造情感依赖。
