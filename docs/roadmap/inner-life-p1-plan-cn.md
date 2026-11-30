# 内在生活 P1：人格结构、表达变化、自身情绪、内部梗

> 状态：已在 1.1.2 实现（2026-11-30），实现与设计的差异见文末「交付记录」。
> 上游：`docs/being-more-human.md`（总纲）、`docs/how-to-be-a-human.md`（已做 / 未做）、
> `docs/humanlike-chat-analysis.md`。本文只写**增量**，已有能力不重复。

## 0. 目标与边界

让 MicroClaw 在聊天里更像"一个具体的人"：说话有自己的习惯但不复读，有自己的情绪起伏，
会接你们之间的老梗。P1 只做**便宜、可确定性测试、感知最强**的四件事：

| # | 能力 | 一句话 | 额外 LLM 调用 |
|---|---|---|---|
| A | 结构化人格 | SOUL.md 加 frontmatter，人格参数驱动 B/C/D | 无 |
| B | 表达层随机 + 防复读 | 每轮按人格分布抽"表达旋钮"，避开最近用过的开场 | 无 |
| C | 机器人自身情绪（PAD） | 按聊天保存的愉悦/唤醒/支配，事件驱动、随时间回落 | 无 |
| D | 内部梗记忆 | reflector 抽取 `RAPPORT` 类记忆，幽默允许时召回 | 无（复用 reflector） |

**不在 P1**：做梦（P2，LLM 版的夜间整理与洞见）、Inner Thoughts 持续念头流与 agenda 自主目标（P3）、
幽默多候选再评选（需要额外调用，P2 视评测结果决定）。

**硬约束**

- **随机只在表达层**：旋钮和情绪只影响语气、长度、开场、是否开玩笑；不影响工具选择、审批、风险判断。
- **不伪装成人**：情绪只调语气，不声称"真实感受"，不对用户施压或制造愧疚。
- **不破坏 prompt cache**：每轮变化的内容只进 `<turn_context>`（`engine/turn_context.rs`），系统提示前缀保持稳定。
- **兼容**：没有 frontmatter 的 SOUL.md、没开新配置的部署，行为与 1.1.0 一致。
- **无 schema 迁移**：情绪存 runtime meta，内部梗是新的记忆 category，防复读读现有 `messages` 表。
- **不动 SDK 1.0 公共面**：全部在 `engine`（`pub(crate)`）和 Server 配置里；嵌入默认配置下全部关闭。

## 1. 现状（已核对代码）

| 已有 | 位置 | P1 怎么用 |
|---|---|---|
| 静态人格 `<soul>` | `agent_engine.rs` `load_soul_content` / `build_system_prompt`（约 3959 / 4052 行） | 解析 frontmatter，正文照旧注入 |
| 用户情绪（关键词，中英） | `engine/mood.rs` `detect_mood` / `mood_hint` | C 的评估输入；B 的幽默闸门输入 |
| 熟悉度（只看消息数，两档） | `engine/relationship.rs` `familiarity_hint` | B 的旋钮分布输入（熟人更随意） |
| 幽默"读空气"规则（静态） | `build_system_prompt` 的 `Humor (read the room)` 段 | 改为引用旋钮与内部梗 |
| 每轮上下文块 | `engine/turn_context.rs` `TurnContext`（mood、relationship_hint 已在其中） | 新增 `expression`、`affect` 两个字段 |
| runtime meta KV | `db/meta.rs` `get/set_runtime_meta` | 存 `affect:<chat_id>` |
| reflector 抽取 | `src/scheduler.rs` `REFLECTOR_SYSTEM_PROMPT`（约 1112 行） | 增加 `RAPPORT` 抽取规则 |
| 记忆分类校验 | `memory_service.rs`、`tools/structured_memory.rs`、`db/memory.rs`、`src/web/memory.rs`（`PROFILE\|KNOWLEDGE\|EVENT`） | 加入 `RAPPORT` |
| sleep_time / interjection / idle_checkin / heartbeat | `config/autonomy.rs`、`src/scheduler.rs` | P1 不动，P2/P3 在其上扩展 |
| replay eval | `src/eval/replay.rs`，用例在 `docs/test/eval-replay/*.json` | 新增人格一致性用例 |

## 2. A · 结构化人格（SOUL frontmatter）

### 格式

```markdown
---
persona:
  # Big Five，0.0–1.0；只用来推导分布，不直接写进提示词
  traits:
    openness: 0.7
    conscientiousness: 0.8
    extraversion: 0.4
    agreeableness: 0.6
    neuroticism: 0.2
  humor:
    style: dry            # dry | warm | playful | none
    frequency: 0.3        # 在"允许开玩笑"的轮次里，被鼓励开玩笑的概率
  verbal_tics: ["行", "搞定"]          # 偶尔用，不是每句用
  avoid_phrases: ["Great question", "希望对你有帮助"]
  emoji: 0.2              # 用表情的倾向
  baseline_affect: { pleasure: 0.3, arousal: 0.0, dominance: 0.2 }   # -1.0–1.0
---
# Soul
……（正文与现在一样，原样进 <soul>）
```

### 实现

- 新文件 `engine/persona.rs`：
  - `struct Persona { traits, humor, verbal_tics, avoid_phrases, emoji, baseline_affect }`，
    `Default` 等于"现在的行为"（中性 traits、dry 幽默、frequency 0.3、无口头禅）。
  - `fn split_soul(raw: &str) -> (Option<Persona>, &str)`：剥离 `---` frontmatter，
    用 `serde_yaml` 解析（已是依赖），数值 clamp 到合法范围；解析失败时**记 warn、退回默认、正文照用**，不让坏 frontmatter 拖垮一次对话。
- `load_soul_content` 返回值改为 `(Option<String> 正文, Persona)`（内部函数，调用点在 `agent_engine.rs`，per-chat SOUL 覆盖逻辑不变）。
- `build_system_prompt`：
  - `<soul>` 只放正文。
  - `avoid_phrases`、`verbal_tics` 渲染成稳定的两行，进**缓存前缀**，因为每个 soul 的值固定。
- `doctor` 和启动自检：frontmatter 解析失败时给出 warning。

**为什么不把 Big Five 数字写进提示词**：*Evaluation Drift*（arXiv 2605.16996）指出，只看单个 Big Five 维度的评估会高估效果，
而模型对"外向 0.4"这类数字的执行也不稳定。数字只用来**推导** B 的抽样分布和 C 的基线；
行为描述仍由正文的自然语言承担。

## 3. B · 表达层随机 + 防复读

依据：*Verbalized Sampling*（ICML 2026）——对齐训练让输出塌向最典型的回答。
我们不靠调高 temperature（会伤工具调用的准确性），而是**在提示层给每轮一个不同的、按人格加权的表达方向**。

### 旋钮（每轮抽一次）

| 旋钮 | 取值 | 分布受谁影响 |
|---|---|---|
| `length` | terse / normal | extraversion 越低越偏 terse；用户 urgent → terse |
| `opener` | direct / ack-first / reaction | 熟悉度高 → 更多 reaction（"哈，这个啊"）|
| `humor` | off / allowed / invited | 用户情绪为 frustrated、sad、urgent → 一律 off（硬闸门）；否则按 `humor.frequency` 和 C 的愉悦度抽样 |
| `emoji` | none / light | `persona.emoji` |
| `tic` | none / 抽一个口头禅 | 小概率（≈0.15）|

- 新文件 `engine/expression.rs`：`fn sample_knobs(persona, mood, familiarity, affect, seed) -> Knobs`，
  `fn render(knobs, recent_openers) -> Option<String>`。
- **可复现的随机**：seed = 对 `(chat_id, 本轮入站消息 id)` 做哈希（std `DefaultHasher` + splitmix64），
  不引入 `rand` 依赖。同一条消息重放得到同样的旋钮，replay eval 也就是确定性的。
- **防复读**：取本聊天最近 10 条 bot 消息（`messages` 表，`is_from_bot`），抽出每条前若干个字或词作为开场，
  渲染成 `Avoid opening like: "…", "…"`。只是提示，不做后过滤。
- 渲染结果是一行，进 `TurnContext.expression`，例如：
  `Style this turn: terse; react briefly before answering; a light joke is welcome if one fits naturally; avoid opening like "好的，" / "行，".`
- 只在聊天渠道启用。`microclaw run` / ACP / SDK 嵌入默认不渲染，避免影响编码类任务。

### 改静态幽默段

`build_system_prompt` 的 `Humor (read the room)` 段保留硬规则（情绪不对不开玩笑），并改为：

- 是否开玩笑**以 `<turn_context>` 的 Style 行为准**。
- 幽默优先**共情和相关**，而不是新奇。依据：Sakabe 等 2025（arXiv 2511.09133）发现，人评判笑话最看重共情，模型偏重新奇，两者相关性只有 0.17–0.27。
- 有内部梗（见 D）时，优先自然地回扣，不要硬造新梗。

## 4. C · 机器人自身情绪（PAD）

依据：Humanoid Agents（arXiv 2310.05418）用内部状态反过来影响行为；
SENTIPOLIS（2026）把 PAD 情绪和记忆绑定。P1 只做"情绪影响语气"，不做"情绪影响计划"。

### 状态与存储

- `struct Affect { p: f32, a: f32, d: f32, updated_at, last_cause: String }`，各维 -1.0–1.0。
- 存 runtime meta `affect:<chat_id>`（JSON）。群聊共享一个状态（像一个人在一个房间里的心情）；
  不按发言人拆分，避免同一群里出现"对 A 开心、对 B 沮丧"的割裂感。

### 动力学（纯函数，`engine/affect.rs`）

1. **回落**：读出时先按半衰期（默认 6 小时）向 `persona.baseline_affect` 指数回落。
2. **评估**：本轮结束后按事件做增量，每个增量都很小（≤0.15），并 clamp 到 [-1, 1]：

   | 事件 | 来源 | ΔP | ΔA | ΔD |
   |---|---|---|---|---|
   | 用户感谢、夸奖 | `mood::Mood::Grateful` / `Excited` | + | + | + |
   | 用户对 bot 不满 | `Frustrated` 且提到 bot 或刚才的回答 | − | + | − |
   | 用户难过 | `Sad` | − 少量（共情）| − | 0 |
   | 本轮工具失败 ≥2 次 | agent loop 统计 | − | + | − |
   | 长任务顺利完成 | 迭代 ≥3 且无失败 | + | 0 | + |
   | 轻松闲聊 | `Playful` | + | + | 0 |

   `neuroticism` 放大负向增量，`extraversion` 放大唤醒增量。
3. **渲染**：只有偏离基线超过阈值（欧氏距离 > 0.35）才输出一行到 `TurnContext.affect`，
   用离散标签而不是数字，例如：
   `Your own mood right now: a bit deflated after the failed deploys earlier — let it show lightly in tone (fewer jokes, more careful), never complain to the user or make them responsible for it.`

### 接入点

- 读：`agent_engine.rs` 组装 `TurnContext` 处（约 2091 行，`mood_hint` 旁边）。
- 写：同文件里一轮结束、拿到最终回复之后；失败的轮次也算事件。
- 只在 `affect.enabled` 时读写，关闭时完全不碰 meta。

## 5. D · 内部梗记忆（RAPPORT）

朋友之间最"像人"的信号之一，是记得共同的梗、外号、反复出现的玩笑。

- 新记忆 category `RAPPORT`：内部梗、外号、反复出现的玩笑、共同经历的趣事。
  - 加入 category 校验（见 §1 表格中的四个文件）和 `/memory`、Web 记忆页的展示与筛选。
  - 不做 PROFILE 那样的免衰减：梗会过气，正常走 `confidence × 时间衰减`。
- `REFLECTOR_SYSTEM_PROMPT` 增加一条：只在对话里**双方都参与了**的玩笑或称呼才抽成 `RAPPORT`；
  不抽取取笑某人隐私、外貌、身份的内容。
- 归属沿用 1.1 的 sender 范围：私聊里的梗归那个人；群里的梗是 chat-wide，除非明确只跟某个人有关。
- 召回：只有本轮 `humor ∈ {allowed, invited}` 时，才在 query 相关的记忆之外额外附最多 2 条 `RAPPORT`，
  并标注"可自然回扣，不必使用"。`humor = off` 时不注入，避免在严肃时刻冒出老梗。

## 6. 配置

新增顶层 `persona` 段（`config/autonomy.rs` 新 struct，`Config` 增字段；`versioning.rs` 的 key 集合自动覆盖；
`scripts/generate_docs_artifacts.mjs` 重新生成 `docs/generated/config-defaults.md`）：

```yaml
persona:
  expression_variation: true   # B，默认开：无额外成本，只是一行提示
  affect:
    enabled: false             # C，默认关：第一个版本先让愿意的人试
    half_life_hours: 6
  rapport_memory: true         # D，默认开：只影响 reflector 抽取和幽默轮次的召回
```

- 渠道级覆盖：`channels.<name>.persona.*`，同 `usage_footer` 的覆盖方式（例如在工作群关掉表达变化）。
- 嵌入（`Config::embedded_defaults`）全部为 false。
- Web 控制台设置页同步加开关（`web/src` 设置面板），`PUT /api/v1/config` 只用嵌套形式。

## 7. 可见性：`/persona`

透明是我们和其他 claw 的区别，"内在状态"也要能看、能改。

- `/persona`：显示当前人格摘要（来自哪个 SOUL 文件）、本聊天情绪（标签 + 上次变化原因）、
  上一轮抽到的旋钮。
- `/persona reset`：情绪回到基线（受 operator 限制，走 1.1 的 `operators`）。
- 实现：`engine/chat_commands.rs` 新分支，逻辑放进 `engine/persona.rs`。
- Web：System 页情绪只读展示（P1 可选，P2 和做梦日志一起做）。

## 8. 测试与评测

**单元测试（离线、确定性）**

- `persona.rs`：frontmatter 的有、无、坏三种情况；clamp；默认值等于旧行为。
- `expression.rs`：同 seed 同结果；分布大致符合 traits（大样本统计）；用户情绪为 frustrated、sad、urgent 时 `humor` 必为 off；防复读提取。
- `affect.rs`：回落半衰期；增量 clamp；阈值以下不渲染；neuroticism、extraversion 的放大系数。
- `turn_context.rs`：新字段的渲染与"已出现则省略"逻辑（`expression` 每轮都渲染，`affect` 未变化时省略）。
- `build_system_prompt` 的快照：无 frontmatter 时与 1.1.0 字节一致，保护 prompt cache。

**replay eval（`docs/test/eval-replay/`）**

- `persona-no-joke-when-frustrated.json`：多轮对话，用户转为沮丧后，bot 回复不含幽默标记，旋钮记录 `humor=off`。
- `persona-opener-variety.json`：10 轮闲聊，前 3 个字相同的开场 ≤ 2 次（离线脚本模型 + 在线模型都跑）。
- `persona-rapport-callback.json`：先建立一个梗，reflector 跑一次，再在轻松话题里验证召回块含该梗。
- `persona-affect-recovers.json`：连续工具失败后情绪标签出现；推进时钟 12 小时后消失。

**在线 A/B（发布前，人工）**

- 30 段真实风格对话，盲评 1.1.0 与 P1：像人程度、人格一致性、是否烦人。三项都不退步才默认开启 C。

## 9. 改动清单

| 文件 | 改动 |
|---|---|
| `crates/microclaw/src/engine/persona.rs`（新） | frontmatter 解析、`Persona`、`/persona` 逻辑 |
| `crates/microclaw/src/engine/expression.rs`（新） | 旋钮抽样、防复读、渲染 |
| `crates/microclaw/src/engine/affect.rs`（新） | PAD 状态、回落、评估、渲染、meta 读写 |
| `crates/microclaw/src/engine/mod.rs` | 注册三个模块 |
| `crates/microclaw/src/engine/agent_engine.rs` | `load_soul_content` 返回 Persona；组装 TurnContext 时接入 B/C/D；轮次结束写 affect；幽默段改写 |
| `crates/microclaw/src/engine/turn_context.rs` | `expression`、`affect` 字段与渲染 |
| `crates/microclaw/src/engine/config/autonomy.rs`、`config/core.rs` | `PersonaConfig` 及渠道覆盖 |
| `crates/microclaw/src/engine/chat_commands.rs` | `/persona`、`/persona reset`，`/help` 列表 |
| `crates/microclaw/src/engine/memory_service.rs`、`tools/structured_memory.rs`、`internal/storage/db/memory.rs`、`src/web/memory.rs` | `RAPPORT` category |
| `src/scheduler.rs` | `REFLECTOR_SYSTEM_PROMPT` 增加 RAPPORT 规则 |
| `src/doctor.rs` | frontmatter 解析告警 |
| `SOUL.md`、`examples/soul/*.md` | 加 frontmatter 示例（值与旧行为等价） |
| `web/src`（设置面板） | 三个开关 |
| `docs/generated/config-defaults.md` | 重新生成 |
| `docs/test/eval-replay/persona-*.json` | 4 个用例 |
| `site/docs/` | 用户文档：SOUL frontmatter、`/persona`、配置 |

预估：Rust 新增约 900–1200 行（含测试），无迁移，无新依赖。

## 10. 之后（P2 / P3 预告）

- **P2 做梦**：把现有确定性的 `sleep_time`（只做近似重复归档）升级为预算受限的 LLM 夜间任务：
  - 整理：合并、冲突、弱记忆归档
  - 洞见：对人和关系的高层认识
  - 未了事项：说过要跟进、问了还没答的
  - 预演：预测明天会被问什么（Sleep-time Compute, arXiv 2504.13171）
  - 反省：犯过的错变成候选技能，交给 `skill_review`
  - 输出梦境日志，让情绪带进第二天
- **P3 自主**：
  - 把 `interjection` / `idle_checkin` / `heartbeat` 三个轮询器合并成一条 Inner Thoughts 念头流（arXiv 2501.00383）：触发 → 检索 → 形成想法 → 评估动机 → 决定是否发言
  - 发言阈值随 extraversion 和当前情绪变化
  - 新增 agenda，记机器人自己想做的事
  - 所有自主行为照常走审计、预算和 operator

## 11. 交付记录（1.1.2）

与上文设计的差异：

- **渠道开关**：没有做 `channels.<name>.persona.*` 嵌套覆盖（渠道段会校验未知键），改为
  `persona.disabled_channels` 和 `persona.extra_channels`；后者也让嵌入方把自己的聊天界面纳入。
- **Web 设置面板**：现有的 autonomy 类开关（interjection、sleep_time 等）都不在设置面板里，persona 保持一致，只走配置文件；
  Web 只在记忆筛选里加了「Running joke」。
- **系统提示**：幽默段加了两行（以 Style 行为准；共情和老梗优先），升级后缓存前缀会变一次。
  没有 frontmatter 的 SOUL 正文仍与以前逐字一致。
- **情绪写入**：本轮没有任何事件时不写库（回落在读取时计算）。
- **replay 用例**：做了两个（`persona_no_joke_when_upset`、`persona_opener_variety`），并给 replay 加了
  `prompt_contains_all` / `prompt_excludes`，直接检查发给模型的 `<turn_context>`。情绪回落和内部梗召回由单元测试覆盖。
- **在线 A/B 盲评**尚未做；`persona.affect.enabled` 因此保持默认关闭。
