# 做梦已成标配，可控才是 MicroClaw 的护城河

截至 2026 年 11 月，claw 赛道已经从“谁更轻”转向“谁更像一个可托付的长期伙伴”。头部项目已经把 MicroClaw 路线图里的 P2“做梦”做成了默认功能：OpenClaw 2.0（2026-08-31）默认开启三阶段做梦和自动自学习技能，nanobot 的 Dream 已能把知识整理成 Markdown wiki。所以做梦不再能单独构成差异，**差异在于“可控地做梦”**。同期，赛道在多用户身份（ZeroClaw v0.9 的 OIDC、IronClaw 的多租户）、SKILL.md 标准（2026-10-22 捐给 Linux 基金会 AAIF）和安全加固上明显收敛。反复出现的漏洞几乎都落在同六类边界上：发送者白名单、路径与符号链接、绕过沙箱的子路径、凭据暴露、SSRF、插件安装。社区规模上 OpenClaw（39.5 万星）和 Hermes Agent（26.7 万星）断层领先，第二梯队 nanobot、ZeroClaw、NanoClaw 都在 3–5 万星，MicroClaw 只有 758 星，比同为 Rust 的 ZeroClaw 小约 44 倍。另一方面，笔记里**没有任何竞品提供机器人自身情绪、默契记忆这类人格层，也没有竞品提供 semver 稳定的可嵌入 SDK**。这两个空位正好是 MicroClaw 已经占住的位置。建议如下：1.1.3 在原定验证之外补上 AI 身份披露与危机应对，并按六类漏洞做一次加固排查；1.2.0 的做梦收窄为“整理 + 未了事项 + 梦境日志”，把卖点放在溯源、损失护栏和 sender 隔离上；P3 主动性以事件触发和静默为默认，用预算兜底；2027 年 1 月 ZeroClaw 1.0 之前，集中强化 SDK 叙事和跨渠道身份。

## 两超多强：OpenClaw 增长放缓，Hermes 用量领先，极简派集体失速

OpenClaw 仍是体量最大的项目：2026-11-30 有 **395,470 星、83,029 fork、约 3,864 名贡献者** ([GitHub](https://github.com/openclaw/openclaw))。但增速已经放缓，6 个月只涨了约 5%。它在 2026-07-08 成立 501(c)(3) 基金会，OpenAI、NVIDIA、微软、Red Hat 等 30 多家机构参与，Steinberger 加入 OpenAI 后仍负责技术决策 ([OpenClaw Foundation](https://openclaw.ai/blog/introducing-openclaw-foundation))。OpenClaw 没有带日期的公开路线图，方向文件是 `VISION.md`。排在最前的两项是“安全与安全默认值”和“稳定性、可靠更新”，此外写明要“收窄核心、扩展插件”，以及“更简单的记忆与知识” ([VISION.md](https://github.com/openclaw/openclaw/blob/main/VISION.md))。2.0 升级后出现了网关损坏、自动化丢失和认证问题，舆论褒贬不一 ([InfoQ](https://infoq.com/news/2026/09/openclaw-2-release))。这说明到了这个体量，可靠升级本身就是卖点。

Hermes Agent 是主要挑战者，11-30 有 **267,209 星** ([GitHub](https://github.com/NousResearch/hermes-agent))。2026 年 5 月它的 OpenRouter 日 token 量首次超过 OpenClaw（224B 对 186B）([MarkTechPost](https://www.marktechpost.com/2026/05/10/openclaw-vs-hermes-agent-why-nous-researchs-self-improving-agent-now-leads-openrouters-global-rankings/))。11 月 Nous 自称“每天近 2 万亿 token”，并在 11-18 宣布与微软合作推出 Teams 集成、Azure 沙箱和付费的 Hermes Enterprise ([letsdatascience](https://letsdatascience.com/news/nous-research-brings-hermes-agent-to-microsoft-teams-and-azu-f19eacda))。不过微软合作的细节只来自二手报道，2 万亿也是自报数字。Hermes 9–11 月的星数增速降到约 6.5%/8 周，v0.23.0 把代码从约 106 万行砍到 69.8 万行，消息适配器和记忆提供方大批移入插件目录 ([Hermes Atlas](https://hermesatlas.com/reports/state-of-hermes-november-2026))。也就是说，两个头部项目都在做同一件事：瘦核心，扩插件。

第二梯队分化明显。按 2026-11-30 的星数和 8 月以来合并的 PR 数，nanobot 50.5k（982 个 PR）、ZeroClaw 33.7k（1,503 个 PR）、NanoClaw 31.2k（569 个 PR）都在稳定发版 ([nanobot](https://github.com/HKUDS/nanobot)、[ZeroClaw](https://github.com/zeroclaw-labs/zeroclaw)、[NanoClaw](https://github.com/nanocoai/nanoclaw))。NanoClaw 背后是拿了 1,200 万美元种子轮的公司 ([TechCrunch](https://techcrunch.com/2026/05/20/nanoclaw-creator-turns-down-20m-buyout-offer-raises-12m-seed-instead/))。主打极简的项目则集体失速。PicoClaw 30.2k 星，但主分支自 08-19 起冻结，README 警告 v1.0 之前不要上生产 ([PicoClaw](https://github.com/sipeed/picoclaw))。NullClaw 10-05 之后不再合并任何 PR，TinyAGI（原 TinyClaw）03-30 之后没有任何提交 ([NullClaw](https://github.com/nullclaw/nullclaw)、[TinyAGI](https://github.com/TinyAGI/tinyagi))。Rust 阵营里，IronClaw 在 1.0“Reborn”（2026-07-27）重写后只剩 Slack、Telegram 两个渠道，主分支 09-10 之后没有提交 ([IronClaw CHANGELOG](https://github.com/nearai/ironclaw/blob/main/CHANGELOG.md))。Moltis 约 95% 的提交来自一人，有明显的单点风险 ([Moltis](https://github.com/moltis-org/moltis))。

| 项目 | 语言 | 星数（2026-11-30） | 状态 | 一句话定位 |
|---|---|---|---|---|
| OpenClaw | TS | 395,470 | 高频发版，基金会治理 | 个人 + 团队助手，30+ 渠道，原生 App |
| Hermes Agent | Python | 267,209 | 高频发版，企业化 | 自学习技能 + Curator，微软分发 |
| nanobot | Python | 50,461 | 活跃（v0.4.2，11-21） | 网关 + WebUI + Python SDK + Dream |
| ZeroClaw | Rust | 33,652 | 活跃（v0.9.0，11-12），1.0 定于 2027-01-27 | 单二进制、受监督自主、OIDC |
| NanoClaw | TS | 31,186 | 活跃（v2026.11.0），风投支持 | 每 agent 一个容器 + 凭据网关 |
| PicoClaw | Go | 30,181 | 08-19 起冻结 | 10 美元开发板 |
| IronClaw | Rust | 12,717 | 09 月后沉寂 | 多租户 Agent OS、TEE 托管 |
| NullClaw | Zig | 8,243 | 10 月后停滞 | 678 KB 静态二进制 |
| Moltis | Rust | 2,991 | 单人维护 | 默认容器沙箱、语音、桌面端 |
| MicroClaw | Rust | 758 | 1.1.2（11-30） | 可治理的团队 agent + 可嵌入引擎 |

数据来源：GitHub API，2026-11-30，见上文各链接。

这张表对 MicroClaw 有两层含义。第一，“轻量”已经不是有效的竞争轴。ZeroClaw 官方文档承认 v0.8.5 的发布二进制在 33–59 MiB，早期流传的“3.4 MB”已经过时 ([ZeroClaw minimal.md](https://github.com/zeroclaw-labs/zeroclaw/blob/master/docs/book/src/philosophy/minimal.md))。存活下来的项目都长成了带仪表盘、认证和更新通道的平台。第二，功能与 MicroClaw 重叠最多的是 nanobot：同样是网关 + WebUI + SDK + 飞书等多渠道 + 记忆 + 定时任务，而星数约为 MicroClaw 的 66 倍。MicroClaw 不可能靠功能清单赢得注意力。

## “更像人”已经落地：做梦和自学习默认开启，人格与情绪仍是空白

做梦在 2026 年成了主流模式，而且 OpenClaw 的文档最完整。它的流程分 light、REM、deep 三阶段，只有 deep 阶段写入 `MEMORY.md`。候选必须同时达到分数、召回次数和不同查询数三个阈值，权重为相关性 0.30、频率 0.24、查询多样性 0.15、时效 0.15、整合度 0.10、丰富度 0.06。不可信或系统来源的候选在整合前就被剔除。如果一次重写删掉超过 25% 的旧条目就拒绝执行；模型或校验失败时退回只追加；每次重写前先把旧 MEMORY.md 快照进 SQLite。另有一份只给人看、从不作为记忆来源的 `DREAMS.md` 梦境日记，默认每天凌晨 3 点运行 ([OpenClaw docs: Dreaming](https://docs.openclaw.ai/concepts/dreaming.md))。2.0 起做梦“默认开启” ([v2026.8.1](https://github.com/openclaw/openclaw/releases/tag/v2026.8.1))。部分翻译版文档仍写着“实验性、默认关闭”，那是 2.0 之前的旧文本。nanobot v0.4.2 的 Dream 则能把知识整理成 Markdown wiki，只在上下文里放一段短摘要 ([nanobot v0.4.2](https://github.com/HKUDS/nanobot/releases/tag/v0.4.2))。

Hermes 是反例。官方 issue #25309“Dreaming”自 2026-05 起一直是 P3，三个实现 PR 都被关闭，维护者要求以独立插件形式贡献 ([issue #25309](https://github.com/NousResearch/hermes-agent/issues/25309))。社区插件 hermes-dreaming 的设计值得借鉴：只有用户在**不同日子**里都说过的事实才写入记忆，所以一次运行完全可能什么都不写 ([hermes-dreaming](https://hermes-agent.nousresearch.com/marketplace/hermes-dreaming))。Hermes 把自我改进放在技能上。Curator 在空闲时触发（默认每 168 小时一次，且需空闲满 2 小时），技能按 `active → stale（14 天）→ archived（30 天）` 的生命周期流转，从不自动删除，被 cron 引用的技能会跳过 ([Hermes Curator](https://hermes-agent.nousresearch.com/docs/user-guide/features/curator))。OpenClaw 的 Skill Workshop 默认 `auto` 模式，会自动应用通过扫描的新技能，未使用的技能 30 天后归档 ([self-learning](https://github.com/openclaw/openclaw/blob/main/docs/tools/self-learning.md))。

人格和情绪方面，笔记显示竞品基本是空白。OpenClaw 的 SOUL.md 是静态的，文档里没有情绪或 affect 状态 ([soul.md](https://github.com/openclaw/openclaw/blob/main/docs/concepts/soul.md))。Hermes 只有 SOUL.md 加按会话切换的 `/personality` ([Medium 指南](https://medium.com/@thealilism_67932/the-complete-guide-to-hermes-agent-memory-soul-md-memory-md-user-md-and-personality-6d9b1fb56aa4))。ZeroClaw 明确表示“没有隐藏的系统提示注入人格” ([minimal.md](https://github.com/zeroclaw-labs/zeroclaw/blob/master/docs/book/src/philosophy/minimal.md))。因此 MicroClaw 1.1.2 的 Big Five、PAD 情绪和 RAPPORT 梗记忆，在可见范围内是独有的。需要说明，这一判断主要来自 README 和顶层文档，没有逐个项目穷尽核查。

这个空位也有原因：人格越像人，监管和漂移风险越大。Anthropic 的“Assistant Axis”研究（ICML 2026 spotlight）发现，人格漂移主要由**元反思类提示和情绪脆弱的用户**触发，激活限幅可把有害回复减少约一半，后训练只是“松散地”把模型拴在助手人格上 ([arXiv 2601.10387](https://arxiv.org/abs/2601.10387))。MicroClaw 路线图里的反省、情绪和做梦，正好扩大了这两个触发面。监管方面，加州 SB 243 自 2026-01-01 生效，要求“伴侣聊天机器人”在可能误导用户时清楚披露自己是 AI，对已知未成年人默认披露并至少每 3 小时提醒一次，运营方需有自杀和自残应对流程并每年报告，且允许私人起诉，每次违规赔偿不低于 1,000 美元 ([Skadden](https://www.skadden.com/insights/publications/2025/10/new-california-companion-chatbot-law))。纽约有类似法律，但只能由州总检察长执法 ([MoFo](https://www.mofo.com/resources/insights/251120-new-york-and-california-enact-landmark-ai))。由运营者自托管的团队助手是否算“伴侣聊天机器人”，取决于法条定义，笔记没有核实。欧盟 AI 法案第 50 条和中国的拟人化交互规定也没有覆盖。所以这是一个需要防范的风险，还不能当成已确认的合规义务。

## 主动性的真实成本是 token，不是“打扰”

心跳式主动性已是标配。OpenClaw 默认每 30 分钟按 `HEARTBEAT.md` 唤醒 agent，没有需要处理的事情时回复 `HEARTBEAT_OK`，用户什么也看不到 ([clawdocs](https://clawdocs.org/architecture/heartbeat))。2.0 起心跳默认发到所有者私信，cron 支持“只在有变化时唤醒” ([v2026.7.1](https://github.com/openclaw/openclaw/releases/tag/v2026.7.1))。OpenClaw 还有“standing intents”，即事件条件下的前瞻记忆，例如“Alice 提到发布时，问她回滚方案”。只有所有者能创建，默认 24 小时冷却、最多触发 3 次、90 天过期 ([standing-intents](https://github.com/openclaw/openclaw/blob/main/docs/concepts/standing-intents.md))。Hermes 的主动性基本靠 cron，例如晨报 ([Hermes releases](https://github.com/NousResearch/hermes-agent/releases))。ZeroClaw 1.0 之前要做的“Goal Mode”和 OpenClaw 12 月 beta 的“恢复闲置 Goals”说明，目标驱动的自主正在成为下一个热点 ([ZeroClaw #12712](https://github.com/zeroclaw-labs/zeroclaw/issues/12712)、[v2026.12.1-beta.2](https://github.com/openclaw/openclaw/releases/tag/v2026.12.1-beta.2))。

2026 年用户抱怨最多的是**空转和主动轮次的费用**，而不是“被打扰”。Notebookcheck 报道，OpenClaw 默认设置每天能烧掉“数百美元”；有用户一夜之间发了约 25 次 Opus 请求，每次约 0.75 美元，只为确认“天亮了没有” ([Notebookcheck](https://www.notebookcheck.net/Free-to-use-AI-tool-can-burn-through-hundreds-of-Dollars-per-day-OpenClaw-has-absurdly-high-token-use.1219925.0.html))。成本来源有两种诊断。一种认为每次心跳都重发完整历史，修复办法是让心跳走便宜模型 ([DEV](https://dev.to/lars_winstand/my-openclaw-agent-looked-idle-overnight-and-still-burned-through-tokens-4ikj))。另一种分析认为，不断变长的持久会话才是最大开销 ([GraphScope](https://graphscope.io/blog/tech/2026/03/18/OpenClaw-User-Token-Cost-Analysis))。ChatGPT Pulse 的经验是，用户主动引导之后，主动推送才更有用 ([OpenAI](https://openai.com/index/introducing-chatgpt-pulse/))。“主动消息让人反感”这一点，笔记没有找到系统证据。这只说明缺少研究，不能当作反证。

这对 P3“念头流”是直接约束。用 LLM 评估动机，判断要不要发言，本身就是一次付费调用。如果靠定时器轮询每个聊天，成本会线性放大。MicroClaw 已有的 budgets 和用量页脚正好对着这个痛点，P3 应当把它们当作设计前提，而不是事后补丁。

## 安全事故反复落在同六类边界上

整个赛道 2026 年的安全记录说明，标榜“安全优先”并不能免于高危漏洞。OpenClaw 截至 11-30 公开了 **723 条安全公告，其中 14 条严重、250 条高危**，沙箱至今仍默认关闭 ([advisories](https://github.com/openclaw/openclaw/security/advisories)、[sandboxing.md](https://github.com/openclaw/openclaw/blob/main/docs/gateway/sandboxing.md))。ClawHub 的“ClawHavoc”事件是年度标志：Koi 审计 2,857 个技能，发现 341 个恶意技能，用于投放窃密木马和反向 shell ([The Hacker News](https://thehackernews.com/2026/02/researchers-find-341-malicious-clawhub.html))。Unit 42 发现恶意技能在 2–5 月间持续存在且能规避检测，说明上传时扫描挡不住 ([Unit 42](https://unit42.paloaltonetworks.com/openclaw-ai-supply-chain-risk/))。对 31,132 个技能的研究显示，**附带可执行脚本的技能含漏洞的概率是不带脚本的 2.12 倍** ([arXiv 2601.10338](https://arxiv.org/html/2601.10338))。另有论文指出，Hermes 只在安装时扫描 Hub 技能，agent 自己写的技能完全不经安全检查 ([arXiv 2606.23075](https://arxiv.org/pdf/2606.23075))。这对 OpenClaw 默认自动应用自学技能的做法是直接警告。

逐一看各项目的公告，漏洞反复落在同一批边界上：

| 漏洞类别 | 2026 年实例 | 对应的 MicroClaw 检查点 |
|---|---|---|
| 发送者白名单 / 鉴权解析 | nanobot `is_allowed` 被 `|` 分隔的 sender ID 绕过（严重）([GHSA-g6cf](https://github.com/HKUDS/nanobot/security/advisories)) | `operators_for`、`stable_sender_key`、配对码与设备 token 的解析 |
| 路径 / 符号链接 / TOCTOU | NanoClaw 符号链接跟随与附件 TOCTOU；PicoClaw 通过符号链接和 `.git` 指针逃逸 ([NanoClaw](https://github.com/nanocoai/nanoclaw/security/advisories)、[PicoClaw issues](https://github.com/sipeed/picoclaw/issues)) | path guard 对符号链接、兄弟路径、附件保存的处理 |
| 旁路绕过沙箱 | NullClaw 子 agent shell 跳过沙箱；IronClaw shell 能写到 write_file 拒绝的位置；nanobot 可由调用方选择 shell 逃逸 ([NullClaw](https://github.com/nullclaw/nullclaw/issues)、[IronClaw #8175](https://github.com/nearai/ironclaw/issues/8175)) | 子 agent、MCP、`run_in_background`、exec 定时任务是否都经过 `SandboxRouter` |
| 凭据暴露给 agent | NanoClaw 容器可用**默认密码**登录凭据库 Postgres（严重）([GHSA-j39m](https://github.com/nanocoai/nanoclaw/security/advisories)) | 子进程环境变量清洗；重新审计 `helloworld` 的仅回环限制 |
| SSRF / TLS | nanobot WebFetch SSRF（严重）、Codex provider 关闭 TLS 校验后重试 ([nanobot](https://github.com/HKUDS/nanobot/security/advisories)) | web_fetch 的内网地址和重定向拦截；provider 不得降级 TLS |
| 插件 / 技能安装路径 | ZeroClaw `wasm_path` 逃逸导致 RCE（高危）；Hermes `skill_view` 路径穿越 ([GHSA-93f6](https://github.com/zeroclaw-labs/zeroclaw/security/advisories/GHSA-93f6-34w8-5g98)、[OSV](https://osv.dev/vulnerability/CVE-2026-14783)) | skill 和 agent 目录加载、`plugin_sources` 的路径校验 |

另有几类值得一并排查：nanobot 通过邮件轮询的零点击间接注入，以及 WhatsApp 桥的跨站 WebSocket 劫持 ([nanobot](https://github.com/HKUDS/nanobot/security/advisories))；Moltis 的两条公告，一条是会话键碰撞导致共享同一沙箱容器，一条是未清洗 shell 命令导致 RCE ([Moltis](https://github.com/moltis-org/moltis/security/advisories))。MicroClaw 的 webhook 入站渠道、Web 的 WebSocket 和每会话状态隔离，都应按这些先例检查一遍。主动发布公告本身就是成熟度信号：NanoClaw、nanobot、ZeroClaw 会发，PicoClaw 和 NullClaw 不发，后两者的沙箱绕过报告至今无人回应。

## 多用户、标准与 SDK：赛道正在向 MicroClaw 已有的位置收敛

多用户治理是 2026 年下半年的主战场。ZeroClaw v0.9.0 是“第一个允许运营者以外的人登录的版本”，新增 OIDC 登录、非管理员范围受限的聊天、权限配置文件，并把无明确请求者的工具调用（SOP 步骤、cron、嵌套子 agent）挡在非管理员之外 ([v0.9.0](https://github.com/zeroclaw-labs/zeroclaw/releases/tag/v0.9.0))。这几乎就是 MicroClaw 1.1 的 operators 加 turn scope 的思路。IronClaw 走多租户：管理员默认看不到个人工作区，有可审计的访问机制，按用户配置 Docker 沙箱和出站代理 ([IronClaw 1.4.0](https://github.com/nearai/ironclaw/releases/tag/ironclaw-v1.4.0))。OpenClaw 2.0 有团队角色和共享凭据库，但文档直说会话所有权“是可用性功能，不是安全边界”，互不信任的用户应各自部署网关 ([multi-user.md](https://github.com/openclaw/openclaw/blob/main/docs/concepts/multi-user.md))。

标准层面，SKILL.md 和 AGENTS.md 已成事实上的互操作层。Anthropic 于 2026-10-22 把 Agent Skills（SKILL.md、agentskills.io）捐给 Linux 基金会的 AAIF ([Anthropic](https://www.anthropic.com/news/donating-agent-skills-to-the-agentic-ai-foundation))，据报道已有 70 多个平台使用 ([TechRepublic](https://www.techrepublic.com/article/news-anthropic-agent-skills-foundation-handover/))。“从竞品导入”也成了标配：Hermes 的 `hermes claw migrate`、Moltis 的 `moltis-openclaw-import`、NullClaw 的 OpenClaw 记忆迁移，都把 OpenClaw 的存量用户当成获客入口 ([Hermes Atlas](https://hermesatlas.com/reports/state-of-hermes-november-2026)、[Moltis](https://github.com/moltis-org/moltis)、[NullClaw](https://github.com/nullclaw/nullclaw))。

SDK 是 MicroClaw 最清晰的结构性空位。OpenClaw 对外开放的是插件 SDK，`@openclaw/sdk` 标记为 `private: true` ([package.json](https://github.com/openclaw/openclaw/blob/main/packages/sdk/package.json))。Hermes 的集成方式是 OpenAI 兼容 HTTP 接口和 MCP，没有可嵌入的库 ([API server](https://hermes-agent.nousresearch.com/docs/user-guide/features/api-server))。ZeroClaw 在 crates.io 上发布了 0.9.0（主 crate 约 5,000 次下载），但版本仍在 1.0 之前。按其路线图，2027-01-06 发 rc.1 并冻结配置、WIT 和 RPC，**2027-01-27 发布 1.0** ([crates.io](https://crates.io/crates/zeroclaw)、[#12712](https://github.com/zeroclaw-labs/zeroclaw/issues/12712))。唯一的例外是 nanobot，它带 Python SDK ([nanobot](https://github.com/HKUDS/nanobot))。在 Rust 生态里，MicroClaw 的 semver 稳定窗口大约还剩两个月，之后 ZeroClaw 就会以“稳定的 Rust 平台”身份进入同一叙事。

## 给 MicroClaw 的规划建议

先说现实。758 星意味着 MicroClaw 没有资格打广度战：OpenClaw 有 30 多个渠道和原生 App，Hermes 有 1,050 多个插件，nanobot 的功能与 MicroClaw 高度重合而星数是其 66 倍。可行的路线是在两个空位上做深：一是“有灵魂，但可控”的人格与内在生活，竞品没有情绪和默契层，做梦也缺少治理叙事；二是可嵌入、可治理的 Rust 引擎，竞品没有 semver 稳定的 SDK。同时把每个新功能都写成可被引用的设计文档，换取超出星数的影响力。以下按时间排序。

| 优先级 | 时间 | 事项 | 研究带来的变化 |
|---|---|---|---|
| P0 | 1.1.3（本周至下周） | 按原计划做真实模型冒烟、人格漂移评测和盲评 A/B；漂移评测**专门加入元反思和情绪脆弱用户两类用例** | Assistant Axis 指出了漂移的具体触发点，评测应针对这两类用例 |
| P0 | 1.1.3 | 人格层加入 **AI 身份披露**（被问到“你是不是人”时必须如实回答，可配置首条披露）和**危机应对**（检测到自伤信号时关闭玩笑和情绪表达，切换到固定安全回复并通知 operator） | 应对 SB 243 等伴侣机器人法规；与路线图“不声称真实感受”的原则一致 |
| P0 | 1.1.3 | `persona.affect` **暂不默认开启**，至少等披露和危机流程上线、并在群聊中验证之后 | 原计划是“评测通过即默认开”。情绪层同时扩大了漂移面和合规面 |
| P0 | 1.1.3 / 1.1.4 | 按上一节六类漏洞做一次专项加固排查，并在 `SECURITY.md` 写明公告发布流程 | 这些都是同行真实踩过的坑；主动发公告是成熟度信号 |
| P1 | 1.2.0 | 做梦第一版**收窄为“整理 + 未了事项 + 梦境日志”**；采用 OpenClaw 的护栏（删除超过 25% 即拒绝、重写前快照、失败退回只追加、剔除不可信来源）和 hermes-dreaming 的“跨日证据”规则；在空闲时段触发，接入 budgets，按聊天开启 | 做梦已非独有。卖点应是可审计、可撤销、按 sender 隔离、有预算，这些都是 OpenClaw 默认开启时没有强调的 |
| P1 | 1.2.x | 洞见、预演、情绪三个阶段放到 feature flag 后面，逐个用 replay 证明收益后再开放 | 这三个阶段成本最高、离“像人”最近、漂移风险最大，且次日命中率提升尚无证据 |
| P1 | 1.2.0 | 梦境日志做成人格设备：在 `/memory dreams` 里给用户看，但它**永远不作为记忆来源** | OpenClaw 的 DREAMS.md 证明这种拟人化透明有产品价值 |
| P1 | 1.3.0 | P3 念头流以**事件触发**为主（群消息、未了事项到期、standing-intent 式条件），定时器为辅；**静默为默认**，评估动机时用便宜模型和最小上下文；每个聊天设主动轮次的预算上限，日志记录“为什么没说” | 2026 年主动性的头号抱怨是空转成本；Pulse 说明 agenda 应当让用户可见、可编辑 |
| P1 | 2027 Q1（1 月 27 日前） | SDK 叙事冲刺：在 `site/docs` 补齐“把可治理 agent 嵌入你的 Rust 服务”的端到端示例（自定义工具、ToolGate、审批、预算、ScriptedModel 测试），并写一篇与 ZeroClaw 0.9 crates 的对比说明 | ZeroClaw 1.0 之后，Rust 阵营的“稳定”标签不再独有 |
| P2 | 2027 Q1 | **跨渠道身份关联**：把同一个人在 Telegram、Slack、Web 上的 sender key 关联到一个 principal，再评估 Web 控制台的 OIDC 登录 | ZeroClaw 和 IronClaw 已走到 OIDC 和每用户范围；MicroClaw 的 sender 隔离记忆目前按渠道割裂 |
| P2 | 2027 Q1 | `microclaw import openclaw/hermes`：导入 SOUL.md、MEMORY.md、USER.md 和技能，导入的技能默认进入 `skill_review` 待审 | Hermes、Moltis、NullClaw 都在吃 OpenClaw 的存量用户，这是小项目成本最低的获客入口 |
| P2 | 持续 | 跟进 agentskills.io 规范（MicroClaw 的 `skills.rs` 已经加载 SKILL.md）；坚持 agent 自写技能**必须经人审**，优先纯指令技能，带脚本的技能只在沙箱里运行 | 带脚本的技能漏洞率是 2.12 倍；可以把“我们不默认自动应用自学技能”作为反向卖点 |

明确推迟或放弃的事项如下。渠道数量、原生 App 和自建技能市场，维持原“不做”清单。Moltis 也以“没有可被供应链攻击的市场”为卖点，ClawHub 的教训足以支撑这个选择。Hermes 式的 LLM 打分“智能审批”暂缓：它提升可用性，但把风险判断交给了模型，与“工具选择和风险判断不引入随机性”的原则冲突。ZeroClaw 式的 HMAC 工具回执优先级低，MicroClaw 的工具调用审计已经覆盖主要需求。

有一处需要坦白说明：MicroClaw 的贡献者约 30 人，与 ZeroClaw 一个版本就有 73 名贡献者相比，工程容量差一个数量级。因此上表每个季度只应保留一到两项 P1。如果 1.2.0 的做梦评测不能证明次日回答质量有提升，宁可推迟发布，也不要像 OpenClaw 2.0 那样用默认开启来换取声量。

## 结论

这轮调研最重要的修正是：MicroClaw 原以为“更像人”是待开拓的蓝海，实际上其中的记忆层（做梦、自学习）已被头部项目做成了默认功能，真正的空白在人格与情绪层，以及“像人”与“可控”之间的接合处。OpenClaw 把做梦和自学习默认打开，同时沙箱默认关闭、公告多达 723 条；Hermes 把做梦降为 P3、交给插件。两家都没有回答“agent 夜里改了你的记忆，你怎么知道、怎么撤销、花了多少钱”。MicroClaw 1.1 已有的溯源、召回日志、sender 隔离、预算和审计，正是回答这个问题所需的基础设施，所以 P2 和 P3 的价值不在“也有”，而在“可解释”。

第二个启示关于时间窗口。ZeroClaw 1.0（2027-01-27）、OIDC 多用户和 SKILL.md 标准化同时到来，说明赛道正在从功能竞赛转向平台稳定性竞赛，而 MicroClaw 的 semver SDK、安全升级和重启恢复提前站在了这一侧。小社区无法靠覆盖面取胜。更现实的打法是在 2027 年第一季度之前，把“可嵌入、可治理、有分寸的人格”这三个词讲清楚、做扎实，让 MicroClaw 成为别人做比较时绕不开的参照。
