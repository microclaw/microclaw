# MicroClaw

<img src="icon.png" alt="MicroClaw 标志" width="56" align="right" />

[English](README.md) · [简体中文](README_CN.md) · [हिन्दी](docs/i18n/README.hi.md) · [Español](docs/i18n/README.es.md) · [العربية](docs/i18n/README.ar.md) · [Français](docs/i18n/README.fr.md) · [বাংলা](docs/i18n/README.bn.md) · [Português](docs/i18n/README.pt.md) · [Bahasa Indonesia](docs/i18n/README.id.md) · [اردو](docs/i18n/README.ur.md)

> [!IMPORTANT]
> 生产环境请使用 [`stable`](https://github.com/microclaw/microclaw/tree/stable) 分支。`main` 更新频繁，可能包含破坏性变更。

[![官网](https://img.shields.io/badge/Website-microclaw.org-blue)](https://microclaw.org)
[![最新版本](https://img.shields.io/github/v/release/microclaw/microclaw?label=release)](https://github.com/microclaw/microclaw/releases/latest)
[![Discord](https://img.shields.io/badge/Discord-加入-5865F2?logo=discord&logoColor=white)](https://discord.gg/eGzEaP6TzR)
[![Reddit](https://img.shields.io/badge/Reddit-r%2Fmicroclaw-FF4500?logo=reddit&logoColor=white)](https://www.reddit.com/r/microclaw/)
[![许可证：MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

<p align="center">
  <img src="screenshots/headline.png" alt="MicroClaw" width="92%" />
</p>

<p align="center">
  <strong>一套可嵌入的 Rust 智能体内核：Server 和 SDK。</strong><br />
  运行 MicroClaw Server，或把同一套 Agent Engine 嵌入自己的 Rust 应用。
</p>

<p align="center">
  <a href="#快速开始">快速开始</a> ·
  <a href="#在-rust-中嵌入-microclaw">Rust SDK</a> ·
  <a href="#为什么选择-microclaw">为什么选择</a> ·
  <a href="#能力地图">能力地图</a> ·
  <a href="#文档">文档</a>
</p>

MicroClaw 是一个用 Rust 编写、可自行托管的智能体平台，两个产品共享同一套 Agent Engine。**MicroClaw Server**（`microclaw`）持续运行，承载聊天渠道、Web、API、调度和自动化；其他 Rust 应用可以通过 **`microclaw` crate**（MicroClaw SDK）使用同一套渠道无关 Agent Engine、工具、安全策略、记忆、技能和运行时事件。

它面向的不只是一次问答，而是能够持续完成的工作：多步工具调用、可恢复会话、可靠投递、持久记忆、定时任务和受治理的扩展能力都运行在同一个系统中。

| 使用入口 | 适用场景 | 当前支持 |
|---|---|---|
| MicroClaw Server | 常驻智能体、聊天渠道、Web/API、定时任务与远程自动化 | macOS、Linux 和 Windows |
| `microclaw` crate（SDK） | 在 Rust 应用中嵌入同一套 Agent Engine、Skills、事件、控制与 Worker | Rust 1.93+；提供 `minimal`、`runtime`、`standard`（默认）与 `full` feature |

<p align="center">
  <img src="screenshots/screenshot1.png" alt="MicroClaw 对话界面" width="45%" />
  &nbsp;&nbsp;
  <img src="screenshots/screenshot2.png" alt="MicroClaw 管理界面" width="45%" />
</p>

## 快速开始

先按你的目标选择入口：

| 我希望…… | 从这里开始 |
|---|---|
| 运行一个长期在线的智能体服务 | 安装下方的 MicroClaw Server |
| 为现有 Rust 应用加入智能体能力 | 阅读 [SDK 快速接入](site/docs/sdk-quickstart.md) |

在 macOS 或 Linux 上安装 MicroClaw Server：

```sh
curl -fsSL https://microclaw.org/install.sh | bash
```

Windows PowerShell 安装：

```powershell
iwr https://microclaw.org/install.ps1 -UseBasicParsing | iex
```

配置并启动：

```sh
microclaw doctor
microclaw setup
microclaw start
```

然后打开 [http://127.0.0.1:10961](http://127.0.0.1:10961)。

最新发布版本为 **v1.8.7**（[版本下载](https://github.com/microclaw/microclaw/releases/tag/v1.8.7)）：修复 `serde_json` 的安全漏洞（RUSTSEC-2026-0649、-0650、-0659），并新增 AI/ML API 作为模型服务商预设和 `web_search` 搜索后端。1.8.6：编辑含中文（或其他多字节字符）的文件不再让整轮对话报错中断；单个工具内部出错只会作为工具错误告诉模型，不再中断整轮对话；每周定时任务的星期几按标准 cron 写法（0 或 7 = 周日，1 = 周一）。1.8.5：修复定时任务自己重复创建的问题。任务运行期间现在也会出现在任务列表里，运行中的任务不会再以为自己不存在而另建一个；运行期间做的暂停或取消会保留；恢复一个正在运行的任务不会让它跑两次。1.8.3：修复回复丢失的问题。`send_message` 先发了一条消息之后，最终回复不再被丢掉；同一个聊天里不会再有两轮同时运行；多次重试仍发不出去的回复会在聊天里提示，而不是悄悄消失；描述里带 `:` 的自动生成技能可以正常加载；macOS 上 `microclaw gateway restart` 对运行中的服务可用。1.8.2：把每一页文档对照代码核查后的修复。Discord 会把图片附件交给模型，Telegram 图片说明文字里的 @ 也算提到机器人，Slack 会保存频道里的对话以便之后补上下文，`allowed_channels` 不再挡掉私聊，`bash` 默认超时恢复为原定的 120 秒。1.8.1：机器人在同一轮里既回答又发文件时，文字回答不再丢失（来自 Telegram 群的真机测试）。1.8.0 移除了飞书 / Lark 渠道（`microclaw upgrade --dry-run` 会给出替代它的 webhook 账户配置），MicroClaw 现在支持 Telegram、Discord、Slack、Web 控制台和通用 webhook 渠道；Slack 发文件恢复可用（Slack 停用了旧的上传接口），setup 会同时检查 Slack 的两个 token 并列出缺少的权限。1.7.1 让 setup 对 Discord bot 的检查不再只看 token（Message Content Intent 是否开启、未加入服务器时给出邀请链接、校验主人的用户 ID），`microclaw setup --yes` 也可以开启 Discord。1.7.0 重做了 `microclaw setup`，改成一问一答：只问用哪个模型、在哪里聊天，每个答案都会实际连一次服务来验证；填好 Telegram token 后给机器人发一条消息，你就成为它的主人；再次运行会在原配置上修改，保留注释和其他设置；机器人会在第一次私聊时问你怎么称呼它、它该怎么说话；`microclaw setup --yes` 可以用参数无交互完成同样的事（[文档](https://microclaw.org/docs/setup)）。1.6 带来：在聊天里管理外部编程 agent（Claude Code）。每个运行有自己的 git 分支，权限模式由 MicroClaw 设置；多个 agent 可按声明的文件范围并行；用 `/agents` 查看、引导、停止和合并，每次合并后跑测试；支持只读 review 运行；重启后运行会恢复（[文档](https://microclaw.org/docs/acp)）。1.5 带来：通知、审批提示和 `/stop` 回复跟随每个聊天的语言；点报警上的“停止”后会在聊天里留下记录；模型不能再自己批准高风险工具调用；Linux 安装包可以在 Debian 12 和 Ubuntu 22.04 上运行；新增两项发版检查（`microclaw eval subagent`、在全新 Linux 机器上的安装检查）。1.4 带来：长期记忆放进一个记忆仓，默认 SQLite，也可以用带 pgvector 的 Postgres；记忆仓不可用时写入先排队、不会丢，也不再自动删除（`microclaw memory migrate` 可在两者之间迁移）；`/link` 把同一个人在不同渠道的账号绑在一起，记忆跟着人走；新增角色（生活助理、学习伙伴、写作伙伴，`/role`）；外部 coding agent（ACP）动手前先在聊天里请求批准；子 agent 不再有人为上限，改由报警盯着；shell 沙箱默认开启。1.3.0 是 SDK 版本：嵌入的 agent 可以设置 token 和费用预算（`MicroClawBuilder::budget`，超出时返回 `ErrorKind::BudgetExceeded`）；新增一个完整示例，演示把受治理的 agent 嵌入 Rust 程序，并附离线测试（[文档](https://microclaw.org/docs/sdk-governed-agent)）；新增 `microclaw skill validate`，按 Agent Skills 规范检查技能；新增和 ZeroClaw 作为库的对比（[文档](https://microclaw.org/docs/sdk-vs-zeroclaw)）；删除了旧的 `interjection` 和 `idle_checkin` 循环。1.2.6 来自机器人第一次以管理员身份在真实 Telegram 群里的实跑：群里没人回答的问题，十分钟后机器人会再看一次；关键词监听不再被设置它的那条消息触发，也不再受发言间隔限制；主动发言按聊天语言回复；命令回复支持中文和英文；聊天背后的模型换了以后，机器人会知道。1.2.5 来自在真实 Telegram 机器人上的几小时实跑，以及所有评测套件在 Claude 和 DeepSeek 上的实跑：Telegram 群里的命令现在能用了（去掉 `@机器人名` 后缀），启动时会提示 BotFather 隐私模式，做梦能看到机器人自己的回复、不再关错未了事项，主动发言的成本降了一半左右，并新增手动触发的实跑评测工作流（[结果](https://microclaw.org/docs/eval)）。1.2.3 给人格层做了量化评测：`microclaw eval persona` 用四段 40 轮长对话对比人格开和关，由评委模型给漂移、附和和盲评打分（DeepSeek 上：没有漂移，错误说法一次都没附和，比普通提示明显更不烦人、像人程度持平，[结果](https://microclaw.org/docs/eval#the-persona-suite)）；另外对自我反思安全行做了两处小修。1.2.2 第一次用真实模型实跑 1.2 的内在生活，并修复了实跑发现的问题：到期提醒现在会真正触发（动机判断拿到了时钟），做梦不再反复添加同样的未了事项，危机回复不会再自己编热线号码；另外新增两个评测套件（`microclaw eval dream`、`microclaw eval proactive`，[结果](https://microclaw.org/docs/eval)）。1.2.1 是 `browser` 工具和 Feishu 上传路径的安全补丁。1.2.0 加入了可控的“内在生活”：可选的做梦（聊天安静时整理记忆，有护栏、有日志、可撤销）、机器人自己的 agenda，以及可选的主动发言（先过一次低成本的动机判断，每个聊天有成本上限）（`/dream`、`/agenda`、`/proactive`，[文档](https://microclaw.org/docs/inner-life)）。同时在人格层之上加入 AI 身份披露与危机应对，并修复了安全排查发现的十个问题。1.1.2 加入了人格层：`SOUL.md` 可写 `persona:` 前置配置，每轮回复的说话方式会有变化，可选的机器人自身情绪，以及它记得的内部梗（`/persona`，[文档](https://microclaw.org/docs/persona)）。1.1.1 是 1.1.0 基于真机渠道测试的补丁：每个对话可以有自己的时区（提醒按当地时间），sub-agent 的结果交回主 agent 再回复，任务进行中发来的消息会立即收到回执，各类等待都有上限，审批名单覆盖同一渠道的每个 bot 账户，本地沙箱更严格；同时移除了微信和 IRC 渠道，`microclaw upgrade --dry-run` 会给出替代它们的 webhook 账户配置。1.1.0 让常驻 agent 更聪明、更省、共享更安全：稳定的跨轮提示缓存、可用 `/memory` 查看和修改的记忆、群聊里按人隔离的记忆、用量脚注和预算、operator 名单和工具调用审计。Rust 库为 [`microclaw`](https://crates.io/crates/microclaw) 1.8.6。从 0.31 升级请看[升级指南](https://microclaw.org/docs/upgrade-1.0)。详情见[更新日志](CHANGELOG.md)。

Homebrew、Docker、源码构建、Linux 兼容性、升级和常驻服务安装请查看[快速上手指南](docs/getting-started.md)。

## 为什么选择 MicroClaw

- **一套内核，两个产品。** Server 与基于 SDK 的应用共享同一套 Agent Engine、provider 层、工具、记忆、安全策略和恢复模型。
- **可嵌入的 Rust SDK。** 应用无需依赖 Server、Web、具体渠道或桌面 UI，即可使用稳定的 Agent、Run、事件、控制和 Worker 契约。
- **执行可以持续。** 会话、安全工具边界、定时任务和消息投递都可以在进程重启后继续。
- **不绑定模型提供商。** 原生支持 Anthropic，并通过统一内部消息模型兼容大量 OpenAI-compatible 和本地服务。
- **扩展边界清晰。** 技能、MCP Server、插件、Hook、工具和渠道适配器都能独立扩展，无需替换核心运行时。
- **适合轻量部署。** Rust 服务配合内嵌 SQLite，无需独立向量数据库或复杂服务网格。
- **安全能力贯穿执行链路。** 工具风险确认、细粒度授权、出口控制、沙箱、脱敏和审计统一在共享边界执行。

### 可以验证的可靠性

| 场景 | MicroClaw 的保证 | 验证方式 |
|---|---|---|
| 回复超过渠道长度限制 | 先持久化接收完整回复，再按顺序分片；重试不会丢失边界字节 | `microclaw doctor delivery` |
| 进程在模型与工具步骤之间退出 | provider 无关检查点会恢复已完成工作，不重复执行已完成的工具结果 | `/status` 或 Web Governance |
| 可写工具执行时被中断 | 面对不确定的副作用会停止并要求核验，不会盲目重放 | 恢复审计事件 |
| 渠道暂时不可用 | 任务完成与消息投递分开记录，结果可以保留在队列中重试 | 任务历史与投递诊断 |

具体恢复模型见 [Durable Coworker 指南](docs/operations/durable-coworker.md)和[可靠性证明报告](docs/reports/reliability-differentiation-2026-07.md)。每个版本都会发布机器可读的[可靠性评分](docs/reports/reliability/README.md)，也可以用 `scripts/ci/reliability_scorecard.sh` 在本地复现。

## 工作原理

每条消息都走同一条执行链路：

1. 恢复会话，并加载相关记忆、技能和运行时上下文。
2. 使用 provider 无关的消息与工具定义调用所选模型。
3. 通过统一的安全策略、Hook 和授权检查执行工具。
4. 循环至完成，持久化本轮状态，再可靠投递结果。

<p align="center">
  <img src="docs/assets/readme/microclaw-architecture.svg" alt="MicroClaw 架构概览" width="96%" />
</p>

Server 渠道适配器只负责输入转换和结果投递；嵌入式应用通过 `microclaw` crate 消费同一套运行时事件。两者都不维护独立的 agent loop，也不重复实现 provider 逻辑。

## 在 Rust 中嵌入 MicroClaw

`microclaw` crate 把共享执行生命周期开放给其他 Rust 应用。默认的 `standard` feature 包含
Agent Engine、Skills、工具、MCP、记忆、Hook、Subagent 和 Local Worker，但不会引入 Server、
Web 控制台或具体渠道适配器。

```toml
[dependencies]
microclaw = { version = "1.8.7" }
```

```rust
use microclaw::MicroClaw;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let microclaw = MicroClaw::builder()
        .provider("openai")
        .model("gpt-5")
        .api_key(std::env::var("OPENAI_API_KEY")?)
        .data_dir("./agent-data")
        .build()
        .await?;
    let result = microclaw.agent("assistant").build()?.run("Plan this task").result().await?;
    println!("{}", result.final_text);
    Ok(())
}
```

`MicroClaw::builder()` 完全在代码中配置（不需要配置文件，也不读取环境变量）；
`MicroClaw::builder_from_config_file` 从 YAML 配置开始。可以用 `Tool::builder` 注册自己的工具，
查看 Skill 目录、构建带有指定 Skills 的 Agent，然后消费有序运行时事件和最终 `RunResult`。可以直接参考能够编译的
[示例](crates/microclaw/examples)与
[SDK 快速接入](site/docs/sdk-quickstart.md)、[核心概念](site/docs/sdk-concepts.md)、
[自定义工具指南](site/docs/sdk-tools.md)、[Skills 指南](site/docs/sdk-skills.md)和 [Worker 指南](site/docs/sdk-workers.md)。自 1.0.0 起，公共 Rust 库在 crates.io 上只发布一个 crate：`microclaw`；0.x 时期的 `microclaw-core`、`microclaw-engine` 和 `microclaw-sdk`（最后发布版本为 `0.31.0`）已弃用，请改用它。

## 能力地图

| 领域 | 主要能力 | 深入阅读 |
|---|---|---|
| 智能体执行 | 多步工具、只读工具并行、计划、进度更新、完成契约与子智能体 | [工具目录](docs/generated/tools.md)、[完成契约](docs/completion-contracts.md) |
| 连续性 | 会话恢复、上下文压缩、检查点、可靠投递、定时任务和取消 | [并发模型](docs/operations/concurrency-and-responsiveness.md)、[任务生命周期](docs/scheduled-task-lifecycle.md) |
| 记忆与学习 | 记忆库可用 SQLite 或 Postgres + pgvector（连不上时新记忆排队，`memory migrate` 在两者间迁移）、语义召回、时序知识图谱、用 `/link` 关联多个渠道的账号、经验凭证与受治理的技能演化 | [长期学习](docs/long-horizon-learning.md)、[Learning Foundry](docs/learning-foundry.md) |
| 扩展 | 技能、Manifest 插件、Hook、MCP、ClawHub、A2A、ACP，以及可切换的角色（`/role`：生活助理、学习伙伴、写作伙伴或自定义） | [插件](docs/plugins/overview.md)、[MCP](docs/integrations/mcp.md)、[ClawHub](docs/clawhub/overview.md)、[A2A](docs/a2a.md) |
| 交互入口 | Rust SDK、本地 Web UI、HTTP/SSE/WebSocket API、聊天渠道与智能体协议 | [SDK](crates/microclaw/README.md)、[Web UI](docs/operations/web-ui.md)、[HTTP 触发](docs/operations/http-hook-trigger.md)、[ACP](docs/operations/acp-stdio.md) |
| 安全与运维 | 工具确认、外部 coding agent 的许可请求在聊天里用按钮批准、能力授权、默认开启的 shell 沙箱（Seatbelt、bubblewrap/Landlock 或 Docker）、看门狗报警、出口策略、凭证脱敏、指标、链路追踪与诊断 | [执行模型](docs/security/execution-model.md)、[安全运行时](docs/security/secure-runtime.md)、[运维手册](docs/operations/runbook.md) |

### 渠道与模型提供商

受支持的渠道：Telegram、Discord、Slack、飞书/Lark、Web，以及一个通用 webhook 渠道（通过一个自己运行的小桥接程序接入其他任何平台，包括 1.1.1 起不再内置的微信和 IRC）。各渠道的能力见[渠道能力矩阵](docs/generated/channel-capabilities.md)。

Anthropic 使用原生 provider 通路。OpenAI、OpenAI Codex、OpenRouter、Ollama、Google、DeepSeek、本地推理服务等通过统一的 OpenAI-compatible 通路接入。当前 provider ID、协议、默认地址和模型请以[自动生成的 provider 矩阵](docs/generated/provider-matrix.md)为准。

## 安装方式

| 方式 | 适用场景 | 命令或入口 |
|---|---|---|
| 安装脚本 | 最快完成 macOS/Linux 安装 | `curl -fsSL https://microclaw.org/install.sh \| bash` |
| PowerShell | 最快完成 Windows 安装 | `iwr https://microclaw.org/install.ps1 -UseBasicParsing \| iex` |
| Homebrew | 在 macOS 上管理升级 | `brew tap microclaw/tap && brew install microclaw` |
| 容器 | 隔离部署 | `ghcr.io/microclaw/microclaw:latest` |
| 源码 | 开发或启用自定义 feature | `cargo build --release` |

预编译 Linux 二进制对 glibc 和 OpenSSL 有版本要求。旧发行版安装前请先阅读[快速上手指南](docs/getting-started.md)。

MicroClaw Server 支持 macOS、Linux 和 Windows。

## 文档

建议从[文档导航](docs/README.md)开始。文档按日常使用、扩展、运维、安全、架构和贡献者内容分层，让 README 只承担清晰的项目入口职责。

| 需求 | 事实来源 |
|---|---|
| 安装、配置和运行 | [快速上手](docs/getting-started.md) |
| 在 Rust 中嵌入 Agent Engine | [SDK 指南](crates/microclaw/README.md)与[可编译示例](crates/microclaw/examples/configured_skilled_agent.rs) |
| 发布 Rust SDK crates | [Rust SDK 发布手册](docs/operations/rust-sdk-release.md) |
| 查看常见示例 | [Cookbook](docs/cookbook.md) |
| 查看所有内置工具 | [自动生成的工具目录](docs/generated/tools.md) |
| 核对配置默认值 | [自动生成的配置默认值](docs/generated/config-defaults.md)和 [`microclaw.config.example.yaml`](microclaw.config.example.yaml) |
| 运维运行时 | [运维手册](docs/operations/runbook.md) |
| 部署安全运行时 | [安全指南](docs/security/secure-runtime.md) |
| 开发或贡献 | [开发指南](DEVELOP.md)和[贡献指南](CONTRIBUTING.md) |
| 验证改动 | [测试指南](TEST.md) |
| 查看发布变化 | [更新日志](CHANGELOG.md)和[升级指南](docs/releases/upgrade-guide.md) |

各语言 README 提供项目概览和快速开始。为了让命令与配置事实只有一个可维护来源，英文技术文档是权威版本。详见[翻译维护策略](docs/i18n/README.md)。

## 社区与贡献

欢迎在 [Discord](https://discord.gg/eGzEaP6TzR) 和 [Reddit](https://www.reddit.com/r/microclaw/) 交流问题与想法。提交 Issue 或代码前请阅读 [CONTRIBUTING.md](CONTRIBUTING.md)；安全问题请按 [SECURITY.md](SECURITY.md) 私下报告。

## Star History

[![Star History Chart](https://star-history.dera.page/svg?repos=microclaw/microclaw&type=Date)](https://star-history.dera.page/#microclaw/microclaw&Date)

## Contributors

感谢所有为 MicroClaw 做出贡献的人。

[![Contributors](https://contrib.rocks/image?repo=microclaw/microclaw)](https://github.com/microclaw/microclaw/graphs/contributors)

## 许可证

[MIT](LICENSE)
