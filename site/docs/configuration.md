---
id: configuration
title: Configuration
sidebar_position: 4
---

All configuration is via `microclaw.config.yaml` (or `.yml`; `MICROCLAW_CONFIG` or `--config <path>` names another file).

The file starts with `version: 1`. A key MicroClaw does not know, top-level or nested, is a load error that names the key and the closest valid one; `microclaw config check` validates a file without starting anything. Channel settings live under `channels.<name>.*`. The 0.31 flat keys (`telegram_bot_token`, `bot_username`, `allowed_groups`, `discord_bot_token`, `discord_allowed_channels`, `discord_no_mention`, `llm_providers`) load only from a file without `version` and are moved by `microclaw upgrade --migrate` (see [Upgrading to 1.0](./upgrade-1.0#config-keys)).

For anti-drift defaults, use [Generated Config Defaults](./generated-config-defaults) and [Generated Provider Matrix](./generated-provider-matrix), produced from code by `scripts/generate_docs_artifacts.mjs`.

Which providers were tested against a release, and how to test yours with your own key, is on the [Provider Regression Matrix](./provider-matrix) page (`microclaw canary providers`).

## Required

| Key | Description |
|---|---|
| `api_key` | LLM API key (`ollama` can be empty; `openai-codex` supports OAuth or `api_key`) |

At runtime, at least one channel must be enabled:
- Telegram (`channels.telegram.accounts.<id>.bot_token`)
- Discord (`channels.discord.accounts.<id>.bot_token`)
- Slack (per-account tokens under `channels.slack.accounts.<id>`)
- Generic webhook (`channels.webhook.accounts.<name>` with `token` and `outbound_url` or `outbound_command`)
- Web UI (`web_enabled: true`, the default, or a `channels.web` section)

A config that still has a removed channel section (`feishu`, `weixin`, `irc`, `dingtalk`, `qq`, `whatsapp`, `signal`, `nostr`, `email`, `imessage`, `matrix`) does not load; `microclaw upgrade --dry-run` prints the `channels.webhook.accounts.<name>` block to start from.

## Optional

| Key | Default | Description |
|---|---|---|
| `channels.telegram.default_account` | unset | Default Telegram account ID in multi-account mode. If unset, uses `default` when present, otherwise first account key (sorted) |
| `channels.telegram.provider_preset` | unset | Optional Telegram channel-level provider profile override |
| `channels.telegram.accounts.<id>.bot_token` | unset | Telegram bot token for a specific account (recommended multi-account mode) |
| `channels.telegram.accounts.<id>.bot_username` | unset | Telegram username for a specific account (without `@`) |
| `channels.telegram.accounts.<id>.provider_preset` | unset | Optional per-bot provider profile override for this Telegram account |
| `channels.telegram.accounts.<id>.model` | unset | Optional per-bot model override for this Telegram account |
| `channels.telegram.accounts.<id>.soul_path` | unset | Optional per-bot SOUL file path for this Telegram account |
| `channels.telegram.topic_routing.enabled` | `false` | If true, Telegram forum topics are routed as separate chats via `external_chat_id=<chat_id>:<thread_id>` |
| `channels.telegram.accounts.<id>.topic_routing.enabled` | inherit channel-level | Optional per-account override for Telegram topic routing |
| `channels.telegram.accounts.<id>.allowed_groups` | `[]` | Optional Telegram group allowlist scoped to that account |
| `channels.telegram.allowed_user_ids` | `[]` | Optional Telegram private-chat sender allowlist at channel scope |
| `channels.telegram.accounts.<id>.allowed_user_ids` | `[]` | Optional Telegram private-chat sender allowlist scoped to that account (merged with channel scope) |
| `channels.discord.default_account` | unset | Default Discord account ID in multi-account mode. If unset, uses `default` when present, otherwise first account key (sorted) |
| `channels.discord.provider_preset` | unset | Optional Discord channel-level provider profile override |
| `channels.discord.accounts.<id>.bot_token` | unset | Discord bot token for a specific account |
| `channels.discord.accounts.<id>.allowed_channels` | `[]` | Optional Discord server-channel allowlist scoped to that account (direct messages always pass) |
| `channels.discord.accounts.<id>.no_mention` | `false` | If true, that Discord account replies in guild channels without mention |
| `channels.discord.accounts.<id>.provider_preset` | unset | Optional per-bot provider profile override for this Discord account |
| `channels.discord.accounts.<id>.model` | unset | Optional per-bot model override for this Discord account |
| `channels.discord.accounts.<id>.soul_path` | unset | Optional per-bot SOUL file path for this Discord account |
| `allow_group_slash_without_mention` | `false` | If true, group/server/channel slash commands can run without @mention (default remains mention-gated in groups/channels) |
| `channels.slack.default_account` | unset | Default Slack account ID in multi-account mode |
| `channels.slack.accounts.<id>.bot_token` | unset | Slack bot token for a specific account |
| `channels.slack.accounts.<id>.app_token` | unset | Slack app token (Socket Mode) for a specific account |
| `channels.slack.accounts.<id>.allowed_channels` | `[]` | Optional Slack channel allowlist scoped to that account (direct messages always pass) |
| `channels.slack.accounts.<id>.model` | unset | Optional per-bot model override for this Slack account |
| `channels.slack.accounts.<id>.soul_path` | unset | Optional per-bot SOUL file path for this Slack account |
| `channels.<name>.bot_username` | unset | Bot username on that channel (also `channels.<name>.accounts.<id>.bot_username`). There is no global `bot_username` any more |
| `web_enabled` | `true` | Enable local Web UI channel |
| `web_host` | `127.0.0.1` | Address the Web UI and HTTP API bind to |
| `web_port` | `10961` | Port of the Web UI and HTTP API |
| `llm_provider` | `anthropic` | Global main LLM provider profile. Built-ins include `anthropic`, `openai`, `google`, `aliyun-bailian`, `nvidia`, `openrouter`, `ollama`, and `custom` |
| `model` | provider-specific | Model name |
| `provider_presets.<id>` | `{}` | Optional reusable provider profiles for channel/bot overrides. Each profile can define `provider`, `api_key`, `llm_base_url`, `llm_user_agent`, `default_model`, and `show_thinking` |
| `show_thinking` | `false` | Show model reasoning/thinking text in channel output when the selected provider/profile supports it |
| `llm_base_url` | provider preset default | Optional custom base URL |
| `llm_connect_timeout_secs` | `30` | Seconds to wait for a connection to the model provider (`0` = no limit) |
| `llm_stream_idle_timeout_secs` | `180` | A streaming model call that receives no data for this long ends with a retryable error instead of hanging the chat (`0` = no limit) |
| `llm_request_timeout_secs` | `600` | Wall-clock limit of one non-streaming model call (`0` = no limit) |
| `max_bash_timeout_secs` | `600` | Upper bound for the `timeout_secs` the model asks `bash` for; a configured bash timeout (`tool_timeout_overrides.bash` / `default_tool_timeout_secs`) above it is kept |
| `queued_message_ack` | `true` | On chat channels, a message that has to wait behind a running turn gets one short notice per turn ("still working on the previous message"), in the chat's language (Chinese or English) |
| `openai_compat_body_overrides` | `{}` | Global request-body overrides for OpenAI-compatible providers (`openai`, `openrouter`, `deepseek`, `ollama`, etc.) |
| `openai_compat_body_overrides_by_provider` | `{}` | Provider-specific OpenAI-compatible request-body overrides (keyed by provider name, case-insensitive) |
| `openai_compat_body_overrides_by_model` | `{}` | Model-specific OpenAI-compatible request-body overrides (keyed by exact model name) |
| `data_dir` | `~/.microclaw` | Data root (`runtime` data in `data_dir/runtime`, skills in `data_dir/skills`) |
| `working_dir` | `~/.microclaw/working_dir` | Default working directory for `bash/read_file/write_file/edit_file/glob/grep`; relative paths resolve from here |
| `override_timezone` | unset | Optional IANA timezone override (for example `Asia/Shanghai`). Default behavior uses detected system timezone; override is applied only when this field is set. |
| `working_dir_isolation` | `chat` | Working directory isolation mode for `bash/read_file/write_file/edit_file/glob/grep`: `shared` uses `working_dir/shared`, `chat` isolates each chat under `working_dir/chat/<channel>/<chat_id>` |
| `high_risk_tool_user_confirmation_required` | `true` | Require explicit user confirmation before high-risk tool execution (for example `bash`) |
| `approval_channels` | `["web"]` | Channels whose callers need a person to approve high-risk tools (control chats always do) |
| `read_only_subagent_channels` | `[]` | Channels whose sub-agents are limited to read-only tools |
| `user_message_language` | `auto` | Language of approval prompts, alerts and other notices: `auto` (Chinese in a chat whose people write Chinese, English elsewhere), `en`, `zh`, `bilingual` |
| `sandbox.mode` | `auto` | Bash execution mode: `auto` uses the local OS sandbox when this machine has one, else runs on the host with a startup warning; `all` always sandboxes (container or local OS sandbox); `off` runs on the host |
| `sandbox.unsandboxed_requests` | `approval` | What happens when the model asks to run one command outside the sandbox (bash `sandbox: false`): `approval` (a person approves each), `allow`, `deny` |
| `sandbox.backend` | `auto` | Sandbox backend: `auto` (Docker when it runs, else the local OS sandbox), `docker`, `podman`, `local` (bubblewrap/Landlock on Linux, Seatbelt on macOS; see [Sandbox](#sandbox)), `mxc` (Windows only, a separate opt-in that `auto` never picks; see [MXC on Windows](#mxc-on-windows-backend-mxc)) |
| `sandbox.writable_roots` | `[]` | Local OS sandbox: extra directories commands may write, besides the working directory, the temp directory and common tool caches |
| `sandbox.credential_env_allowlist` | `[]` | Exact names of credential-like environment variables that sandboxed commands still receive (both backends) |
| `sandbox.image` | `ubuntu:25.10` | Base image used for sandbox containers |
| `sandbox.container_prefix` | `microclaw-sandbox` | Prefix for sandbox container names |
| `sandbox.security_profile` | `hardened` | Sandbox privilege profile: `hardened` (`--cap-drop ALL --security-opt no-new-privileges`), `standard` (default container caps), `privileged` (`--privileged`) |
| `sandbox.cap_add` | `[]` | Optional extra Linux capabilities added with `--cap-add` (applies to `hardened` and `standard`) |
| `sandbox.no_network` | `true` | If true, sandboxed commands have no network: containers run with `--network=none`; the local sandbox unshares the network (bubblewrap), denies it and DNS (Seatbelt) or blocks TCP (Landlock, newer kernels) |
| `sandbox.require_runtime` | `true` | If true and no sandbox can run while `sandbox.mode=all`, commands fail fast instead of running on the host; with `false` they run on the host, a warning is logged at startup and each result carries a notice. With `sandbox.backend=mxc`, commands are refused in that case whatever this says |
| `sandbox.mount_allowlist_path` | unset | Optional external mount allowlist file (one allowed root path per line) |
| `max_tokens` | `8192` | Max tokens per LLM response |
| `max_tool_iterations` | `0` | Most model calls in one turn; `0` = no limit (the watchdog, `alerts.*`, reports runaway loops and token burn instead) |
| `max_document_size_mb` | `100` | Maximum allowed inbound Telegram document size (files above limit are rejected with a hint message) |
| `max_history_messages` | `50` | Number of recent messages sent as context |
| `control_chat_ids` | `[]` | Chat IDs allowed to perform cross-chat tool actions |
| `plugins.enabled` | `true` | Enable plugin manifest loading and plugin command/tool/context runtime |
| `plugins.dir` | `<data_dir>/plugins` | Optional plugin manifest directory override |
| `max_session_messages` | `40` | Message threshold that triggers context compaction (`0`: compact by tokens only) |
| `compact_keep_recent` | `20` | Number of recent messages kept verbatim during compaction |
| `compact_keep_recent_tokens` | `0` | When > 0, keep roughly this many tokens of recent conversation verbatim instead of `compact_keep_recent` messages |
| `model_context_window` | `200000` | Context window in tokens; when left at the default, known models are looked up by name |
| `model_context_windows` | `{}` | Per-model context windows, e.g. `{my-local-model: 32768}` |
| `context_pressure_compact_pct` | `80` | Compact automatically when the conversation reaches this share of the usable window (at most 90) |
| `auto_compact` | `true` | Automatic compaction on/off (manual `/compact` keeps working) |
| `prune_protect_tokens` | `40000` | Before summarizing, older tool outputs are cleared; the newest this many tokens of tool output stay |
| `prune_minimum_tokens` | `20000` | Clear old tool outputs only when that frees at least this many tokens |
| `compact_instructions` | unset | Extra instructions for compaction summaries |
| `context_budget_hint` | `false` | Tell the model on every request how full its context is (on in coding workspaces) |
| `explore_tool` | `false` | Offer the read-only `explore` helper (on in coding workspaces) |
| `project_agents_dir` | unset | Directory of agent definitions (`<name>.md`) offered to `explore` |
| `context_tools` | `false` | Offer the experimental `context_note` / `rewind_context` tools |
| `anthropic_context_editing` | `false` | Anthropic only: let the API clear old tool results server-side (context editing, beta) in addition to local compaction |
| `anthropic_prompt_cache_enabled` | `true` | Add up to 4 `cache_control` breakpoints (system + last 3 messages) to every Anthropic request so multi-turn chats hit the prompt cache. Anthropic-only; OpenAI-compat path is untouched. |
| `anthropic_prompt_cache_ttl` | `"5m"` | Cache TTL marker for the breakpoints. `"5m"` (default) or `"1h"`; `"1h"` requires extended-cache opt-in on the API key. |
| `system_prompt_time_detail` | `"date"` | How much live time detail the system prompt carries. `"none"`, `"date"` (default, stable for a whole local day), or `"full"`. Per-turn data (live clock, query-matched memories, ranked skills, mood) is delivered in a transient `<turn_context>` block attached to the latest user message (never persisted) so the system prompt and the earlier history stay cacheable. |
| `checkpoints_enabled` | `false` | Snapshot the chat's working directory into a shadow git repo under `<data_dir>/checkpoints/<hash>/` at the start of every agent turn. Required for `/rewind`. Needs `git` on PATH. |
| `reflector_enabled` | `true` | Enable the background memory reflector (see [Memory System](./memory)) |
| `reflector_interval_mins` | `15` | How often the reflector runs (minutes) |
| `memory_token_budget` | `1500` | Estimated token budget for layered structured-memory injection (L0+L1+L2) |
| `memory_l0_identity_pct` | `20` | Percentage of `memory_token_budget` reserved for L0 identity (`PROFILE`) memories |
| `memory_l1_essential_pct` | `30` | Percentage of `memory_token_budget` reserved for L1 essential high-confidence memories |
| `memory_max_entries_per_chat` | `200` | Max active structured memories per chat (`0` = unlimited) |
| `memory_max_global_entries` | `500` | Max active global structured memories (`0` = unlimited) |
| `kg_max_triples_per_chat` | `1000` | Max active knowledge-graph triples per chat (`0` = unlimited) |
| `skill_review_min_tool_calls` | `5` | Enables post-reflector autonomous skill review when tool-call count threshold is met (`0` disables) |
| `subagents.max_concurrent` | `8` | Maximum number of active sub-agent runs across the runtime |
| `subagents.max_active_per_chat` | `8` | Maximum number of active sub-agent runs allowed per chat |
| `subagents.stall_timeout_secs` | `600` | A run with no model reply and no finished tool call for this long is stalled: an alert goes out, and after twice this long the run is cancelled. `0` disables the check. There is no limit on steps, tokens or total time (`run_timeout_secs`, `max_tokens_per_run`, `max_children_per_run` and `orchestrate_max_workers` were removed in 1.4) |
| `subagents.max_spawn_depth` | `2` | Maximum recursive sub-agent depth |
| `subagents.announce_relay_interval_secs` | `15` | Polling interval for retrying pending completion notices back to parent chats |
| `subagents.report_to_parent` | `true` | When a top-level run ends (completed, failed, timed out or cancelled), hand a labelled, clipped result (`[sub-agent <label> finished: <status>]`) to the chat's main agent as a follow-up message — folded into a running turn, or answered by a turn of its own — so the main agent writes the reply, delivered like any other (usage footer, outbox). The turn acts for the person who started the run. Runs stopped with `/stop` and runs a `subagents_orchestrate wait=true` call collects itself are not reported |
| `subagents.announce_to_chat` | `false` | Also post the raw sub-agent status notice (status, tokens, clipped result) straight into the parent chat |
| `subagents.thread_bound_routing_enabled` | `true` | Route thread replies to the currently focused sub-agent when supported |
| `subagents.acp.enabled` | `false` | Enable ACP-backed external subagent execution for `sessions_spawn(runtime="acp")` |
| `subagents.acp.command` | unset | Inline default ACP worker command used when no named target is selected |
| `subagents.acp.args` | `[]` | Argument list for the inline default ACP worker command |
| `subagents.acp.env` | `{}` | Extra environment variables for the inline default ACP worker |
| `subagents.acp.auto_approve` | `false` | `true` approves the inline default ACP worker's permission requests without asking; `false` sends each request to the run's chat (see [ACP](./acp#permission-requests-in-the-chat)) |
| `subagents.acp.default_target` | unset | Optional default named ACP worker target used by plain `runtime="acp"` |
| `subagents.acp.targets` | `{}` | Map of named ACP worker targets, each with `enabled`, `command`, `args`, `env`, `auto_approve`, `sandbox` and the keys below |
| `subagents.acp.targets.<name>.permission_mode` | unset | The agent's own permission mode, set on every new session (Claude Code: `default`, `acceptEdits`, `plan`, `auto`, `bypassPermissions`; Codex: `read-only`, `auto`, `full-access`). A run does not start when the agent does not offer it. Unset: the agent's starting mode (see [ACP](./acp#permission-mode)) |
| `subagents.acp.targets.<name>.read_only_mode` | `permission_mode` | Mode for read-only (review) runs |
| `subagents.acp.targets.<name>.repo` | unset | A git repository the agent works on: every run gets its own worktree under `<data_dir>/worktrees/` and its own branch `microclaw/<id>` |
| `subagents.acp.targets.<name>.test_command` | unset | Shell command run after each merged branch (`/agents merge`); a failure takes that merge back out. Runs on the host |
| `subagents.acp.targets.<name>.test_timeout_secs` | `1800` | Time limit for `test_command` |
| `subagents.acp.diff_in_chat` | `true` | Post a finished run's branch, change count and diff to the chat |
| `subagents.acp.resume_after_restart` | `true` | After a restart, continue external-agent runs in their saved session and worktree |
| `alerts.enabled` | `true` | Run the watchdog (stalled runs, token burn, restart storms, daily totals, memory store); see [Alerts](#alerts) |
| `alerts.interval_secs` | `60` | Seconds between watchdog polls (min 10) |
| `alerts.cooldown_secs` | `3600` | The same alert for the same chat is sent at most once per this many seconds; repeats are counted |
| `alerts.restart_storm_threshold` | `5` | Supervised-loop restarts within one poll interval that count as a storm |
| `alerts.tokens_per_minute` | `300000` | One chat's model tokens per minute (main turn and sub-agents together) that raise an alert |
| `alerts.daily_tokens` | `20000000` | All chats together per calendar day |
| `alerts.daily_cost_usd` | `20` | All chats together per day, for models with a known price |
| `alerts.webhook_url` | unset | Also POST every alert as JSON (`class`, `chat_id`, `run_id`, `message`, `generated_at`) |
| `memory.backend` | `sqlite` | Where long-term memory lives: `sqlite` (the local database) or `postgres` (see [Memory](./memory#memory-store)) |
| `memory.postgres.url` | unset | Postgres URL (`postgres://user:pass@host:5432/db`) or `env:NAME`; `sslmode=disable` connects without TLS |
| `embedding_provider` | unset | Runtime embedding provider (`openai` or `ollama`) for semantic memory; leave unset to disable |
| `embedding_api_key` | unset | API key for embedding provider (if required) |
| `embedding_base_url` | unset | Optional custom embedding API base URL |
| `embedding_model` | provider default | Embedding model name |
| `embedding_dim` | provider default | Embedding vector dimension used by sqlite-vec index |
| `channels.<name>.soul_path` | unset | Optional channel-level SOUL file path fallback |
| `soul_path` | unset | Path to a `SOUL.md` file that defines bot personality, voice, and values. If unset, checks `data_dir/SOUL.md` then `./SOUL.md` |

Path compatibility:
- If users already configured `data_dir` / `skills_dir` / `working_dir`, those values keep working unchanged.
- If not configured, defaults are `data_dir=~/.microclaw`, `skills_dir=<data_dir>/skills`, `working_dir=~/.microclaw/working_dir`.

## ACP-backed subagent targets

`subagents.acp` supports two patterns:

- inline default worker: configure `enabled`, `command`, and `args`
- named workers: configure `targets` and optionally `default_target`

Example:

```yaml
subagents:
  acp:
    enabled: true
    default_target: "reviewer"
    targets:
      reviewer:
        enabled: true
        command: codex
        args: ["--model", "gpt-5.4"]
      fast-fix:
        enabled: true
        command: codex
        args: ["--model", "gpt-5.3-codex"]
        auto_approve: false
```

Resolution order for `sessions_spawn(runtime="acp")`:

1. explicit `runtime_target`
2. `subagents.acp.default_target`
3. inline `subagents.acp.command`
4. the only enabled named target, if exactly one exists

If multiple named targets are enabled and no default is set, MicroClaw returns a configuration error and asks for `runtime_target`.

## OpenAI-compatible body overrides

Use these keys when a provider/model needs extra OpenAI-compatible request body parameters.

Merge order (later wins):
1. `openai_compat_body_overrides` (global)
2. `openai_compat_body_overrides_by_provider[llm_provider]`
3. `openai_compat_body_overrides_by_model[model]`

Set a value to `null` to remove that key from the outgoing JSON body.

```yaml
llm_provider: "deepseek"
model: "deepseek-chat"

openai_compat_body_overrides:
  temperature: 0.2
  max_tokens: 4096

openai_compat_body_overrides_by_provider:
  deepseek:
    top_p: null
    reasoning_effort: "high"

openai_compat_body_overrides_by_model:
  deepseek-chat:
    temperature: 0.0
```

Behavior details:
- provider keys are normalized to lowercase during config load
- model keys are trim-normalized and matched by exact model string
- runtime-controlled fields such as stream mode and tool payload can still be set by MicroClaw depending on request path

### With provider profiles

The global `llm_provider` + `api_key` + `model` act as the `main` profile.
If you need a channel or bot to use a different provider, key, base URL, or model, define a reusable `provider_presets.<id>` profile and point `channels.<name>.provider_preset` or `channels.<name>.accounts.<id>.provider_preset` at it.
`openai_compat_body_overrides_by_model` still matches against the effective model chosen by that profile.

For a single bot/account model override without changing the shared preset, set `channels.<name>.accounts.<id>.model`.
Slash commands follow the same scope: `/provider` and `/model` persist to the current bot/account fields, not to all bots sharing the same provider preset.

```yaml
llm_provider: "anthropic"
api_key: "sk-ant-..."
model: "claude-sonnet-4-5-20250929" # global main profile

provider_presets:
  ops-openrouter:
    provider: "openrouter"
    api_key: "sk-or-..."
    llm_base_url: "https://openrouter.ai/api/v1" # optional; defaults from provider matrix
    llm_user_agent: "microclaw-ops/1.0" # optional
    default_model: "openai/gpt-4o-mini"
    show_thinking: false
  deepseek-ops:
    provider: "deepseek"
    api_key: "sk-ds-..."
    default_model: "deepseek/deepseek-chat"

channels:
  telegram:
    provider_preset: "ops-openrouter"
    default_account: "main"
    accounts:
      main:
        enabled: true
        bot_token: "xxx"
      ops:
        enabled: true
        bot_token: "yyy"
        provider_preset: "deepseek-ops"
        model: "deepseek/deepseek-chat"

openai_compat_body_overrides:
  temperature: 0.2

openai_compat_body_overrides_by_model:
  "openai/gpt-4o-mini":
    temperature: 0.0
  "deepseek/deepseek-chat":
    top_p: null
    reasoning_effort: "high"
```

Notes:
- `llm_provider` + global `api_key` + `model` act as the `main` profile.
- `provider_presets` are the supported reusable LLM profile surface for channels/bots.
- `channels.<name>.accounts.<id>.model` is the bot/account-local model override surface.
- If two bots share the same model string, they share the same `by_model` override block.

## Alerts

The watchdog replaces fixed caps on sub-agents and turns: work runs as long
as it needs, and a person is told when something looks wrong. Alerts go to
the chat concerned and to the control chat (`task_failure_fallback_chat_id`,
else the first control chat); alerts not about one chat (runtime health,
daily totals, `memory_store`) go to the control chat only. On channels with
buttons they carry **Stop** (stop the chat's turn and its sub-agents) and
**Mute today**; only an operator may tap them. Elsewhere the text names
`/stop` and `/alerts mute`. A tap on **Stop** also leaves a message in the
stopped chat saying what was stopped (1.5.0), since the button's own answer
is a toast that disappears.

Alerts, approval prompts, budget refusals, restart notices and the `/stop`
reply are written in the chat's language: `user_message_language: auto`
(default since 1.5.0) uses Chinese in a chat whose people write Chinese and
English elsewhere; `en`, `zh` or `bilingual` fix it for every chat.

- `/alerts` lists recent alerts in the chat; `/alerts mute` / `/alerts unmute`
  for today.
- `GET /api/v1/alerts` lists them for the console.
- Classes include `stalled` (see `subagents.stall_timeout_secs`), token burn,
  restart storms, daily tokens and cost, and `memory_store` (the memory store
  is unreachable; new memories are queued).
- With `alerts.enabled: false` no alerts are sent, but the memory store upkeep
  (replaying queued memory writes) still runs.

## Sandbox

Since 1.4 shell commands run in the sandbox by default (`mode: auto`). On
macOS (Seatbelt) and Linux (bubblewrap, or Landlock) that needs nothing
installed; on a machine without an OS sandbox (Windows outside WSL2) commands
run on the host and startup, `doctor` and the Web console warn. On Windows,
[MXC](#mxc-on-windows-backend-mxc) is a separate opt-in; `auto` never uses it.

The sandbox can be left per command or per chat:

- The model can ask to run one command outside it with bash `sandbox: false`
  (to install system packages or write elsewhere).
  `sandbox.unsandboxed_requests` decides: `approval` (default: a person
  approves each such command), `allow`, or `deny`.
- `/sandbox` shows the mode for the chat; `/sandbox off` / `/sandbox on` turn
  it off and back on for one chat. Only operators may change it, and each
  change goes to the audit log.
- External coding agents started as ACP sub-agents are not put in the
  sandbox: they bring their own, and their permission requests come to the
  chat instead (see [ACP](./acp)).

To run `bash` tool calls in containers, set:

```yaml
sandbox:
  mode: "all"
  backend: "auto" # auto|docker|podman|local|mxc
  security_profile: "hardened" # hardened|standard|privileged
  # cap_add: ["SETUID", "SETGID", "CHOWN"]
  image: "ubuntu:25.10"
  container_prefix: "microclaw-sandbox"
  no_network: true
  require_runtime: true
```

Behavior:
- `sandbox.mode: "auto"` (default): the local OS sandbox when available, else host execution with a warning; an explicit `backend: docker` / `podman` uses that runtime when it is available.
- `sandbox.mode: "off"`: host execution.
- `sandbox.security_profile` defaults to `hardened`:
  - `hardened`: `--cap-drop ALL --security-opt no-new-privileges` (most restrictive)
  - `standard`: Docker default capabilities (useful when sandbox commands need `apt/chown/su`)
  - `privileged`: full container privilege (`--privileged`), debugging only
- `sandbox.cap_add` appends `--cap-add` entries for `hardened` and `standard`.
- Runtime backend selection:
  - `backend: "auto"`: Docker when `docker info` works, otherwise the local OS sandbox below
  - `backend: "docker"`: Docker only
  - `backend: "podman"`: Podman only
  - `backend: "local"`: the local OS sandbox only
  - `backend: "mxc"`: [MXC on Windows](#mxc-on-windows-backend-mxc) only; never chosen by `auto`, never falls back to the host
- `sandbox.mode: "all"` + no sandbox available:
  - `require_runtime: true` (default): fail fast, with an error naming what is missing.
  - `require_runtime: false`: run on the host; logged at startup, and every command result ends with a note that it ran without a sandbox. With `backend: "mxc"` commands are refused here too.
- Credential-like variables (`*API_KEY*`, `*_KEY`, `*TOKEN*`, `*SECRET*`, `*PASSWORD*`, `*CREDENTIAL*`, …) from tool and skill dotenv files are withheld unless named in `credential_env_allowlist`.

### Local OS sandbox (`backend: local`)

No container: commands run on the host with its toolchains, confined by the operating system.

```yaml
sandbox:
  mode: "all"
  backend: "local"     # or "auto" without Docker
  no_network: true
  require_runtime: true
  writable_roots: []   # extra writable directories, e.g. ["~/.m2"]
  credential_env_allowlist: []
```

| Platform | Mechanism | Hides credential paths | Network off |
|---|---|---|---|
| Linux | bubblewrap (`bwrap`, needs unprivileged user namespaces) | yes | network namespace |
| Linux without working bwrap | Landlock (kernel 5.13+) | **no** (write confinement only) | TCP blocked on kernel 6.7+ |
| macOS | Seatbelt (`/usr/bin/sandbox-exec`) | yes | denied, DNS included |
| Windows | none (MXC is a separate opt-in, see below) | — | — |

On Windows `backend: local` has no OS sandbox: use the Docker backend (Docker Desktop), run MicroClaw inside WSL2, where the Linux row applies, or opt in to [MXC](#mxc-on-windows-backend-mxc). The Server refuses to start with `sandbox.mode: all` on Windows when none of these works, instead of running commands unconfined.

What a sandboxed command can and cannot do:

- Write: the working directory, the temp directories, common tool caches (`~/.cache`, `~/.cargo`, `~/.rustup`, `~/.npm`, `~/.gradle`, `~/.m2`, `~/go`, `~/Library/Caches`, …) and `writable_roots`. Everything else is read-only.
- Read: everything except these paths under the home directory, which are hidden: `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.azure`, `~/.config/gcloud`, `~/.config/gh`, `~/.config/hub`, `~/.kube`, `~/.docker`, `~/.netrc`, `~/.git-credentials`, `~/.npmrc`, `~/.pypirc`, `~/.gem/credentials`, `~/.terraform.d/credentials.tfrc.json`, `~/.cargo/credentials.toml` (the rest of `~/.cargo` stays writable), `~/Library/Keychains` and `~/.microclaw`.
- `~/.microclaw` stays hidden when the working directory is inside it (the default `~/.microclaw/working_dir`): the config file, database and runtime data cannot be read or listed; only the working directory is usable.
- Environment: the command does not inherit credential-like variables (the names above, plus every `MICROCLAW_*` variable) from the MicroClaw process, unless the exact name is in `credential_env_allowlist`. `PATH`, `HOME`, locale and other variables are kept.
- Landlock cannot hide files: with it, hidden paths are readable; install bubblewrap for the full sandbox. `microclaw doctor sandbox` says which mechanism is active.

To switch from the default `auto` to `mode: all` (always sandboxed, fail when no sandbox can run) and check the result:

```sh
microclaw setup --enable-sandbox   # writes sandbox.mode: all, backend: auto, no_network: true, require_runtime: true
microclaw doctor sandbox
```

### MXC on Windows (`backend: mxc`)

[MXC](https://github.com/microsoft/mxc) is Microsoft's open-source sandbox. It confines commands on native Windows without Docker, WSL2 or administrator rights. MicroClaw does not install it and never turns it on by itself.

```yaml
sandbox:
  mode: "all"
  backend: "mxc"
  no_network: true
```

Before you turn it on:

- **Telemetry.** Official MXC builds send required diagnostic data to Microsoft, and no setting turns that off ([what is sent](https://github.com/microsoft/mxc/blob/main/docs/telemetry.md)). That is why MXC is a separate choice: `mode: all`, `mode: auto`, `backend: auto` and `microclaw setup --enable-sandbox` do not start it.
- **Windows version.** It needs Windows 11 build 26100.9278 (24H2), 26200.9278 (25H2), 26300.9550 or 28000.2804 (26H1), or later. On an older version commands are refused; use Docker or WSL2 there.
- **Install.** Get `wxc-exec.exe` from the [MXC releases](https://github.com/microsoft/mxc/releases) (`mxc-release-binaries.zip`) or the npm package `@microsoft/mxc-sdk` (its `bin` folder). Set `MXC_BIN_DIR` to the folder that contains `x64\wxc-exec.exe`, or `arm64\wxc-exec.exe` for a native Arm build of MicroClaw; `PATH` is not searched. Commands are refused if they could write to that folder, so keep it out of the working directory, `writable_roots`, the temp folder and the tool caches.
- **No fallback.** When MXC is missing, Windows is too old, or a rule cannot be enforced, commands are refused with the reason. `mode: auto` and `require_runtime: false` do not change that.

Then restart MicroClaw and run `microclaw doctor sandbox`.

The rules are those of the local OS sandbox above, with the Windows locations added: in `~\AppData\Local`, `npm-cache`, `pip` and `go-build` are writable; in `~\AppData\Roaming`, `gcloud`, `GitHub CLI` and `gnupg` are hidden, and so are `Microsoft\Credentials` in both folders and `~\_netrc`. With `no_network: true` connections to this computer (`localhost`) are blocked too.

Limits:

- The working directory and `writable_roots` must be folders on a local drive, not a whole drive or a network share.
- The command and its environment variables together must fit in about 24 KB.
- Only listed paths are hidden, and `AppData` is expected in your home folder: if Windows keeps it elsewhere, the paths in it are not covered. Other places that hold credentials, such as the Windows Credential Manager service, are not covered.
- MicroClaw keeps a folder open while it runs when a hidden path lies deeper inside a writable folder, or when the working directory or a writable root lies inside another writable folder. That folder cannot be renamed or deleted until MicroClaw stops.
- Commands are refused when the working directory or a writable root goes through a link inside a writable folder. Your own links elsewhere work.
- In a hidden directory around the working directory (`~/.microclaw` by default) commands cannot open the other files and folders, but can see their names. A file added there while a command runs is hidden from the next command on.
- ACP targets with `sandbox: true` do not use MXC; they are still refused on Windows.

To turn it off, set `backend` back to `auto` and restart.

Optional hardening files:
- mount allowlist: `~/.microclaw/sandbox-mount-allowlist.txt`
- file path allowlist: `~/.microclaw/sandbox-path-allowlist.txt`

Each file supports one absolute path per line (`#` comments allowed).

## Channel-specific required fields

`channels.<name>.bot_username` is optional for all channels; an account can set its own with `channels.<name>.accounts.<id>.bot_username`.

- Telegram enabled:
  - At least one enabled `channels.telegram.accounts.<id>.bot_token`
- Discord enabled:
  - At least one enabled `channels.discord.accounts.<id>.bot_token`
- Slack enabled:
  - At least one enabled `channels.slack.accounts.<id>` with both `bot_token` and `app_token`
- Webhook enabled:
  - At least one `channels.webhook.accounts.<name>` with `token` and `outbound_url` or `outbound_command` (the route is served by the web server, so the Web channel must be on)
- Web-only mode is valid: keep `web_enabled: true` (default) and leave other channel tokens empty.

## Supported `llm_provider` values

The built-in provider ids, with their default base URL and models, are listed in the [Generated Provider Matrix](./generated-provider-matrix). They include `anthropic`, `openai`, `openai-codex`, `openrouter`, `ollama`, `google`, `alibaba`, `aliyun-bailian`, `nvidia`, `deepseek`, `moonshot`, `mistral`, `azure`, `bedrock`, `zhipu`, `minimax`, `cohere`, `tencent`, `xai`, `huggingface`, `together`, `groq`, `fireworks`, `lmstudio`, `vllm`, `litellm` and `custom` (any OpenAI-compatible endpoint with `llm_base_url`).

`ollama` is supported as a local OpenAI-compatible provider. Recommended defaults:
- `llm_base_url`: `http://127.0.0.1:11434/v1`
- `api_key`: optional
- `model`: one of your local pulled models (for example `llama3.2`)

`aliyun-bailian` is an OpenAI-compatible preset with recommended defaults:
- `llm_base_url`: `https://coding.dashscope.aliyuncs.com/v1`
- `model`: `qwen3.8-max`

`nvidia` is an OpenAI-compatible preset with recommended defaults:
- `llm_base_url`: `https://integrate.api.nvidia.com/v1`
- `model`: `meta/llama-3.3-70b-instruct`
- browse models: `https://build.nvidia.com/models`

`openai-codex` supports two auth modes:
- run `codex login` before `microclaw start`
- OAuth token source: `~/.codex/auth.json` (or `$CODEX_HOME/auth.json`)
- or configure `api_key` for your OpenAI-compatible proxy endpoint

## Usage, budgets, operators and audit (1.1)

| Key | Default | Description |
|---|---|---|
| `usage_footer` | `off` | One line with the turn's tokens under every final reply: `off`, `tokens` or `cost` (adds the estimated cost when the model has a price) |
| `channels.<name>.usage_footer` | inherit | Per-channel override (also `channels.<name>.accounts.<id>.usage_footer`) |
| `model_prices[].provider` | unset | Limit a price entry to one provider name or profile alias |
| `model_prices[].cached_input_per_million_usd` | unset | Price of prompt tokens served from the provider cache; unset = normal input price |
| `budgets.daily_tokens` / `budgets.daily_cost_usd` | `0` (off) | All chats together, per calendar day in the configured timezone (`override_timezone`, else the system's) |
| `budgets.per_chat_daily_tokens` / `budgets.per_chat_daily_cost_usd` | `0` (off) | One chat, per day |
| `budgets.per_session_tokens` / `budgets.per_session_cost_usd` | `0` (off) | One chat session, until `/reset` |
| `budgets.per_turn_tokens` / `budgets.per_turn_cost_usd` | `0` (off) | One interactive turn (one SDK run), checked between model calls (1.3) |
| `budgets.per_task_run_tokens` / `budgets.per_task_run_cost_usd` | `0` (off) | One scheduled task run |
| `budgets.exempt_control_chats` | `true` | Control chats skip the per-chat and per-session limits |
| `operators` | `{}` | Operator sender ids per channel instance, e.g. `{telegram: ["123"], webhook.ops: [alice]}` |
| `channels.<name>.operators` | unset | Operator sender ids of a channel (also `channels.<name>.accounts.<id>.operators`); unset = everyone may use every tool |
| `tool_audit.enabled` | `true` | Record every tool call in the audit trail |
| `tool_audit.retention_days` | `90` | Delete audit rows older than this; `0` keeps them |

See [Usage, Cost and Budgets](./usage-and-budgets) and
[Permissions](./permissions#operators-per-sender-tool-policy).

## Multi-chat permissions

`control_chat_ids` defines which chats can perform cross-chat tool actions.

- non-control chats: only their own `chat_id`
- control chats: can operate across chats
- global memory writes require control-chat privileges

See [Multi-Chat Permissions](./permissions) for setup and verification steps.

## Semantic memory switches (two-layer)

Semantic memory is intentionally guarded by two independent switches:

1. **Compile-time switch (default on):** the `sqlite-vec` cargo feature. It is in the default feature set, so release binaries and a plain `cargo build` have it; a `--no-default-features` build has it only when the feature is named
2. **Runtime switch (default off):** set `embedding_provider` in config

If either switch is off, MicroClaw degrades gracefully to keyword retrieval + Jaccard dedup.

### Build examples

Default build (embedded Web UI, every channel, sqlite-vec):

```sh
cargo build --release
```

A smaller build names the features it wants; add `sqlite-vec` to keep semantic memory:

```sh
cargo build --release --no-default-features --features "embedded-web-ui,channel-telegram,sqlite-vec"
```

### Runtime example

```yaml
memory_token_budget: 1500

# optional semantic memory runtime config (needs a build with the sqlite-vec feature, the default)
embedding_provider: "openai"      # openai | ollama
embedding_api_key: "sk-..."
# embedding_base_url: "http://127.0.0.1:11434/v1"
embedding_model: "text-embedding-3-small"
# embedding_dim: 1536
```

## Setup

`microclaw setup` creates or edits the config by asking a few questions, one at a time:

```sh
microclaw setup
```

- It asks which model to use and where you want to chat; each answer is checked against the real service (the model gets one small request; Telegram, Discord and Slack credentials are checked with the platform).
- With a config file present it opens on a review of what is set; pick a line to go through that section again. Secrets are shown masked and Enter keeps them.
- Comments and settings setup does not ask about are kept. The previous file goes to `microclaw.config.backups/` (latest 50 kept). A file that does not load is never overwritten.
- `microclaw setup --yes` asks nothing: it takes `--provider`, `--api-key-env`, `--model`, `--base-url`, `--telegram-token-env`, `--discord-token-env`, `--slack-bot-token-env`, `--slack-app-token-env`, `--operator <channel>=<id>`, `--web-password-env`, `--data-dir`, `--persona`, the environment and the existing file. `--no-verify` skips the live checks, `--plain` reads one answer per line, `--lang en|zh` picks the language.

Provider presets, several accounts per platform, embeddings and per-bot soul files are not asked about: edit them in the config file or on the Web UI's **Channels & Model** page. See [Setup](./setup) for the full walk-through.

## Logging

Enable debug logging with:

```sh
RUST_LOG=debug microclaw start
```

Limit to MicroClaw logs:

```sh
RUST_LOG=microclaw=debug microclaw start
```
