---
id: quickstart
title: Quickstart
sidebar_position: 2
---

Get MicroClaw running in a few minutes.

## 1. Prerequisites

- macOS, Linux (glibc 2.35+) or Windows; Rust 1.93+ and Node.js 22+ only when building from source
- at least one channel entry point:
  - Telegram `channels.telegram.accounts`, or
  - Discord `channels.discord.accounts`, or
  - Slack `channels.slack.accounts`, or
  - a generic webhook account `channels.webhook.accounts.<name>`, or
  - local Web UI mode (`web_enabled: true`, the default)
- LLM API key (Anthropic/OpenAI/OpenRouter/DeepSeek/etc.)
  - `openai-codex` supports OAuth (`codex login`) or `api_key` (for OpenAI-compatible proxy endpoints)

## 2. Install

### One-line installer (recommended)

```sh
curl -fsSL https://microclaw.org/install.sh | bash
```

This installer only installs prebuilt GitHub release binaries.

On Windows, use the PowerShell installer: `iwr https://microclaw.org/install.ps1 -UseBasicParsing | iex`. See [Installation](./installation) for Docker and the other options.

### Homebrew (macOS)

```sh
brew tap microclaw/tap
brew install microclaw
```

### From source

```sh
git clone https://github.com/microclaw/microclaw.git
cd microclaw
cargo build --release
cp target/release/microclaw /usr/local/bin/
```

A source build needs Rust 1.93+ and Node.js 22+ with npm (the build compiles the Web console).

## 3. Configure (recommended)

```sh
microclaw setup
```

Setup asks a few questions one at a time: which model (it offers a provider whose API key is already in your environment), and where you want to chat. Each answer is checked against the real service before it is saved. After a Telegram token it asks you to message the bot once, which makes your account the bot's owner. In its first private chat the bot then asks what it should be called and how it should talk.

Run `microclaw setup` again to change one answer; comments and other settings in the file are kept, and the previous file goes to `microclaw.config.backups/`. For servers and scripts there is `microclaw setup --yes` with flags. All of it is described in [Setup](./setup).

Built-in provider ids:
- `anthropic`, `openai`, `openai-codex`, `openrouter`, `deepseek`, `google`, `ollama`
- `alibaba`, `aliyun-bailian`, `qwen-portal`, `moonshot`, `zhipu`, `minimax`, `tencent`, `qianfan`, `volcengine`, `stepfun`, `xiaomi`
- `azure`, `bedrock`, `mistral`, `cohere`, `xai`, `groq`, `cerebras`, `nvidia`, `huggingface`, `together`, `fireworks`, `deepinfra`, `venice`, `chutes`, `arcee`, `kilocode`, `synthetic`, `aimlapi`
- `litellm`, `lmstudio`, `vllm`, `sglang`, `inferrs`, `cloudflare-ai-gateway`, `vercel-ai-gateway`
- `custom` (your own base URL and model)

For `ollama`, `llm_base_url` defaults to `http://127.0.0.1:11434/v1` and `api_key` is optional.
For `openai-codex`, you can run `codex login` first (OAuth from `~/.codex/auth.json` or `$CODEX_HOME/auth.json`), or use `api_key` with an OpenAI-compatible proxy endpoint.
For `aliyun-bailian`, the base URL defaults to `https://coding.dashscope.aliyuncs.com/v1`.
For `nvidia`, the base URL defaults to `https://integrate.api.nvidia.com/v1`.

These ids are the values of `llm_provider` in `microclaw.config.yaml` and of `microclaw setup --provider`.

You can define reusable `provider_presets` profiles, then point `channels.<name>.provider_preset` or `channels.<name>.accounts.<id>.provider_preset` at them. The global `llm_provider` + `api_key` + `model` still acts as the `main` profile.

Manual `microclaw.config.yaml` configuration is also supported:

```yaml
version: 1
llm_provider: "anthropic"
api_key: "sk-ant-..."
model: "claude-sonnet-4-5-20250929"
data_dir: "~/.microclaw"
working_dir: "~/.microclaw/working_dir"
override_timezone: "Asia/Shanghai" # optional; default uses system timezone when unset
working_dir_isolation: "chat" # optional; defaults to "chat"
max_document_size_mb: 100

# Pick one or more channels:
channels:
  telegram:
    default_account: "main"
    # optional channel-level provider profile override
    # provider_preset: "ops-openrouter"
    # optional: route Telegram topics as isolated chats ("<chat_id>:<thread_id>")
    # topic_routing:
    #   enabled: true
    accounts:
      main:
        bot_token: "123456:ABC-DEF1234..."
        bot_username: "my_bot"
      support:
        bot_token: "987654:XYZ-DEF9999..."
        bot_username: "support_bot"
        # optional per-account provider profile override
        # provider_preset: "deepseek-ops"
        # optional per-account topic routing override
        # topic_routing:
        #   enabled: false
# Telegram group chat note for multi-bot:
#   In BotFather for each bot, enable Allow Groups and disable Group Privacy.
# Other channels:
# channels:
#   discord:
#     accounts:
#       main: { bot_token: "DISCORD_TOKEN_MAIN" }
#   slack:
#     accounts:
#       main: { bot_token: "xoxb-main...", app_token: "xapp-main..." }
# Optional reusable provider profiles:
# provider_presets:
#   ops-openrouter:
#     provider: "openrouter"
#     api_key: "sk-or-..."
#     default_model: "openai/gpt-4o-mini"
#   deepseek-ops:
#     provider: "deepseek"
#     api_key: "sk-ds-..."
#     default_model: "deepseek-chat"
web_enabled: true
```

### Optional: require a sandbox for shell commands

Shell commands run in a sandbox by default (`sandbox.mode: "auto"`): the local OS sandbox (Seatbelt on macOS, bubblewrap or Landlock on Linux) when the machine has one, otherwise on the host with a warning at startup. Windows has no local OS sandbox by default; use Docker or WSL2, or opt in to [MXC](./configuration#mxc-on-windows-backend-mxc).

To require a sandbox for every command and refuse commands when none works:

```sh
microclaw setup --enable-sandbox
microclaw doctor sandbox
```

This sets the following in `microclaw.config.yaml`:

```yaml
sandbox:
  mode: "all"
  backend: "auto" # auto|docker|podman|local|mxc
  no_network: true
  require_runtime: true
```

Optional keys for the container backends:

```yaml
sandbox:
  security_profile: "hardened" # hardened|standard|privileged (default hardened)
  # cap_add: ["SETUID", "SETGID", "CHOWN"]
  image: "ubuntu:25.10"
  container_prefix: "microclaw-sandbox"
  # optional external allowlist file (one allowed root per line)
  # mount_allowlist_path: "~/.microclaw/sandbox-mount-allowlist.txt"
```

Backend behavior:
- `backend: "auto"` uses Docker when `docker info` works, otherwise the local OS sandbox.
- `backend: "docker"` requires the Docker runtime.
- `backend: "podman"` requires the Podman runtime.
- `backend: "local"` uses the local OS sandbox, without containers.
- `backend: "mxc"` uses Microsoft MXC on Windows; a separate opt-in that `auto` never picks.

Quick verification for the Docker backend:

```sh
docker info
docker run --rm ubuntu:25.10 echo ok
```

For Podman backend verification:

```sh
podman info
podman run --rm ubuntu:25.10 echo ok
```

Optional hardening:
- `~/.microclaw/sandbox-mount-allowlist.txt`: sandbox mount allowlist.
- `~/.microclaw/sandbox-path-allowlist.txt`: file tool path allowlist.
- `sandbox.security_profile: "hardened"` is the default restrictive mode; use `"standard"` if sandboxed commands need default container capabilities.

Then start MicroClaw and ask it to run:
- `cat /etc/os-release`
- `pwd`

## 4. Preflight diagnostics (recommended)

```sh
microclaw doctor
```

Sandbox-only diagnostics:

```sh
microclaw doctor sandbox
```

For support tickets, attach JSON output:

```sh
microclaw doctor --json
```

Text output includes clear status markers (`MISS` is an optional dependency that is not installed):

```text
[✅ PASS] ...
[🌿 MISS] ...
[⚠️ WARN] ...
[❌ FAIL] ...
```

## 5. Run

```sh
microclaw start
```

That is it. With no config file, `start` starts setup when it runs in a terminal; otherwise it exits and names `microclaw setup`.
The runtime initializes SQLite, starts the scheduler, and boots the configured adapters (Telegram/Discord/Slack/webhook/Web).

If `web_enabled: true` (default), local Web UI is available at:

```text
http://127.0.0.1:10961
```

Until you set your own password, the default password `helloworld` logs in, and only from the same machine. Set one with `microclaw web password <new-password>` or the `MICROCLAW_WEB_PASSWORD` environment variable.

If you want to expose MicroClaw to another local tool over stdio instead of a chat channel, you can run:

```sh
microclaw acp
```

## 6. Optional: run as persistent gateway service

```sh
microclaw gateway install
microclaw gateway install --force
microclaw gateway status
microclaw gateway status --json --deep
```

Lifecycle commands:

```sh
microclaw gateway start
microclaw gateway stop
microclaw gateway restart
microclaw gateway logs 200
microclaw gateway uninstall
```

## Next

- Read Configuration to see all config keys
- Explore Tools to understand what the agent can do
- Review Usage Examples for common workflows
