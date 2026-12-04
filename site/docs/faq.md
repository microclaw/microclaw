---
id: faq
title: FAQ
sidebar_position: 14
---

## Is MicroClaw production-ready?

Yes. Review the security model and run it on a locked-down host for production deployments.

## Does it support images, voice, or files?

Telegram accepts text, images and document uploads; Discord and Slack accept text and images. Voice messages on Telegram, Discord and Slack are transcribed when `openai_api_key` is set (`voice_provider: "openai"`, the default) or when `voice_provider: "local"` has a `voice_transcription_command`.  
For tool-driven outbound attachments, `send_message` supports Telegram / Discord / Slack via `attachment_path` (+ optional `caption`). On Slack the bot token needs the `files:write` scope.

## Can I restrict who can run commands?

Yes, in two ways in `microclaw.config.yaml`:

`operators` (or `channels.<name>.operators`) lists the sender ids who own the bot on a channel. On a channel with a list, only operators can trigger shell commands, file writes and other high-risk tools; everyone else gets a short refusal. A channel without a list is open to everyone who can message the bot, and `microclaw doctor` warns about it. `microclaw setup` asks for the owner.

`control_chat_ids` decides which chats may act across chats:

- non-control chats can only operate on their own `chat_id`
- control chats can perform cross-chat actions
- global memory writes are limited to control chats

## How does memory work?

There are two layers. `AGENTS.md` documents hold notes in three scopes: global, bot/account (per channel) and chat; they are injected into the system prompt for every request. Structured memories are single facts that a background reflector extracts from conversations and that are recalled when relevant.

Since 1.4 both live in the memory store: the local SQLite database by default, or Postgres with `memory.backend: postgres`. `AGENTS.md` files from older versions under `<data_dir>/runtime/groups/` are imported once and renamed to `.imported`. See [Memory](./memory).

## How do scheduled tasks work?

The scheduler polls every 60 seconds for due tasks, runs the same agent loop as normal messages, sends the result, and updates the next run time.

## Can I add custom tools?

Yes, in three ways:

- Without code: connect an MCP server, or add a skill.
- In a Rust application that embeds the `microclaw` crate: build a tool with `microclaw::Tool::builder(...)` and register it with `MicroClawBuilder::tool`. See [SDK tools](./sdk-tools).
- In the Server itself: implement the engine's `Tool` trait in a new file under `crates/microclaw/src/engine/tools/`, add the module to `tools/mod.rs`, and register it in `ToolRegistry::new()`.

## What model is used by default?

With `model` empty, the config falls back to a provider-specific value: `claude-sonnet-4-5-20250929` for `anthropic`, `gpt-5.3-codex` for `openai-codex`, `llama3.2` for `ollama`, and `gpt-5.2` for every other provider.  
`microclaw setup` writes the model you pick; set `model` in `microclaw.config.yaml` to change it.
