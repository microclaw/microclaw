---
id: setup
title: Setup
sidebar_position: 3
---

# `microclaw setup`

`microclaw setup` asks a few questions, one at a time, checks each answer against the real service, and writes `microclaw.config.yaml`. Run it again at any time to change one answer; it reads the file, shows what is set, and touches only what you change.

```sh
microclaw setup
```

Since 1.7 this replaces the full-screen form of earlier versions.

## The first run

A first run needs two answers:

1. **Model.** If an API key is already in the environment (`ANTHROPIC_API_KEY`, `OPENAI_API_KEY`, `DEEPSEEK_API_KEY`, …) setup offers that provider first. Otherwise pick a provider and paste a key. Setup sends one small request to the model and tells you what the provider answered; a failure can be fixed on the spot (type the key again, change the model, or save anyway).
2. **Where to chat.** The Web console is ticked by default. Tick Telegram, Discord or Slack to add one; setup asks for that platform's credentials and checks them with the platform.

Then it shows a review, saves, and offers to start the bot or install it as a background service.

**Quick start** uses defaults for everything else (and offers to connect a coding agent when one is installed). **Step by step** also asks about the personality, the data folder, the time zone, and the Web console port and password.

### Becoming the owner

After a Telegram token is accepted, setup asks you to send any message to the bot. The account that writes first is shown by name and id, and after you confirm it becomes the bot's **owner**: the only account on that channel allowed to run commands and change files (it is written to `operators.telegram`). Press Esc to skip; a channel without an owner is open to everyone who can message the bot, and setup says so. For the other platforms setup asks for your user id. On Discord it looks the id up and shows the account's name, so a mistyped id is caught before you save.

### Discord

After a Discord token is accepted, setup checks two things that stop a new bot from answering: it warns when **Message Content Intent** is off in the developer portal (the bot still connects, but in a server it then only reads messages that mention it), and when the bot is in no server yet it prints the link that adds it to one.

### Slack

Setup checks both Slack tokens: the bot token (`xoxb-…`) and the app-level token (`xapp-…`), which the bot needs to receive messages. A refused app-level token is named as such, so a pasted bot token in its place is caught here. When the bot token works but lacks a scope the bot needs (to post, to hear a mention, to read a direct message or a channel, to send a file), setup lists the missing scopes.

### Personality in the first chat

By default the bot settles its personality in its first private conversation with the owner: it asks what it should be called, what to call you, and how it should talk, then writes `<data_dir>/SOUL.md` and does not ask again. In step-by-step mode you can answer the same three questions in the terminal instead, or keep the default personality. See [Persona](./persona) for what `SOUL.md` can hold.

### Coding agent

When Claude Code is installed, setup offers to connect it as an external coding agent for the project you name: each task runs on its own git branch and asks in the chat before it writes. See [External agents](./acp).

## Changing something later

With a config file present, `microclaw setup` opens on the review:

```text
? Change something, or save?
    Model         DeepSeek · deepseek-v4-flash · key sk-4…ab22
    Chat apps     Web (http://127.0.0.1:10961), Telegram @my_bot (owner 123456789)
    Personality   unchanged
    Coding agent  none
    Storage       ~/.microclaw · auto (Europe/Berlin)
  ❯ Finish (nothing changed)
    Quit without saving
```

Pick a line to go through that section again. Every question shows the current value: Enter keeps it, typing replaces it, and a secret is shown masked (Enter keeps it). Nothing is written until you choose **Save and finish**.

On save, comments and every setting setup does not know about stay as they are, and the previous file is copied to `microclaw.config.backups/` (the latest 50 are kept). A file that does not load (an unknown key, invalid YAML, a pre-1.0 file) is never overwritten: setup prints what is wrong and stops.

## Keys

| Key | Does |
|---|---|
| Enter | accept what is shown |
| ↑ ↓, or a digit | move in a list (long lists filter as you type) |
| Space | tick an entry in a multiple-choice list |
| ← → Home End, Ctrl-A/E/U/K/W | edit the text being typed |
| Esc | back to the previous question |
| Ctrl-C | quit without saving |

## Without a terminal

`--yes` asks nothing. It takes flags, the environment and the existing file, runs the same checks, and fails with a message that names what is missing:

```sh
export DEEPSEEK_API_KEY=sk-...
export TG_TOKEN=123456:ABC...
microclaw setup --yes \
  --provider deepseek --api-key-env DEEPSEEK_API_KEY \
  --telegram-token-env TG_TOKEN --operator telegram=123456789
```

| Flag | Meaning |
|---|---|
| `--provider <id>` | model provider (`anthropic`, `openai`, `deepseek`, `openrouter`, `ollama`, `custom`, …); without it the first provider with a key in the environment is used |
| `--api-key-env <VAR>` | environment variable that holds the API key (keys are never passed on the command line) |
| `--model <name>`, `--base-url <url>` | model name; base URL for `custom` and self-hosted providers |
| `--telegram-token-env <VAR>` | turns Telegram on with the token in that variable |
| `--discord-token-env <VAR>` | turns Discord on with the token in that variable |
| `--slack-bot-token-env <VAR>`, `--slack-app-token-env <VAR>` | turn Slack on with the bot token (`xoxb-…`) and the app-level token (`xapp-…`) in those variables; both are needed |
| `--operator <channel>=<id>` | owner of the bot on a channel (repeatable) |
| `--web-password-env <VAR>` | sets the Web console password |
| `--data-dir <dir>` | where the bot keeps its data |
| `--persona <choice>` | `chat` (ask in the first conversation, the default), `default`, `concise`, `warm`, `playful` or `formal` |
| `--no-verify` | save without the live checks |
| `--lang en\|zh` | language of the questions and messages |
| `--plain` | one answer per line, for pipes and terminals without cursor control |

Without `--yes`, a run whose input is not a terminal uses the plain mode: each question is printed with its default in brackets, an empty line accepts it, `<` goes back, and the end of the input cancels (exit code 130, nothing saved).

`microclaw start` with no config file starts setup when it runs in a terminal; otherwise it exits and says how to create one.

## What setup does not ask

Everything else has a working default and lives in the config file and the Web console: provider presets and per-channel models, several bot accounts on one platform, budgets, sandbox details, memory backend, embeddings, the scheduler, and the rest of [Configuration](./configuration).
