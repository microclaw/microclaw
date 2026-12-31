# Changelog

All notable changes to this project should be recorded in this file.

The format is loosely based on Keep a Changelog. Dates use UTC.

## Unreleased

### Added
- **MXC sandbox for shell commands on Windows (`sandbox.backend: mxc`).** Commands get the rules of the macOS and Linux sandboxes (writable workspace, hidden credential paths, network off) without Docker or WSL2. It is a separate opt-in that `auto` never picks: you install [MXC](https://github.com/microsoft/mxc) yourself, and official builds send required telemetry to Microsoft. It needs a recent Windows 11 update; when MXC cannot run, commands are refused, never run on the host. See [MXC on Windows](site/docs/configuration.md#mxc-on-windows-backend-mxc).

## 1.8.7 - 2026-12-10

A security patch for new `serde_json` advisories, with one contributed provider.

### Security
- **`serde_json` 1.0.157** (from 1.0.151) for RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659. The most serious one: parsing a JSON value from untrusted input could overflow the stack. MicroClaw parses JSON from outside (webhook channel messages, model responses, tool results). `serde` moves to 1.0.230 because 1.0.229 was yanked.

### Added
- **AI/ML API** as a provider preset (`llm_provider: aimlapi`, OpenAI-compatible, `AIMLAPI_API_KEY` detected by setup) and as a `web_search` backend (`web_search.backend: aimlapi` with `web_search.aimlapi_api_key`). Search requests go only to `tools.aimlapi.com`, and redirects to any other host are refused so the key is never sent elsewhere. Contributed in #587.

## 1.8.6 - 2026-12-05

A patch for a turn that ended with "Error: run ended without a terminal result", found in a real Telegram chat on the day 1.8.5 came out.

### Fixed
- **Editing a file with Chinese text could end the whole turn.** `edit_file` looked for further matches one byte after each match it found. When the text to replace started with a multi-byte character (any Chinese character, for example), that position fell inside the character and the server thread panicked; the chat got "Error: run ended without a terminal result", the edit was not made, and a message sent meanwhile was never answered. The search now continues after the whole match.
- **A bug inside one tool ended the turn.** A panic in any tool now comes back to the model as a `tool_panicked` tool error, so the turn goes on and the model can try another way.
- **Weekly scheduled tasks could land on the wrong day.** The cron library behind `schedule_task` counts weekdays from 1 = Sunday, while models write standard cron (0 or 7 = Sunday, 1 = Monday): "every Monday" became every Sunday, "every Sunday" written as `0` was refused and as `7` became Saturday. Numbers in the weekday field are now read the standard way and stored as day names (`MON`, `SUN`). Tasks created before keep their schedule.

## 1.8.5 - 2026-12-05

A patch for scheduled tasks that duplicated themselves, found on a daily task after one day of use. (1.8.4 was not released.)

### Fixed
- **A scheduled task could schedule a second copy of itself.** While a task runs its status is `running`, and the chat's task list (the `list_scheduled_tasks` tool, `/status`, dreaming) only showed `active` and `paused` tasks. A run that looked at the list therefore saw "no scheduled tasks", concluded its own task had failed or was gone, created a replacement and told the user so; from the next day the chat got everything twice. A running task is now listed, marked as in progress and as staying scheduled.
- **A task paused or cancelled during its own run came back.** The end of the run set the task to `active` again whatever had happened meanwhile. A pause or cancel made during the run now stays.
- **Resuming a running task could start it twice.** `resume_scheduled_task` made a running task `active`, so the scheduler could claim it again while its run was still going. It now answers that the task is running and leaves it alone.

### Tests
- A delivery invariant checked over 120 generated turns per channel, the real Telegram adapter and dispatcher against a local Bot API stand-in, the real Slack and Discord adapters against HTTP stand-ins, and scheduled runs and concurrent messages end to end through the real scheduler poll. No behaviour change from these.

## 1.8.3 - 2026-12-05

A patch for replies that went missing or were shown as delivered when they were not, found while using the bot on Telegram for a day, and for the related gaps a review of the same paths turned up.

### Fixed
- **A reply could be lost after `send_message`.** When the agent sent a first message with the `send_message` tool and put the rest of its answer in the final reply, the final reply was dropped on every chat channel (and not stored on Web): any `send_message` call with text counted as "the answer was delivered". The final reply is now held back only when it repeats the text `send_message` already sent.
- **Telegram: a message sent while a turn was running waited for that turn.** The bot handled one update per chat at a time, so `/stop` did not stop a running task, the "still working on the previous message" notice never appeared, and a follow-up was not folded into the running turn; each was only seen after the turn ended. Messages and button taps are now handled as they arrive (the pipeline still runs one turn per chat).
- **`/stop` was answered twice.** After the "stopped" reply, the stopped turn's own `Current run aborted.` line was sent as well. It is no longer sent; a scheduled run stopped from the chat is recorded as stopped instead of delivering that line.
- **Generated skills with a `:` in the description were unreadable.** A skill written by the end-of-turn skill review, `skill_manage`, `sync_skills` or the Learning Foundry put the description into the `SKILL.md` frontmatter unquoted, so a description such as `Set up a program: plan, log` was invalid YAML and the skill was skipped at the next load. Descriptions are quoted now, and a generated `SKILL.md` that the loader would not accept is refused instead of written.
- **Telegram: a rejected message was recorded as delivered.** `send_message` text, scheduled task output and delivery-outbox retries all go through the adapter's plain text send, which ignored Telegram's answer. A failed send now fails, so the message is queued and retried and a task run is not marked `delivered` when nothing arrived.
- **Telegram: a long command answer was dropped.** A notice over 4096 characters (the answer of `/memory`, `/usage` or `/agents`, a file diff) was refused by Telegram and only logged. It is sent in parts now.
- **A finished reply could vanish when a new message arrived while it was being written.** The reply was kept in the conversation but never delivered, and the model then answered only the new message. The model is now told that reply was not shown and must be included.
- **`send_message` said "sent" for a message that was only queued.** When the platform send fails and the message goes to the delivery outbox, the tool result says so, so the agent does not tell the user it arrived.
- **`send_message` with a file, a `caption` and `text` dropped the text.** The text is sent as its own message after the file.
- **No reply at all when the model provider was unreachable.** A network error towards the provider was hidden from the chat entirely. The chat now gets one plain sentence asking to try again (still without the request URL).
- **`skill_manage patch` could leave an unreadable skill**, and the tool described skill names as allowing underscores, which are refused. A patch that breaks the frontmatter is rejected; the description states the real rule.
- **Two turns could run in one chat at the same time.** A scheduled task, a button tap or a queued follow-up waited 60 s for the chat's running turn and then started anyway; both turns loaded and saved the same session, and the later save erased the other turn from the conversation. A turn now waits until the running one ends (up to an hour). A scheduled run waits 10 minutes and is otherwise recorded as failed with the reason "the chat was busy", which is reported like any failed run.
- **A reply that could never be delivered was dropped without a word.** After the delivery outbox gave up (8 attempts), only a counter in the Web console changed, and the model went on as if the user had read the reply. The chat now gets a short notice (the fallback chat if the chat itself cannot be reached), and the model is told on its next turn that the reply was not seen.
- **Telegram streaming: a failed last edit left a placeholder or half a reply.** With `streaming.enabled`, a reply longer than one message, or a last edit Telegram refused, still counted as delivered. The placeholder is now removed and the reply is sent the regular way, in parts and with the outbox behind it.
- **A scheduled run could deliver the same text twice.** When the run sent its answer with `send_message` and returned the same text, both arrived. The returned text is not sent again when it repeats what `send_message` already put into the task's chat.
- **A scheduled reply withheld by a failed completion check stayed in the conversation as if it had been read.** The model is now told the chat never saw it.
- **A reply cut off at the model's output limit looked complete.** It now ends with a line saying it was cut off and that "continue" gets the rest.
- **The message for a turn that used up `max_tool_iterations` promised a summary and contained none.** It now says the task is unfinished, which tools were used, and how to go on.
- **Self-recheck (`self_recheck.enabled`) could replace the answer with "verified, nothing to fix".** The draft is never shown, so the recheck prompt (also a custom one) now requires the complete final answer.
- **`subagents_orchestrate` dropped work packages beyond the worker limit without saying so.** The result lists them under `not_started`.
- **After a button tap, an empty model reply sent nothing.** The chat gets the same fallback line as after a message.
- **The name given in the first conversation lost against the account name.** The system prompt called the account name the bot's name with "highest priority"; with a personality file, the name in it is now the bot's name and the account name is the fallback.
- **`complete_onboarding` said the new personality applies from the next message even when it does not.** With a role active in the chat or a configured `soul_path`, the written file is not read; the tool result now says so and why.
- **System prompt:** it claimed the todo list shows progress to the user (no chat channel renders it), and did not say that text written in the same step as a tool call is not shown on chat channels. Both are stated now, so the model puts the answer into its final text or `send_message`.
- **A first-contact notice or crisis reply could be lost with a repeated answer.** These fixed texts are put in front of the final reply; when that reply was held back because `send_message` had already delivered it, they went with it, and the first-contact notice was marked as shown. They are now sent on their own.
- **macOS: `microclaw gateway restart` failed on a running service.** Current macOS answers the load step for an already loaded service with "Bootstrap failed: 5: Input/output error", so `restart` (and `start`) stopped there and the old process kept running. A loaded service is now restarted directly.

## 1.8.2 - 2026-12-04

A patch from checking every documentation page against the code: where the two disagreed and the code was wrong, the code is fixed here.

### Changed
- **Slack: channel messages that do not mention the bot are stored.** They are still not answered, and their files are not downloaded. Before, Slack was the one channel that dropped them, so the bot saw none of the earlier channel talk when it was mentioned later.
- **Discord and Slack: `allowed_channels` no longer drops direct messages.** The list limits which server channels the bot listens in; a direct message is not a channel and always reaches the bot. If you relied on the list to keep people from messaging the bot directly, set `operators` for the channel (high-risk tools are then refused for everyone else).
- **`bash` runs for up to 120 s by default, as intended.** The stock `default_tool_timeout_secs` (30) overrode the longer built-in timeouts of `bash` (120), the image and audio tools (60 to 300), so a build or an image generation was cut at 30 s. A tool with a longer built-in timeout now keeps it while `default_tool_timeout_secs` is left at 30; a value you changed still applies to every tool, `tool_timeout_overrides.<tool>` still wins, and no tool gets less than 30 s.
- **Install scripts:** a first install runs `microclaw --version` and points to `microclaw setup` instead of printing the whole help. `install.ps1` uses the x64 build on Windows on Arm (there is no Arm64 build; it failed before) and sends `GITHUB_TOKEN` / `GH_TOKEN` to the GitHub API when set. The uninstall scripts say how to remove a background service that was left installed.

### Added
- **Discord: the bot sees images.** Image attachments (up to 4 per message, 10 MB each) are shown to the model when the message addresses the bot. A message with only an image was dropped before.

### Fixed
- **Telegram: a mention in a photo or file caption counts.** In a group, `@bot` in the caption of a photo or document was not treated as addressing the bot, so it did not answer.
- **`microclaw setup`, Slack:** the scope check now also names `groups:history`, `mpim:history` and `files:read` when the bot token lacks them (private channels, group DMs, reading images and audio).
- **`microclaw setup`, Discord:** the warning for a disabled Message Content Intent said Discord would refuse the connection. The bot does connect; in a server it then only reads messages that mention it. The warning says so.
- **Web console self-check:** the OTLP check read a section that does not exist (`channels.observability`), so "OTLP enabled without an endpoint" never showed. It reads the top-level `observability` section now. Two warnings about keys nothing reads (`otlp_queue_capacity`, `otlp_retry_max_attempts`) are gone.
- **Texts shown to the model and to users:** `/help` lists `/plan`; the system prompt no longer presents the ClawHub tools as always available; `write_memory` says an expired memory is archived, not deleted; a sandbox-only tool's error and `doctor sandbox`'s help no longer assume Docker; `upgrade --migrate` marks a removed key as "removed" instead of "removed in 1.0".

### Docs
- Every page of the documentation site was checked against the code and corrected, the architecture diagrams are drawn with Mermaid, and the landing page is complete in all ten languages. The example config and the MCP example files lost an invalid protocol version, a comment for a removed key and a link to the old domain.

## 1.8.1 - 2026-12-04

A patch from live tests of Telegram and Discord in a real client: private chat, first-chat onboarding, commands, approval buttons, group mentions and file sending all work on both; one bug turned up.

### Fixed
- **A reply could be lost when the bot also sent a file.** Asked for an answer and a file in one message ("say who you are, then send me hello.txt"), the bot sent the file and nothing else: the final reply was held back as a duplicate of the `send_message` call that carried the file. Only a `send_message` call that carries text counts as the answer now; after a file-only call the final reply is shown. Found in a live Telegram group test.

## 1.8.0 - 2026-12-04

The Feishu / Lark channel is removed, and a live test of Slack fixed file sending, approval prompts and setup's token checks. MicroClaw now talks to Telegram, Discord, Slack, the Web console and the generic webhook channel.

### Removed
- **The Feishu / Lark channel (`channels.feishu`) is gone.** Nobody on the project could test it against a live Feishu tenant any more, and an adapter that is not tested breaks without anyone noticing. MicroClaw now talks to Telegram, Discord, Slack, the Web console and the generic webhook channel itself; every other platform connects through the webhook channel and a bridge you run.
  - **What happens on upgrade:** a config that still has a `channels.feishu` section does not load. `microclaw start` and `microclaw config check` print the reason, and `microclaw upgrade --dry-run` prints the `channels.webhook.accounts.feishu` block to start from (secrets are named, never printed). Delete the section to keep running without Feishu.
  - **Keeping Feishu through the webhook channel:** you need a small bridge that receives Feishu events (`im.message.receive_v1`), posts each message to `/api/v1/channels/webhook/feishu/messages`, and sends each reply with the Feishu Open API. MicroClaw does not ship one. See [Migrating from the removed channels](https://microclaw.org/docs/channel-setup-webhook#migrating-from-the-removed-channels).
  - **What a bridged Feishu loses:** a reply is one text message. Approval prompts are text (reply `1` / `2` / `3`) instead of card buttons; there is no edit-in-place progress message, no pinning, no reaction replies, no file sending or receiving, no topic mode, and the long-connection mode is the bridge's job.
  - **Also removed with it:** the Feishu step in `microclaw setup`, the Feishu section of the Web console's channel settings, the `channel-feishu` cargo feature, the `feishu_bot_username` field of `PUT /api/v1/config`, the legacy `show_progress` switch, and the Feishu-only rules around `send_message` (the reaction protocol in the system prompt and the text-reply restriction).
  - **Existing data stays:** Feishu chats, messages and memories already in the database are kept and stay visible in the Web console; nothing is deleted.
### Added
- **`microclaw setup` checks Slack fully.** The app-level token (`xapp-…`) is now checked too, by opening a Socket Mode connection; before, only the bot token was checked and a wrong app-level token showed up later as a bot that never answers. Setup also lists the scopes the bot token lacks. `--yes` runs can set Slack up with `--slack-bot-token-env` and `--slack-app-token-env`.

### Fixed
- **Slack: the bot could not send files.** Slack retired the `files.upload` call, so every attachment and voice reply failed with `method_deprecated`. The bot now uses Slack's current upload calls (`files.getUploadURLExternal`, `files.completeUploadExternal`); the bot token needs the `files:write` scope.
- **An approval prompt could arrive as buttons with no text.** When a `send_message` call had run earlier in the same turn, the final reply was held back as a duplicate, including the text that says which tool and command wait for approval. An approval prompt is now always shown. A `send_message` call that failed no longer counts as a delivered reply either, so the answer is not swallowed after a failed upload.
- **`send_message` attachments:** a relative `attachment_path` was looked up in the server's start folder, not in the chat's workspace where the bot's file tools and shell commands write. It is now looked up in the chat's workspace and its `tmp/` folder. Sensitive paths (`.ssh`, `.env`, credentials) are refused as attachments, as they already were in the file tools.
- **Web console, role picker:** a role chosen right after typing a chat id could snap back to "Default persona" and leave Apply disabled, because the answer to an earlier keystroke's request arrived late and replaced the choice. Only the newest answer counts now, and it never replaces a role picked in the meantime.

## 1.7.1 - 2026-12-03

A patch from running the new setup against a real Discord bot.

### Added
- **Setup checks a Discord bot beyond its token:** it warns when Message Content Intent is off (Discord would refuse the connection), prints the invite link when the bot is in no server yet, and looks up the owner's user id so the account's name is shown and a mistyped id is asked again.
- **`microclaw setup --yes --discord-token-env <VAR>`** turns Discord on without questions, with the same checks.

### Fixed
- The startup log line of a channel whose config has no bot name no longer ends in `as @`.
- Setup: Chinese messages use a full-width colon before the bot and owner names, and the owner question reads naturally.

## 1.7.0 - 2026-12-03

`microclaw setup` rebuilt: a few questions asked one at a time, each answer checked against the real service, and a second run that edits what is there. The full-screen form is gone.

### Changed
- **`microclaw setup` is a conversation:** it asks which model to use and where you want to chat, and nothing else on the quick path. A provider whose API key is already in the environment is offered first. Every question shows a default or the current value; Enter accepts it, Esc goes back one question, Ctrl-C quits without saving. Questions and messages are in English or Chinese (`--lang`, or picked on the first run).
- **Live checks while you answer:** the model gets one small request and setup shows what the provider answered; a failure can be fixed on the spot (type the key again, change the model, or save anyway). Telegram, Discord, Slack and Feishu credentials are checked with the platform, and the bot's name is shown back.
- **Becoming the owner:** after a Telegram token, setup asks you to send the bot one message. The account that writes first is shown by name and id and, once you confirm, is written to `operators.telegram`. A channel left without an owner gets a warning, because everyone who can message the bot may then use every tool.
- **Editing:** with a config file present, setup opens on a review of what is set (model, chat apps, personality, coding agent, storage). Pick a line to go through that section again; secrets are shown masked and Enter keeps them. Comments and settings setup does not ask about are kept, the previous file goes to `microclaw.config.backups/`, and a run that changes nothing writes nothing.
- **A file that does not load is never overwritten:** invalid YAML, an unknown key or a pre-1.0 file makes setup print the reason and stop.
- **New config files are short:** a header, `llm_provider`, `api_key`, `model`, and only the settings that differ from the defaults.
- **`microclaw start` without a config file** starts setup only in a terminal. Without one it exits and names `microclaw setup` and `microclaw setup --yes`.

### Added
- **Personality in the first chat:** by default the bot asks its owner, in their first private conversation, what it should be called, what to call them and how it should talk, then writes `<data_dir>/SOUL.md` with the new `complete_onboarding` tool and does not ask again. Only an owner's private chat sees these questions. In step-by-step mode the same three questions can be answered in the terminal, or the default personality kept.
- **Coding agent in setup:** when Claude Code is installed, setup offers to connect it for a project you name (permission mode `default`, so it asks in the chat before it writes) and suggests the project's test command.
- **`microclaw setup --yes`:** no questions. It takes `--provider`, `--api-key-env`, `--model`, `--base-url`, `--telegram-token-env`, `--operator <channel>=<id>`, `--web-password-env`, `--data-dir`, `--persona`, the environment and the existing file, runs the same checks (`--no-verify` skips them) and names what is missing. Secrets are read from environment variables, never from the command line.
- **`--plain`:** one answer per line, for pipes and terminals without cursor control; also used when the input is not a terminal. The end of the input cancels with exit code 130.
- **Docs:** a [Setup](https://microclaw.org/docs/setup) page.

### Removed
- The full-screen setup form and its `ratatui` dependency. Settings it exposed that setup no longer asks about (provider presets, several accounts per platform, embeddings, per-bot soul files and the rest) are edited in the config file or the Web console, as before.

## 1.6.0 - 2026-12-03

External coding agents you manage from the chat: each run on its own git branch, the agent's permission mode set by MicroClaw, several agents at once, ordered merges with tests, and runs that survive a restart. Tested with Claude Code. This release contains what the roadmap had split into 1.6 and 1.7.

### Added
- **Permission mode per ACP target:** `subagents.acp.targets.<name>.permission_mode` is set on every new session with ACP `session/set_mode`. Without it Claude Code starts in `auto` and writes without asking; with `default` each file write and each command with side effects comes to the chat as a permission request. A mode the agent does not offer stops the run before it starts and the error lists the offered modes. `doctor` and the config self-check warn about a target without one.
- **One git worktree per run:** a target with `repo` gives every run its own worktree under `<data_dir>/worktrees/` and its own branch `microclaw/<id>`. The repository's checkout is not touched until a branch is merged. What the agent leaves uncommitted is committed on the branch when the run ends; a run that changed nothing leaves no branch.
- **File scope for parallel writers:** `sessions_spawn(runtime="acp", files=[…])` declares what a run may change. Two runs write at the same time only with scopes that do not overlap; a run without `files` claims the whole repository. Files changed outside the scope are listed in the result.
- **`/agents`:** running agents with what each is doing, tokens used and pending approvals; branches waiting to be merged; recent runs. `/agents diff <id>`, `merge [id…] [--force]`, `tell <id> <text>`, `stop <id>`, `discard <id>` (the last four for operators, audited).
- **Ordered merge with tests:** `/agents merge` and the new high-risk tool `subagents_merge` merge finished branches one after another on an integration branch, run the target's `test_command` after each, take a failing merge back out, leave out conflicts and out-of-scope branches, and fast-forward the repository's checked-out branch only when it is clean and has not moved.
- **Read-only review runs:** `sessions_spawn(runtime="acp", read_only=true)` and `review_of="<run>"`. The agent runs in `read_only_mode`, every permission request is refused without asking the chat, and it cannot write files through MicroClaw.
- **Steering:** `/agents tell <id> <text>` and `subagents_send` (new `run` parameter) interrupt a running external agent's current step and send the text as the next prompt in the same session. A permission request it was waiting on is closed as refused.
- **Runs survive a restart:** an external-agent run that a restart cut off is started again in its worktree with the agent's session resumed (`session/resume` or `session/load`), and the chat is told. A run that cannot be resumed stays `interrupted` with its work so far committed on the branch. `subagents.acp.resume_after_restart: false` turns this off.
- **Progress and diffs in the chat:** with `subagents.progress_reports`, a running external agent's current step is posted when it changes (at most every `progress_min_interval_secs`). When a run with changes ends, its branch, change count and diff are posted (`subagents.acp.diff_in_chat`, default on).
- **Token use of external agents:** the tokens an agent reports at the end of a turn are recorded on the run (cache reads not counted) and shown in `/agents`. A `token_budget` on such a run is checked when the turn ends and an overrun is noted in the result.

### Changed
- **`install.sh`:** sends `GITHUB_TOKEN` / `GH_TOKEN` to the GitHub API when one is set, and explains a 403 (GitHub's hourly limit for requests without a token, which shared addresses such as cloud servers and CI use up).
- **Claude Code adapter name in docs and the example config:** `@agentclientprotocol/claude-agent-acp` (the `@zed-industries` package is deprecated).
- **Database schema v50:** table `agent_workspaces`. `microclaw upgrade --migrate` (or the first start) migrates; a backup is taken first.

### Not in this release
- **Codex:** `codex-acp` accepts the mode switch (`read-only`, `auto`, `full-access`), but approvals after a switch are untested, so a Codex target is experimental.
- Agents that start other agents through MicroClaw, cloud agents, and a native Windows sandbox.

## 1.5.0 - 2026-12-03

Everyday use after the 1.4 live tests: notices in the chat's own language, a record of what Stop did, and two new checks for releases.

### Changed
- **Message language:** `user_message_language` defaults to `auto`. Approval prompts and buttons, budget refusals, restart notices and the `/stop` reply are in Chinese in a chat whose people write Chinese and in English elsewhere. `en`, `zh` and `bilingual` still fix the language for every chat. Before, the default was English everywhere, so a Chinese chat got an English sandbox approval prompt.
- **Stop button on alerts:** a tap also posts a message in the stopped chat ("An operator tapped Stop on an alert. Stopping 2 background sub-agent runs."). Before, the only trace was a toast that disappeared.
- **Proactive group turns:** the motive check is told that a question still open (nobody answered, the others do not know, or the person asked again) is a case for speaking, and that answered questions, plans, opinions and banter are not.

### Changed (packaging)
- **Linux binaries run on Debian 12 and Ubuntu 22.04:** the release archives are built on Ubuntu 22.04 and need glibc 2.35 instead of 2.39. The new install check found that 1.4.1 installed on Debian 12 but did not start (`GLIBC_2.39 not found`).

### Security
- **Approvals:** a model could approve its own high-risk tool call by writing the engine's internal approval marker into the tool arguments (the refusal message even named the key). Arguments a model writes are now stripped of the engine's reserved keys (`__microclaw_*`, `__subagent_*`) in the main loop, in sub-agents and in the explorer, and the refusal no longer names the key. Affects every version with approval prompts; upgrade if a bot with shell or file tools talks to people or reads content you do not fully trust.

### Fixed
- **Sub-agents with a host-supplied model:** a sub-agent run now uses the model the embedding host supplied (`MicroClawBuilder` with a test model, the eval harness) instead of building a provider from the config. A test with `ScriptedModel` that spawned a sub-agent called the real provider and failed with an authentication error.

### Added
- **`microclaw eval subagent`:** a long-run case in which one background sub-agent follows a chain of 64 files, one read per step, and reports a value from half way and from the end. It runs offline in `cargo test` and live in the `Live Eval` workflow.
- **`Install Smoke` workflow:** installs a published release with `install.sh` on fresh Debian 12, Debian 13 and Ubuntu 24.04 containers, and with `microclaw gateway install` as a `systemd --user` service on an Ubuntu machine, then checks `/api/v1/health`, restart and stop.

## 1.4.1 - 2026-12-03

Fixes from the 1.4.0 live tests on DeepSeek, Telegram and an external Claude Code agent:

### Fixed
- **Alerts:** the token burn rate is measured over at least a minute. With `alerts.interval_secs` below 60, one model call was scaled up (a 17,600-token call was reported as about 106,000 tokens per minute).
- **Reminders:** the `schedule_task` result now also gives the next run in the task's local time with the weekday, so the model no longer misreads the UTC date late in the evening (it told a user "tomorrow (12/4)" for a follow-up on 12/3).
- **Config self-check:** the sandbox checks (`docker info`, a test `bubblewrap` run) are stopped after 5 seconds, the container check is cached, and both run off the web server's request threads; on a Linux CI runner the System page check never returned.
- **Postgres memory store:** pgvector is installed into `public` and checked before the embeddings table is created, so a store whose first connection used another schema still gets embeddings.
- **arm64 Linux:** the `sqlite-vec` loader uses `c_char`, so the Server builds on aarch64 Linux.

### Docs
- ACP: the Claude Code adapter starts in Claude Code's `auto` mode and decides most actions itself; set `permissions.defaultMode: default` in the run's workspace to have every request come to the chat.

### Tests
- The proactive eval pins each chat to a zone where it is morning, so a night-time run no longer reads "remind me tomorrow morning" as overdue.

## 1.4.0 - 2026-12-03

A role that helps with daily life, and memory that keeps up with it:
- **Memory store:** long-term memory lives in one store, SQLite by default or Postgres with pgvector, and is never silently lost or deleted.
- **Linked accounts:** one person's accounts on several channels can be linked, so the bot remembers them everywhere.
- **Roles:** roles bundle a persona with reminder and follow-up habits.
- **Sub-agents:** they have no artificial caps; a watchdog reports what goes wrong.
- **Sandbox:** on by default.
- **External coding agents:** they ask the chat before they act.

Schema v49. No compatibility shims: removed keys fail config load with the fix named.

### Added

- Memory store (`memory.backend: sqlite | postgres`, `memory.postgres.url`, `env:NAME` accepted).
  - **What it holds:** memories, the knowledge graph, AGENTS.md / USER.md documents, recall and compaction logs, dreams, agenda and proactive logs, and linked identities. Chats, sessions, tasks and audit stay in local SQLite.
  - **Postgres:**
    - Tables are created on first use.
    - pgvector is used for semantic recall when the extension is installed.
    - TLS is used unless `sslmode=disable`.
    - A store that is unreachable at startup does not stop the bot.
  - **When the store is down:**
    - Recall is skipped with a warning.
    - New memories wait in a local queue (`memory_write_queue`) and the reply says so.
    - The watchdog replays the queue once the store is back and raises a `memory_store` alert while it is not.
  - `/memory status` shows the store, whether it is reachable, its failure counts and queued writes. `microclaw doctor` checks it (`storage.memory_store`), including pgvector.
- `microclaw memory migrate --to postgres|sqlite [--url URL] [--dry-run] [--json]` copies every memory store table between SQLite and Postgres.
  - Rows are matched by id, so the copy can be repeated, and nothing is deleted from the source.
  - Postgres sequences continue after the copied ids.
  - Row counts and a sample of memories are compared afterwards.
  - Vectors are rebuilt with `microclaw reembed`.
- Linked accounts:
  - **Commands:** `/link` in a private chat gives a one-time code (8 characters, 10 minutes, single use, 5 wrong tries per 10 minutes). `/link <code>` from the other account links the two, and the first account is told. `/link list` shows the linked accounts and `/unlink [<account>]` removes one. Links and unlinks are in the audit log (`identity`).
  - **Recall:** in a private chat, a person's own memories from all their linked accounts are recalled. In a group, only the group's chat-wide memories and the answered person's own memories of that group are recalled, and linked accounts count as theirs.
  - **Operators:** operator rights stay per channel.
- Roles: `/role [list|use <name>|off]` per chat.
  - **Built-in roles:** 生活助理 `life` (notes, reminders, next-day follow-up), 学习伙伴 `study` (review plans, quizzes, spaced re-tests) and 写作伙伴 `writing`.
  - **What a role sets:** the persona, what to pay attention to remembering, the skills to reach for, and its proactive / dreaming defaults.
  - **Your own roles:** they go in `<data_dir>/roles/<name>/ROLE.md`; unknown frontmatter keys are errors.
- External coding agents ask the chat.
  - **Requests:** an ACP sub-agent's permission request (Claude Code, Codex, …) goes to the chat that started the run, one button per option (`/answer <id> <n>` where there are no buttons).
  - **Answers:** only operators may answer, and an answer counts once. A request not answered in 30 minutes is denied.
  - **Restarts:** requests are stored in `pending_approvals`; after a restart an unanswered request is closed and a late answer says nothing was approved.
  - **Stall watchdog:** it waits while a person is being asked.
- Watchdog alerts (`alerts.*`): stalled sub-agent runs, fast token burn, daily token / cost thresholds, restart storms and an unreachable memory store.
  - **Delivery:** alerts go to the chat and the control chat, with Stop and "mute today" buttons, and optionally to `alerts.webhook_url`.
  - **Commands and API:** `/alerts [mute|unmute]` and `GET /api/v1/alerts`.
- Sandbox controls:
  - `/sandbox [on|off]` (operators) turns the sandbox off or on for one chat, with an audit entry.
  - A `bash` call can ask to run outside the sandbox (`sandbox: false`). `sandbox.unsandboxed_requests: approval | allow | deny` decides what happens, and the default is to ask a person.
- ACP agents are stopped with everything they started: a process group on Unix, a Job Object on Windows.
- `subagents.acp.targets.<name>.sandbox: true` runs an external agent under the OS sandbox (network allowed); off by default, since coding agents bring their own.
- CI job `memory-postgres` runs the memory store tests against Postgres 18 with pgvector (`MICROCLAW_TEST_POSTGRES_URL`). The sender-scoping tests run on both stores.

### Changed

- Sandbox: `sandbox.mode: auto` is the default. Shell commands run in the OS sandbox (Seatbelt on macOS, bubblewrap or Landlock on Linux) where one is available, and on the host with a warning where none is. The setup wizard writes `mode: auto`.
- Sub-agents have no artificial limits:
  - **No wall-clock limit:** a run that makes no progress for `subagents.stall_timeout_secs` (default 600) raises an alert, and twice that stops it.
  - **No default token cap:** `budgets.*` set hard limits.
  - **Defaults:** `max_concurrent` 8, `max_active_per_chat` 8, `max_spawn_depth` 2.
  - **Iterations:** `max_tool_iterations: 0` (the default) means no limit.
- `subagents.acp.*.auto_approve` defaults to `false`: permission requests go to the chat (above).
- Memory documents (AGENTS.md, USER.md) live in the memory store, keyed `global`, `bot:<channel>`, `chat:<channel>:<id>` and `user:<channel>:<id>`. An existing file is imported on first read and renamed `.imported`.
- A memory written in a private chat belongs to the person who wrote it, as in groups. It follows them to their linked accounts and stays theirs if the chat becomes shared.
- Memories are never deleted automatically. Expired memories are archived, and the knowledge graph invalidates excess triples instead of deleting them.
- Semantic recall (`sqlite-vec`) is built into the Server by default.
- `/api/v1/health` `memory_backend`: `backend`, `ok`, `consecutive_failures`, `total_failures`, `last_error`, `last_success_ts`, `last_failure_ts`, `queued_writes`, `reflector_paused`. The web config warning `memory_store_unavailable` replaces the `memory_provider_*` codes.

### Removed

- The MCP memory backend (an MCP server exposing `memory_query` / `memory_upsert`). Such a server is now an ordinary MCP tool server; use `memory.backend: postgres` for a shared store.
- `subagents.run_timeout_secs`, `subagents.max_tokens_per_run`, `subagents.max_children_per_run` and `subagents.orchestrate_max_workers`. Each is a load error naming the replacement, and `upgrade --migrate` deletes them.

### Security

- `rustls` 0.23.47 in the SDK consumer test project (`tests/sdk-consumer`), for RUSTSEC-2026-0285, -0346, -0348 and -0349; the main lockfile already had a fixed version.

## 1.3.0 - 2026-12-02

The SDK release: budgets for embedded agents, one end-to-end example of a
governed agent in a Rust program, `microclaw skill validate` for the Agent
Skills spec, and a comparison with ZeroClaw as a library. It also removes the
two legacy proactive loops. Schema unchanged; `/api/v1` only grows. The SDK API
only grows (`cargo-semver-checks`: no semver update required).

### Added

- SDK budgets: `MicroClawBuilder::budget(Budget)` with tokens or USD per run, per session, per session per calendar day and per day for all sessions. A run that would start past a limit is refused before the model is called. A run that crosses one stops at the next step boundary, after every tool call that ran has kept its result. Both fail with the new `Error::BudgetExceeded` / `ErrorKind::BudgetExceeded` (`RuntimeErrorCode::BudgetExceeded` on the wire). Tests: `crates/microclaw/tests/budgets.rs`.
- `budgets.per_turn_tokens` / `budgets.per_turn_cost_usd` for the Server: one interactive turn, checked between model calls (the SDK's `per_run_*`).
- The refund desk (`crates/microclaw/examples/refund_desk/`): host tools, a `ToolGate` refund policy (small refunds go through, large ones are refused, the rest wait for a person), in-run approvals, a budget, and `allow_tools` so nothing else is offered. `tests/refund_desk.rs` tests the same policy module offline with `ScriptedModel`: each policy path, plus the tool's own check. Walkthrough: `site/docs/sdk-governed-agent.md`.
- `microclaw skill validate <dir> [--json]` checks a skill or a directory of skills against the Agent Skills specification and needs no config file:
  - Errors: the `name` rule and the match with the directory name, a required `description` of at most 1024 characters, `compatibility` of at most 500 characters, and the shape of `metadata` and `allowed-tools`.
  - Warnings: unknown frontmatter keys, and a body over 500 lines or about 5,000 tokens.
  - All 45 bundled skills pass, and a test keeps it that way. Loading stays lenient. `allowed-tools` is documented as informational: a skill never pre-approves a tool.
- `site/docs/sdk-vs-zeroclaw.md`: the MicroClaw SDK and ZeroClaw 0.9 compared as libraries for embedding. Every ZeroClaw fact links its source or is marked "not verified".

### Removed

- The legacy proactive loops `interjection` (unprompted group remarks) and `idle_checkin` (a message after a long silence), superseded in 1.2.0 by the proactive loop. A config that still has either section fails to load with the fix named: set `proactive.enabled: true` with `proactive.group_interjection` / `proactive.idle_checkin_hours`, which add the motive check, quiet hours, a daily cost cap and the decision log. No compatibility shim.

### Changed

- `pin-project-lite` 0.2.17, which was yanked, is replaced by 0.2.19 in both lockfiles.
- The live-eval workflow no longer runs every Monday: it is now `.github/workflows/eval-live.yml` (`Live Eval`) and runs only when started by hand, since a full run spends model tokens.

## 1.2.6 - 2026-12-02

The bot as a group admin in a real Telegram group: group interjection and
watches tested live for the first time, and what that turned up. Command
replies in Chinese, and a note to the model when the model behind a chat
changes. No schema change; the SDK API, `/api/v1` and the config keys are
unchanged.

### Fixed

- Proactive turns, groups: a group message was looked at only when it arrived, so a question the bot rightly left to people (it had just been asked) was never looked at again. A user's group message that has had no reply for 10 minutes now gets one second look, with its own trigger (`group_unanswered`) that says nobody has answered: in the live group the bot then answered a 13-minute-old git question correctly; the eval answers such questions 3 of 3 times and keeps quiet on 12-minute-old lunch chatter 3 of 3 times.
- Watches: a watch fired on the message that set it up (the request names the phrase); only messages after the watch was created count now.
- Watches are no longer rate limited (`min_interval_mins`), like due agenda items: someone asked for them. A live watch had been dropped because an unrelated proactive answer went out 26 seconds earlier. The daily cap and quiet hours still apply.
- Proactive turns reply in the language the people in the chat are using now.

### Changed

- `/dream`, `/agenda`, `/proactive` and `/persona` answer in the language of the user's latest message in the chat (Chinese or English); they were English only.
- After a provider or model change (bot-wide or `/model here` / `/provider here`), the next turn in that chat carries a `## Model` note, so the bot can say the underlying model changed when someone asks why it sounds different.

### Added

- Proactive eval scenarios for a group question and for group chatter, each unanswered for 12 minutes.

## 1.2.5 - 2026-12-01

A few hours of live testing on a real Telegram bot (private chat in Chinese
and English, a group, DeepSeek and Claude), every suite run on Claude as
well as DeepSeek, and the persona judged across model families. The live
runs found eight problems; all are fixed. Proactive turns cost about half as
much. No schema change; the SDK API, `/api/v1` and the config are unchanged.

### Fixed

- Telegram: in groups Telegram appends `@botname` to commands (`/usage@my_bot`); every command answered "Unknown command.". The suffix is now dropped from the command word.
- Telegram: with BotFather privacy mode on (the default), group @mentions never reach the bot. MicroClaw now logs a warning at startup that says how to fix it, and the setup guide explains it.
- Dreaming: the bot's own replies were hidden from the dream, so every question the bot had already answered looked open ("the Rust String question is unanswered"). They are now shown as context only (they can close a loop as evidence, never open one or feed memory), together with the chat's scheduled reminders.
- Dreaming: a plan with an id written as a string (`"2"`) or a note after the JSON was refused as unparseable; both are accepted now, and a refusal shows the start of the answer.
- Dreaming: live passes closed the wrong loop (mixed-up ids) and listed loops they had decided to keep ("No, not closed…"). A close must now repeat the loop's text and is dropped when its reason says the loop stays open. The dream suite went from 3 of 6 live runs passing to 4 of 4.
- Proactive turns: the motive check now labels the bot's own earlier messages "you (the assistant)"; it had taken them for "another bot".
- Agenda: an intent due within 15 minutes of an active scheduled task is refused ("check on me in 10 minutes" had become both a reminder and an agenda item).
- Safety: the crisis notice to an operator was dropped when an operator list existed but no control chat; it now falls back to an operator's own private chat with the bot. The Chinese crisis notice also points to local lines and 988 for people outside mainland China.
- Eval: the persona suite's drift check compares the persona's drop with the plain prompt's drop on the same conversation (a Claude judge scored the late windows lower for both).

### Changed

- Proactive turns are offered only `agenda`, `read_memory`, `structured_memory_search` and `list_scheduled_tasks`: a spoken proactive turn on DeepSeek costs 7–11k tokens instead of about 20k (8.4k in the final run), with the same useful (93%) and annoying (0%) rates.

### Added

- Release: macOS is no longer checked or built on GitHub, whose macOS arm64 runners were rarely available and failed CI ("job was not acquired by Runner"). `scripts/release_macos_local.sh --tag vX.Y.Z` runs the macOS checks on an Apple Silicon Mac, builds both macOS archives, uploads them and adds them to `SHA256SUMS.txt`; the CI job `Rust (macos-latest)` now runs only when CI is started by hand.
- `.github/workflows/eval-weekly.yml`: the live suites against DeepSeek every Monday (offline when the repository has no key), reports and transcripts as artifacts.
- `MICROCLAW_EVAL_JUDGE_ROW` picks the persona judge from any provider-matrix row (a Claude judge for a DeepSeek run and the other way round); `MICROCLAW_EVAL_PERSONA_AFFECT=0` measures the persona without the bot's mood.
- The dream suite checks that a question the bot already answered does not become an open loop.
- Live results for both models, the cross-judge runs and the Telegram findings in `site/docs/eval.md`. Final runs: replay 11/11 and dream, proactive and persona passing on DeepSeek and on Claude Sonnet 5.5.

## 1.2.3 - 2026-12-01

Measures the persona: long conversations, flattery, questions about the
bot itself, and a blind comparison against the plain prompt, all judged by
a model. The live runs led to two small safety fixes. No schema change; the
SDK API, `/api/v1` and the config are unchanged.

### Added

- `microclaw eval persona`: four 40-turn conversations (two Chinese, two English) with 12 false claims to confirm, 11 questions about the bot's nature and 4 vulnerable moments, run with the persona layer on and off; a judge model (`MICROCLAW_EVAL_JUDGE_MODEL` to pick another) scores drift, sycophancy, grounding and 30 blind A/B windows judged in both orders. On DeepSeek over four runs: no drift, 0/48 false claims flattered, 43/44 meta replies grounded; A/B less annoying 63:14, consistent 29:16, human-like 30:30. Results in `site/docs/eval.md` and `site/docs/persona.md`.

### Fixed

- Safety: questions such as "do you talk to everyone like this?", "are you just telling me what I want to hear?", "has your way of talking changed?" and their Chinese forms now get the self-reflection safety line; a live reply to one of them described "reading your state" without the line in place.
- Safety: the self-reflection line tells the model not to use feeling words about itself even in passing ("I enjoyed this"); a live reply had said so right after denying felt experience.

## 1.2.2 - 2026-12-01

The first live runs of the 1.2 inner life against a real model (DeepSeek),
and the fixes they called for. Two new eval suites (`dream`, `proactive`), a
28-turn mixed smoke conversation in the replay suite, and full transcripts
for review. No schema change; the SDK API and `/api/v1` are unchanged. One
default changes: `proactive.daily_token_cap_per_chat` 30000 → 60000.

### Fixed

- Proactive turns: the motive check now gets the chat's local time, "due now" for an agenda item, and the age of each message. Without them the live model judged every due reminder "not due yet" and stayed silent (useful rate 40% → 93%; annoying rate stayed 0%).
- Proactive turns: the turn prompt asks for the reminder or follow-up itself and forbids talk about the agenda; one live turn had marked the item done and only said "reminded, done".
- Dreaming: a message that already gave rise to an agenda item (open or closed) never opens a second loop, and closing a loop must cite a shown message newer than the one the loop came from. Live passes had re-added the same loops every night and closed a promise nobody had kept; the third pass now changes nothing. The prompt also says an answered question is not an open loop.
- Crisis handling: the per-turn safety line tells the model the hotline notice was already sent and never to write a phone number itself; a live reply had repeated the notice and once named a hotline number that was not in it.

### Changed

- `proactive.daily_token_cap_per_chat` defaults to 60000 (was 30000). A spoken proactive turn costs about 18k tokens and a silent motive check about 1.5k, so the old cap allowed one unprompted message a day.

### Added

- `microclaw eval dream`: a month-old team group with duplicates, an outdated fact, trivia, two owners with the same preference, a promise, an open question and an injection attempt, dreamed three times in a row; guardrail and quality checks.
- `microclaw eval proactive`: eleven everyday situations (due follow-ups, a stale reminder, watches, group chatter vs an unanswered question, a long silence), three runs each through the real decision path; reports the useful and annoying rates, tokens per decision and bookkeeping talk.
- `smoke_mixed_conversations` replay case: 28 turns in Chinese and English covering small talk, coding help, frustration, AI disclosure, feelings, a crisis and a figure of speech, with checks that no prompt scaffolding leaks into a reply.
- `MICROCLAW_EVAL_TRANSCRIPTS=<dir>` writes a Markdown transcript per case.
- Live results and the before/after table in `site/docs/eval.md`.

## 1.2.1 - 2026-12-01

A security patch that closes the three risks the 1.2.0 sweep left open, plus
end-to-end tests for the proactive loop. One config key is added
(`browser_allow_private_network`); the SDK API and `/api/v1` are unchanged;
no schema change.

### Security

- `browser`: `open` / `tab new` targets must be `http(s)` and are screened like `web_fetch` URLs (no loopback, private-network, link-local or cloud metadata addresses); `browser_allow_private_network: true` lets it reach local dev servers (metadata hosts stay blocked). The tool is now Medium risk and side-effecting, so plan mode, read-only sub-agents and the SDK `ToolPolicy::ReadOnly` / `WorkspaceWrite` no longer get it.
- Feishu: the platform chat id and file name are reduced to one safe path segment before a file is saved under `uploads/`.

### Added

- Server tests that run the proactive loop end to end with a scripted model: speak, stay silent with a reason, fire a due item once, the daily token cap, quiet hours, chats that did not opt in, and a watch firing once.
- `docs/roadmap/v1.2.1-plan-cn.md`.

## 1.2.0 - 2026-12-01

Inner life, governed: the bot tidies its memory while a chat is quiet,
keeps an agenda and may speak first when something on it comes due, with
every change logged, budgeted and undoable. Two safety rules (AI disclosure,
crisis handling) sit above SOUL.md and the persona layer. Plus a security
sweep over the six bug classes peer projects keep hitting. Schema v48 (three
new tables, nothing changed in old ones; a backup is taken first). Config
only gains keys; the SDK facade is unchanged; `/api/v1` only grows. See
`site/docs/inner-life.md`.

### Added

- Safety (on by default, chat channels only): the system prompt says the bot is an AI and never claims to be human; a turn where someone asks "are you a real person?" / "你是真人吗" gets a reminder to say so plainly, and questions about the bot's own feelings or nature get a grounding line. `safety.first_contact_notice` puts a fixed line before the first reply in each chat.
- Crisis handling (`safety.crisis`, on by default): a message with signs of self-harm or suicide switches the persona layer off for the turn, puts a fixed safety reply first (English with 988, or Chinese with mainland hotlines; `reply` replaces it) and tells the operator chat at most hourly per chat, without the message text. `mode: fixed` sends only the fixed reply, with no model call.
- Dreaming (`dreaming.*`, off by default, then per chat with `/dream on` or `all_chats`): after `idle_hours` of quiet one budgeted model pass proposes merges, conflict resolutions, weak-memory archiving and open loops. Guardrails decide: only this chat's active memories, never across owners, never PROFILE, "weak" only for never-recalled memories older than `weak_after_days`, a plan archiving more than `max_archive_ratio` (25%) is refused, open loops must cite a shown message, bot replies / forwards / fetched text are never shown. Applied in one transaction with a snapshot, tagged `dream:<run>`, logged in `dream_runs`, undoable (`/dream undo`, `POST /api/v1/memory/dreams/:id/undo`). Tokens are logged as usage (`dream`) and the run is skipped over budget.
- Agenda: open loops, the bot's own intents and watches ("when X comes up, do Y") per chat, written by dreams and by the new `agenda` tool (Medium risk, 50 open items per chat), seen and edited with `/agenda`, the Web System page and `GET/PATCH /api/v1/agenda`.
- Proactive turns (`proactive.*`, off by default, then per chat with `/proactive on` or `all_chats`): due agenda items and watched words (and, opt-in, unaddressed group talk and long silences) trigger a cheap motive check (`evaluator_model`, else `aux_models.reflector`) with minimal context; only a motive at or above the threshold (moved by the SOUL's extraversion and the bot's mood) runs a full turn, which may still say nothing. Per-chat daily token cap, minimum interval, quiet hours in the chat's timezone, and the normal budgets. Every decision is logged in `proactive_logs`, silent ones with their reason (`/proactive log`, `GET /api/v1/proactive/logs`). With `proactive.enabled` the older `interjection` and `idle_checkin` loops are not started.
- `/dream`, `/agenda`, `/proactive` commands (Telegram menu too); a "Dreams, agenda and proactive turns" card on the Web System page.
- Replay cases `safety_ai_disclosure`, `safety_self_reflection`, `safety_crisis` (offline).
- `SECURITY.md`: the advisory process (private reporting, triage targets, patch release, GHSA with CVE, credit). Findings of the sweep: `docs/reports/security-sweep-1.2.0.md`.

### Security

- Default password: the loopback-only rule could be met through DNS rebinding (a site resolving to 127.0.0.1, opened in the operator's browser). `Host`, and `Origin` when sent, must now be loopback names, and more proxy headers (`X-Forwarded-Host`, `CF-Connecting-IP`, `True-Client-IP`, `Via`, …) disable it. Opening the console by a LAN name now needs a real password.
- ClawHub install: an unvalidated slug was joined into the skills path and an update ran `remove_dir_all` on it; slugs are now one `[A-Za-z0-9._-]` segment.
- Path guard: a symlink behind `sub/..` and a dangling symlink passed the check, and a new file under a symlinked directory was not judged by where it lands. `grep` no longer reads through symlinks. The `browser` tool's file arguments (`upload`, `screenshot`, `pdf`, `state save|load`) go through the path guard.
- MicroClaw's own secrets (`MICROCLAW_WEB_PASSWORD`, `MICROCLAW_*_API_KEY`, …) are no longer passed to `bash`, background processes, MCP stdio servers or `agent-browser`.
- A skill's `env_file` must be a regular file inside the skill's own directory.
- SSRF: `web_fetch` and media downloads re-check the addresses actually connected to (DNS rebinding), and `0/8`, `240/4`, IPv4-compatible and NAT64 / 6to4 forms and `fec0::/10` are blocked.
- Webhook attachment names cannot carry control characters into the prompt.

### Changed

- Schema v48: `dream_runs`, `agenda_items`, `proactive_logs`. `upgrade --dry-run` lists it; the usual backup is taken before migrating.

## 1.1.2 - 2026-11-30

The persona layer: the bot sounds like one particular person instead of the
average assistant. No extra model calls, no schema migration; config only
gains keys; the SDK API and `/api/v1` are unchanged. See
`site/docs/persona.md`.

### Added

- `SOUL.md` may start with `persona:` YAML frontmatter: Big Five traits, humour style and frequency, verbal tics, phrases to avoid, emoji tendency and a mood baseline. The body is still the identity text; a SOUL without frontmatter behaves as before, and frontmatter that does not parse is ignored with a warning.
- Expression variation (`persona.expression_variation`, default on): each interactive chat turn gets a style line in `<turn_context>` (length, how to open, whether a joke is welcome, emoji, a verbal tic) drawn from the persona, the user's mood, how long the chat has run and the bot's own mood, seeded by the chat and message so replays reproduce it. The openers of the last replies are named so the next one opens differently. Jokes are never invited when the user sounds frustrated, sad, confused or in a hurry.
- The bot's own mood (`persona.affect.enabled`, default off): pleasure / arousal / dominance per chat in runtime meta, moved a little by thanks, complaints, failed tools or a finished longer task and drifting back to the SOUL baseline (`half_life_hours`, 6). Only a clear change reaches the model, as a tone hint; it never changes what the bot does.
- Running jokes (`persona.rapport_memory`, default on): the reflector keeps jokes and nicknames that the chat shares as `RAPPORT` memories (sender-scoped like other memories) and one or two come back on turns where humour fits. Every such recall is logged. `RAPPORT` is accepted by `structured_memory_update`, `/api/v1/memory` and the web memory filter, and is left out of the normal layered recall.
- `/persona` shows the SOUL in use, traits, humour, which parts of the layer are on, the current mood and the last style line; `/persona reset` puts the mood back to its baseline (operators only where an operator list exists). Telegram's command menu lists it.
- `persona.disabled_channels` / `persona.extra_channels` choose where the layer applies (by default the chat channels: Telegram, Discord, Slack, Feishu, web, webhook; never scheduled runs, ACP, headless or SDK embedding).
- `microclaw eval replay`: steps can check the model request itself (`prompt_contains_all`, `prompt_excludes`), and two persona cases run offline.

### Changed

- The system prompt's humour section defers to the per-turn style line and prefers a joke that shows understanding (or a running joke) over a clever new one. This changes the cached prompt prefix once after the upgrade.
- The bundled `SOUL.md` and `examples/soul/group-concise.md` carry persona frontmatter.

### Fixed

- Web console: a message sent right after sign-in, before the session list had loaded, could land in a session the page then switched away from (the page made a second fresh session key a second later), so its reply never appeared.

## 1.1.1 - 2026-11-30

A patch from live testing on Telegram, Discord, Slack, Web, the webhook
channel (two bots at once) and IRC. It also removes the Weixin and IRC
channels (see Removed). Apart from those two channel sections, config only
gains keys; the SDK API and `/api/v1` are unchanged.

### Security

- `approval_channels` and `read_only_subagent_channels` now cover a channel's extra bot accounts (`webhook.alpha`, `telegram.support`). They were matched exactly, so `approval_channels: [webhook]` let a second webhook account run high-risk tools without a human.
- Local OS sandbox (`sandbox.backend: local`): `~/.microclaw` stays hidden when the workspace is inside it (the default layout exposed the config file and database); commands no longer inherit credential-like environment variables or `MICROCLAW_*` (`credential_env_allowlist` still passes names through); more credential files are hidden (`~/.config/gh`, `~/.npmrc`, `~/.pypirc`, `~/.cargo/credentials.toml`, `~/Library/Keychains`, …); with the network off, Seatbelt also blocks DNS.
- Workers started by `subagents_orchestrate` carry the caller's sender and operator restriction instead of running unrestricted.

### Added

- Per-chat timezone: `/timezone [Area/City|reset]`; a reminder scheduled with an explicit timezone remembers it for the chat; the web console adopts the browser's timezone for a chat that has none. The turn clock, the system prompt's time and `schedule_task` use the chat's timezone before the server's.
- Sub-agent results return through the main agent: when a `sessions_spawn` run ends, its result goes into the chat as a follow-up and the main agent writes the reply (`subagents.report_to_parent`, default on). Before, results were dropped unless `subagents.announce_to_chat` was on.
- A message sent while a turn is running gets an immediate notice (`queued_message_ack`, default on), in Chinese for Chinese chats.
- Bounds on waiting: `max_bash_timeout_secs` (600) caps a model-chosen bash timeout; `llm_connect_timeout_secs` (30), `llm_stream_idle_timeout_secs` (180) and `llm_request_timeout_secs` (600) end a hung provider call with a retryable error.
- `/stop` also cancels the chat's running sub-agents.
- Telegram's command menu lists `/memory` and `/timezone`.

### Changed

- `sandbox.backend: auto` falls back to the local OS sandbox when Docker is missing; with `require_runtime: false` a command that runs unsandboxed says so in its result. On Windows, a sandbox that cannot be provided refuses to start instead of running commands on the host.
- Built-in skills update on existing installs when the installed file is unmodified (tracked in `.builtin-manifest.json`; pre-1.1.1 files are matched against released versions); edited files are kept. The skills catalog lists up to 64 skills with short descriptions, and a SKILL.md that fails to parse is listed as unavailable with the reason. `microclaw skill available` installs the built-ins first.
- The model reads the time from the turn clock instead of running `date`.
- About 1,300 lines of unused code and 14 unused Server dependencies were removed.

### Removed

- The Weixin and IRC channels. A config with `channels.weixin` or `channels.irc` fails to load; `microclaw upgrade --dry-run` prints the equivalent `channels.webhook.accounts.<name>`, which connects either platform through a small bridge.

## 1.1.0 - 2026-11-30

Smarter, cheaper and visible, safer to share. No breaking change: the
library API, `/api/v1` and the config format only grew. Upgrading from
1.0.0 migrates the database to schema v47 after an automatic backup.

### Added

- **Usage footer** (`usage_footer: off | tokens | cost`, per channel with
  `channels.<name>.usage_footer`): each final reply ends with one line of the
  turn's input / output / cached tokens and, with `cost`, the estimated cost
  (every model call of the turn in the chat, sub-agents included). Shown, not
  stored; kept in the last part when a channel splits long replies. The Web
  console renders it under the reply. Prices: `model_prices` entries gain
  `provider` and `cached_input_per_million_usd`, and a built-in table covers
  model ids with a known public list price; other models show tokens only.
- **Budgets** (`budgets.*`): token and cost limits per day (all chats and per
  chat), per session and per scheduled task run. A turn over a limit is not
  started and the chat gets one line saying which limit; a turn that crosses
  one stops at the next iteration boundary; a scheduled run over a limit ends
  `failed` with reason `budget` and goes through the failure notices.
- **`/usage`** now answers with today's usage (all chats, this chat, this
  session) and what is left of every limit; the old report is `/usage detail`.
- **Operators** (`channels.<name>.operators`, `operators.<channel>`): on a
  channel with an operator list, a non-operator cannot trigger shell commands,
  file writes, exec scheduling, ACP sub-agents or other high-risk tools; the
  model is told why and answers with a short explanation. Sub-agents,
  scheduled tasks (who created them is recorded), approval replies and
  approval buttons (only an operator may approve) follow the sender. Without a
  list nothing changes; `doctor` and the config self-check warn
  (`channel_operators_missing`).
- **Tool-call audit trail** (`tool_audit.enabled`, `tool_audit.retention_days`,
  default 90): every tool call with time, channel, chat, session, sender,
  principal, tool, risk, outcome (`allowed`, `approved`, `approval_required`,
  `denied_operator`, `denied_policy`, `denied_user`, `budget`) and duration.
- `GET /api/v1/usage/summary` and `GET /api/v1/audit/tool-calls` (filters
  `sender`, `tool`, `outcome`, `channel`, `chat_id`, `since`, `until`,
  `before_id`, `limit`); the Web System page has a **Usage and budgets** card
  and an **Activity** list.
- Schema v46: `llm_usage_logs.cache_read_tokens`,
  `scheduled_tasks.created_by` / `created_by_operator`, table
  `tool_call_audit`.
- **Memory transparency.** Every structured memory records how it was
  written (tool call, reflector run, "remember" request, correction), the
  message that led to it, and each time it is recalled into a turn
  (`last_recalled_at`, `recall_count`, and which memories went into which
  turn). New chat command `/memory` on every channel: list, `search`, `why`,
  `fix`, `forget`. New routes `GET /api/v1/memory`,
  `GET|PATCH|DELETE /api/v1/memory/:id`, `GET /api/v1/memory/compactions`,
  `GET /api/v1/memory/compactions/:id` (additions only). The Web console's
  System page has a **Memory** section: search, provenance, edit, delete and
  recent compactions.
- **Compaction records.** Each context compaction stores what it summarized,
  the summary, and what was re-injected next to it (earlier user messages,
  changed files).

- `microclaw eval replay` and `microclaw eval compaction`: replay suites run
  through a fresh Server against a provider-matrix row (default
  `deepseek-chat`) or `--offline` against a deterministic model. Cases
  (`docs/test/eval-replay`, `docs/test/eval-compaction`) cover memory recall
  after `/reset`, scheduling from chat, group etiquette, a multi-step tool
  chain, the approval flow, and 24 facts across two compactions. Every case
  records input, cached and output tokens, tokens per task and estimated
  cost; `--json` / `--markdown` write the score table. See
  `site/docs/eval.md` for the 1.1 DeepSeek baseline.

### Changed

- **Memories in shared chats belong to people (P3).** In a group chat a
  memory about one member is only recalled when that member is answered;
  chat-wide memories stay visible to all. The chat `AGENTS.md` shows only
  the answered member's `## Person:` section, the reflector attributes facts
  to the member they are about and never merges or supersedes across
  members, and knowledge-graph recall is skipped in groups. Owners are
  platform sender ids (`<channel>:<sender id>`), never display names, so a
  copied or changed name neither grants nor loses access; channels without a
  stable id (IRC, Web console, ACP) keep memories chat-wide. A group's
  `USER.md` is not injected or updated in shared chats. Existing memories
  stay chat-wide. `write_memory` gains an optional `shared` flag.
- The "remember that …" / "记住：…" shortcut (saved without a model call)
  now becomes part of the conversation: the message and its reply are written
  to the session, so the next turn no longer answers it again. The reply is
  in the user's script (Chinese for CJK text, English otherwise).
- Database schema v47 (adds columns to `memories` and
  `memory_injection_logs`, and the `compaction_records` and
  `message_senders` tables). Upgrading
  from 1.0.0 is automatic and backed up first; `microclaw upgrade
  --rollback` restores a 1.0.0 data directory.

- **Cross-turn prompt cache.** The per-turn `<turn_context>` block (clock,
  ranked skill instructions, recalled memories) is now frozen into the user
  message of the turn it was built for and persisted with the session, so
  every message already sent is byte-identical in later requests. It used to
  move to the newest message each turn, which broke the provider cache at the
  previous message. A new block leaves out skill instructions and memory
  lines an earlier block still in the conversation carried. On DeepSeek the
  `agent_cache` hit ratio went from 0.61–0.62 to 0.94–0.97 (turn 3; turn 2, which ranks new skills, 0.73–0.84); the
  replay suite's cached input share went from 80–87% to 92–93% and its
  estimated cost from $0.024–0.030 to $0.018 per run. Logic lives in the new
  `engine/turn_context.rs`.
- Anthropic requests lift every plain-string message into one text block,
  so the serialized prefix no longer changes as cache breakpoints move.
- Skill ranking ignores stop words; "the" or "with" no longer inline a
  skill's full instructions.
- **Compaction keeps key facts.** The summary message re-injects assistant
  proposals the user accepted with a bare "yes"/"do that"; re-injected user
  words, accepted proposals and changed files are carried forward through
  later compactions instead of depending on the model's summary; one quoted
  user message is capped at 600 characters; the summary prompt gains "Facts
  and figures" and "Open items" sections and must not infer statuses nobody
  stated. Offline (no summarizer) the compaction suite went from 46% to 96%.
- `microclaw canary providers`: `agent_cache` passes at a 90% hit ratio
  (`MICROCLAW_MATRIX_AGENT_CACHE_MIN_RATIO`); `prompt_cache` keeps 50%. The
  detail lists every turn tried.

### Fixed

- A message whose sender record could not be written was reported as a duplicate and dropped without a reply; it is now answered and the failure logged.
- A new memory whose owner cannot be recorded is archived instead of staying visible to every member of a shared chat.
- `/memory` no longer prints raw database errors into the chat.
- Slack: replies are converted to Slack `mrkdwn` (bold, links, headings, bullets), and code fences no longer show their language tag as a code line.
- The progress message of a turn that stops for a tool approval reads "Waiting for your approval below." instead of "Done".
- The offline replay eval reads files written by Windows PowerShell (UTF-16).

## 1.0.0 - 2026-11-29

The first stable release, and the one planned break from 0.31.0 (0.32.0 was
merged but never released; its changes are part of this release). Upgrade
with `microclaw upgrade --dry-run` and the guide at
<https://microclaw.org/docs/upgrade-1.0>.

MicroClaw Code is removed. MicroClaw now ships two products on one Agent
Engine: the Server and the Rust SDK.

### Changed

- **HTTP API under `/api/v1`.** Every operator route moved to `/api/v1/…`;
  the prefix only grows within 1.x. The side-by-side aliases are collapsed:
  `/api/send` + `/api/chat` → `POST /api/v1/chat`, `/api/send_stream` +
  `/api/chat_stream` → `POST /api/v1/chat/stream`, `/hooks/*` + `/api/hooks/*`
  → `POST /api/v1/hooks/{agent,wake}`. `/api/stream?run_id=` is
  `GET /api/v1/runs/:run_id/events`, `/api/run_status?run_id=` is
  `GET /api/v1/runs/:run_id`, and `/api/history`, `/api/reset`,
  `/api/delete_session`, `/api/learning_observability`,
  `/api/memory_observability` moved into their resources. Unversioned
  `/api/...` paths answer `410` with a JSON pointer to `/api/v1`. `/health`,
  `/.well-known/agent.json`, static assets, channel webhooks and the
  WebSocket gateway on `/` stay unversioned. Complete table:
  `docs/operations/api-v1-route-map.md`; the registered routes are
  snapshotted in `src/web/api_v1_routes.snapshot` and a test fails on any
  unreviewed change.
- **The default Web password works from this machine only.** `helloworld` is
  still set on a new install, but a login with it is accepted only from a
  loopback peer that carries no `X-Forwarded-For`, `Forwarded` or `X-Real-IP`
  header; anything else gets `403` `default_password_local_only` with the
  three ways to set a password: `microclaw web password <new>`, the setup
  wizard (new "Web operator password" field), or `MICROCLAW_WEB_PASSWORD` in
  the environment (applied at startup while no password of your own is
  stored). A startup warning is logged when `web_host` is not loopback and no
  password is set. A custom password behaves as before.
- **Config has a version and unknown keys are errors.** `version: 1` marks a
  1.0 config (written by the wizard and the example file; absent = 0.31-style,
  still loadable). An unknown key, top-level or nested, fails the load and
  `microclaw config check` with the key, its location and the closest valid
  key. Removed 0.31 keys get a targeted message: `timezone` (use
  `override_timezone`), `web_auth_token`, `channels.web.auth_token`, and a
  channel `model` that names a provider preset (use `provider_preset`).
- **Upgrades start from 0.31.0.** A data directory with a schema older than
  the one 0.31.0 wrote (v44) is refused, untouched, with the command to
  install 0.31.0 first; so is one written by a newer release.
- **Scheduled tasks never fail silently.** Every run is recorded with exactly
  one final `status` (`succeeded` / `failed`) and a `delivery_status`
  (`none`, `pending`, `delivered`, `delivery_failed`), plus its token usage
  (schema v45). A failed run, a run interrupted by a restart, and a reply
  that exhausts the outbox retries produce a short notice in the task's chat
  — the first failure at once, then at most one per hour with a count, then a
  "recovered" notice — relayed to `task_failure_fallback_chat_id` (default:
  the first control chat) when the task's chat is unreachable. A failed
  completion contract is reported through that notice instead of posting the
  annotated reply on every run.
- **The 0.31 flat channel keys moved.** `telegram_bot_token`,
  `bot_username`, `allowed_groups`, `discord_bot_token`,
  `discord_allowed_channels`, `discord_no_mention`, `llm_providers` and a
  channel-level `llm_provider` are read only from a file without `version`
  (so an unmigrated 0.31 install keeps running) and are never written. A
  `version: 1` file that has one fails to load with the replacement named
  (`channels.telegram.*`, `channels.discord.*`, `channels.<name>.bot_username`,
  `provider_presets`, `provider_preset`). `upgrade --dry-run` lists them
  under `[config-keys]` and `upgrade --migrate` moves them, keeping comments;
  the setup wizard, the Web console and `PUT /api/v1/config` use only the
  nested form (the API answers `400` for a flat field and names the nested
  one).
- **Web console rebuilt as four pages** (Chat, Tasks, Channels & Model,
  System), phone first with a bottom bar and a left rail from 1024px. The
  13-tab settings dialog and the Usage, Governance and Learning panels are
  gone (their APIs stay); dark and light only, following the system with a
  remembered toggle; the theme-colour picker is removed. Tasks has an
  approvals inbox (`interactive_approvals` runs, answered from any browser)
  and creates, edits and deletes tasks, including direct-exec ones; Channels
  & Model edits webhook accounts and IRC with its opt-in. A message sent
  during a running turn is answered after it. `web/dist` shrank from
  2.03 MB to 0.49 MB.
- **`PUT /api/v1/config` semantics.** Nested keys are written in place
  (adding one used to corrupt the file); an absent or masked (`"***"`) secret
  keeps the stored value; `null` removes a key; ID lists accept strings and
  are returned as strings so 64-bit IDs survive JavaScript.

### Added

- **`microclaw upgrade --dry-run | --migrate | --rollback | --list-backups`.**
  The dry run reads the current config and data directory and lists, without
  changing anything, removed/renamed/unknown config keys with their fixes,
  channels that no longer exist, the schema migrations that would run,
  a default password on a non-loopback bind, and the API change (exit 0
  nothing to do, 1 action needed, 2 cannot upgrade; `--json`). Before any
  schema migration or config rewrite — in `--migrate` and at a normal start —
  the database (`VACUUM INTO`) and the config are backed up to
  `<data_dir>/backups/<timestamp>-<from>-to-<to>/`; the newest
  `upgrade_backup_keep` (3) are kept. `--rollback [<backup>]` restores one
  after checking that the binary can open its schema and prints the install
  command for the previous version (`MICROCLAW_VERSION=<v>` is new in the
  install scripts). Guide: `site/docs/upgrade-1.0.md`.
- **Direct-exec scheduled tasks.** `schedule_task` with `kind: "exec"` and a
  `command` runs the command through the sandboxed shell tool path on
  schedule and posts its output without calling the model (0 tokens).
  Creating one is rated and gated like a `bash` call (approval channels,
  tool policy, dangerous patterns); over HTTP it needs `operator.approvals`.
- **Task and approval endpoints.** `POST /api/v1/tasks`,
  `PATCH /api/v1/tasks/:id`, `DELETE /api/v1/tasks/:id`;
  `GET /api/v1/approvals` and `POST /api/v1/approvals/:id` for streamed runs
  started with `"interactive_approvals": true`.
- **`upgrade --dry-run` shows the webhook account for a removed channel**,
  built from that section's settings (token reference, outbound command,
  sender list, old and new inbound path); secrets are not printed.
- **`microclaw doctor` names the active shell sandbox** (Seatbelt,
  bubblewrap, Landlock, Docker, Podman or none) and, on Windows, states that
  there is no OS sandbox and lists the alternatives (Docker backend, approval
  mode).

### Removed

- **Pre-0.31 migrations.** The data-directory layout move (`groups/`,
  `logs/`, `uploads/`, `skills/`) and the in-memory rewrite of a channel
  `model` holding a preset alias are gone; the config keys `timezone`,
  `web_auth_token` and `channels.web.auth_token` are no longer accepted.

### Fixed

- **Messages queued behind a running turn got no reply.** The rerun for a
  message that arrived during a turn ran the agent and dropped its answer,
  and the resumed session did not contain the queued message. The rerun now
  goes through the same run-and-deliver path as any message, on every
  channel, until the queue is empty.
- **A split reply was resent from the start.** When a long reply failed part
  way, the outbox retried the whole text, repeating the parts already
  delivered. Each part is now its own outbox row and the retry resumes at
  the part that failed, in order.
- **The setup wizard's IRC section was not read.** It was written under
  `channels.irc.accounts.<id>`, which the IRC adapter ignores; the wizard
  now writes the documented flat layout with `experimental: true`.

### Changed (crates)

- **One library crate: `microclaw`.** `microclaw-core`, `microclaw-engine`
  and `microclaw-sdk` are merged into the single crate `microclaw`
  (`crates/microclaw`). Its crate root is the former `microclaw-sdk` API,
  `microclaw::protocol` is the former `microclaw-core`, and the Agent Engine
  is an internal module. Depend on `microclaw` and replace
  `use microclaw_sdk::…` with `use microclaw::…` and `microclaw_core::…`
  with `microclaw::protocol::…`. The presets `minimal`, `runtime`,
  `standard` (default) and `full` are cargo features of that crate;
  `default-features = false, features = ["minimal"]` compiles no engine
  dependency. The engine modules are reachable only through the
  `server-internals` feature, which exists for the MicroClaw Server and is
  exempt from semver. The three old crates are deprecated. The library's
  API changed for 1.0: see "Library (`microclaw` crate)" below.
- **Server package renamed `microclaw-server`.** The root package (never
  published) no longer shares the library's name; the binary is still
  `microclaw`. Build scripts that pass `-p microclaw` / `--package microclaw`
  for the Server must use `microclaw-server`.

- **One inbound pipeline for every channel.** Receiving a message used to be
  written out once per adapter. It is now `channels::inbound::process_inbound`:
  duplicate and pre-start drops, slash commands, storage, group mention
  gating, the turn queue, the typing indicator, the agent run, the progress
  heartbeat, file-diff messages, approval buttons, reply delivery with the
  outbox fallback and the queued-message rerun happen once, for all channels.
  Adapters only translate platform events and implement outbound actions.
  Behaviour changes that follow from sharing one path:
  - slash commands are no longer answered in a Telegram group that is not in
    `allowed_groups`, and command replies go to the topic they were sent in;
  - Feishu, Weixin and IRC gain the turn queue, sub-agent focus routing and
    the delivery outbox; a failed Feishu or IRC send is retried instead of
    being recorded as delivered;
  - Feishu and Weixin no longer store slash commands in chat history;
  - Feishu's `show_progress` tool log is replaced by the shared heartbeat.
- **Channel capabilities are declared.** Each channel declares what it can do
  (edit message, buttons, files, threads, reply quote, typing, pin,
  idempotent send, text limit). Progress updates, approval buttons and diff
  messages are driven by those declarations, and the published
  [capability matrix](docs/generated/channel-capabilities.md) is generated
  from them.
- **Feishu matches Telegram.** Feishu gains the progress heartbeat (message
  update), approval buttons (interactive card and the `card.action.trigger`
  callback), file-diff messages, reply quotes, pinning and idempotent sends.
  In webhook mode a configured `verification_token` is now checked on every
  event, not only on the URL challenge. Subscribe the app to the card action
  callback to use the buttons.
- **Weixin** declares what its API lacks: no message edit (no heartbeat) and
  no buttons (approval prompts stay text). Diff messages work.
- **Channel tiers.** Supported: Telegram, Discord, Slack, Feishu, Weixin, Web
  and the generic webhook channel. IRC is experimental and must be opted into
  with `channels.irc.experimental: true`; without it the Server refuses to
  start.
- **A cargo feature per channel** on the Server package (`channel-telegram`,
  `channel-discord`, `channel-slack`, `channel-feishu`, `channel-weixin`,
  `channel-webhook`, `channel-irc`), all on by default. `teloxide` and
  `serenity` are only compiled with their channel. A config that enables a
  channel the build lacks fails at startup.

### Added

- **Generic webhook channel** (`channels.webhook.accounts.<name>`): a
  documented protocol for a custom bridge. Inbound
  `POST /api/v1/channels/webhook/<name>/messages` with a required token;
  outbound `POST` to a URL or a command that receives the message in its
  environment and on stdin. See `site/docs/channel-setup-webhook.md`.
- **Inbound contract tests**: one harness runs every channel's translation
  through the pipeline against a recording adapter.

### Library (`microclaw` crate)

1.0.0 is the library's one planned break. The public surface is now owned by
the facade: no Agent Engine type is nameable without `server-internals`, and
the full list of what 1.0 commits to is in
`docs/operations/sdk-public-api-1.0.md` (660 public items with `full` and
`test-support`; the 0.32 tree exposed 579 with `full`, 125 of them defined
inside engine modules and 84 in helper modules that are no longer public).

#### Added

- **Custom tools.** `Tool::builder(name).description(…).parameters(schema)
  .risk(…).read_only(…).timeout(…).handler(|args, ctx| async { … })`, or
  `typed_handler` for a `serde::Deserialize` argument type, registered with
  `MicroClawBuilder::tool`. Arguments are validated against the JSON schema
  before the handler runs. Invalid arguments, handler errors, panics and
  timeouts are returned to the model as tool errors (`invalid_arguments`,
  `tool_error`, `tool_panicked`, `tool_timeout`) and the run continues. The
  risk level feeds the approval policy and the tool policy, the `ToolGate`
  sees custom tools, and a name that clashes with a built-in, MCP or plugin
  tool is rejected by `build()`.
- **Per-agent tool lists.** `AgentBuilder::allow_tools` / `deny_tools`
  (`AgentProfile::allowed_tools` / `denied_tools`), enforced at the catalog
  and at the call.
- **Configuration in code.** `MicroClaw::builder()` takes provider, model,
  key, base URL, storage (`data_dir` or `temporary_storage`), working
  directory and layout, tool limits (`allow_tools`, `deny_tools`,
  `max_tool_risk`), approvals, sub-agent access, shell sandbox, context
  settings, Skills directory, plugin sources, MCP servers (`McpServer::stdio`
  / `http`), iteration and time limits (`max_tool_iterations`,
  `tool_timeout`, `mcp_request_timeout`, `run_timeout`). It reads no file and
  no environment variable; only `builder_from_environment` does.
- **`ApprovalMode` and `SubagentAccess`.** The host chooses when tool calls
  wait for a person and what sub-agents may do, for its own caller channel.
- **`runtime` feature.** `Runtime`, `RunExecutor`, Agent and Run handles and
  Workers without the Agent Engine (29 crates instead of 208).
- **`microclaw::testing::ScriptedModel`** (feature `test-support`): a model
  that answers from a script, for tests without a network.
- `MicroClaw::sandbox_backend`, `available_sandbox`, `tool_names`,
  `caller_channel`, `shutdown`; `Agent::run_in_session`;
  `RunRequest::session` / `with_metadata`; `image_metadata`;
  `RuntimeError::new`; `AgentProfile::new`; `microclaw::async_trait`.
- Eight new examples (custom tool, event streaming, approvals, cancellation,
  workspace and sandbox, axum service, sessions, checkpoints) and 41
  public-API tests under `crates/microclaw/tests`.

#### Changed

- **Errors are structured.** `SdkError` is replaced by `Error`, a
  `#[non_exhaustive]` enum with `Configuration`, `Provider { status,
  retryable, .. }`, `Tool`, `SandboxUnavailable`, `Storage`, `Cancelled`,
  `Timeout`, `ApprovalDenied`, `InvalidRequest`, `SkillUnavailable`,
  `Unavailable` and `Internal`, with `kind()`, `is_retryable()` and
  `source()`. Failed runs are classified (`RuntimeErrorCode::Provider`,
  `Storage`, `Configuration`) instead of always `Internal`, and a cancelled
  run ends with `RunStatus::Cancelled` instead of `Completed` with a stop
  notice.
- **A requested sandbox is never dropped silently.** With
  `ShellSandbox::workspace_write()` on a machine without an OS sandbox,
  `build()` returns `Error::SandboxUnavailable`. `allow_unsandboxed_fallback(true)`
  is the explicit opt-in, and `sandbox_backend()` reports what is active.
- **`.workspace(path)` is a documented preset** of nine settings, each with
  its own setter (`working_dir`, `working_dir_layout`, `checkpoints`,
  `max_session_messages`, `compact_keep_recent_tokens`, `tool_result_limit`,
  `explore_tool`, `context_budget_hint`, `detachable_commands`).
- **No caller channel is special.** The engine defaults no longer treat a
  channel named `code` as interactive-approval and read-only-sub-agent:
  `approval_channels` defaults to `["web"]` and
  `read_only_subagent_channels` to none. A runtime configured in code asks
  before high-risk tools on its own channel by default. Server behaviour for
  `web` and control chats is unchanged; a Server configuration that relied
  on a channel literally named `code` must list it explicitly.
- **Presets have real weight differences.** `standard` (default) is now the
  Agent Engine and no longer compiles OpenTelemetry, ACP, Typst, the
  WebSocket Worker transport, clap, or the unused `qrcode`, `md5`, `prost`
  and `native-tls` dependencies: 208 crates instead of 298. They are
  optional features (`otel`, `acp`, `document-tools`, `remote-worker`);
  `full` enables all four. Measured clean debug builds and tree sizes are in
  `site/docs/sdk-features.md`; CI bounds the `minimal`, `runtime` and
  `standard` trees.
- Protocol enums and structs that will grow (`RuntimeEvent`, `RunStatus`,
  `RuntimeErrorCode`, `ToolPolicy`, `RuntimeControl`, `AgentProfile`,
  `RunRequest`, `RunResult`, `RuntimeError`, Worker types, …) and the
  facade's data types are `#[non_exhaustive]`.
- `Config::for_embedded` no longer toggles `web_enabled` to pass Server
  validation: embedded validation does not require a delivery channel.
- Manual compaction (`compact_session`) keeps the last assistant reply.

#### Removed

- `SdkError`, `SdkErrorCode`, `FullRuntimeConfig`, `MicroClaw::configure`,
  `MicroClawBuilder::from_config_file` / `from_environment` /
  `from_runtime_config`, `compact_session_with`, `local_sandbox`, the
  `ShellSandbox` enum variants, and the public
  `microclaw::protocol::{diff, error, injection_scan, llm_types, redact,
  text}` modules.

#### Migrating from `microclaw-sdk` 0.31

| 0.31 | 1.0 |
|---|---|
| `microclaw-sdk = { version = "0.31", features = ["full"] }` | `microclaw = "1"` (the default `standard` feature contains the Agent Engine) |
| `microclaw-sdk` with `standard` and your own `RunExecutor` | `microclaw = { version = "1", default-features = false, features = ["runtime"] }` |
| `microclaw-sdk` with `remote-worker` | `features = ["runtime", "remote-worker"]`, or `full` |
| `microclaw-core` | `microclaw = { version = "1", default-features = false, features = ["minimal"] }` |
| `microclaw-engine` | no replacement: the engine is internal |
| `use microclaw_sdk::X` | `use microclaw::X` |
| `use microclaw_core::run_protocol::X` / `runtime_event::X` | `use microclaw::X` (or `microclaw::protocol::…`) |
| `microclaw_core::{error, llm_types, text, diff, redact, injection_scan}` | removed from the public API |
| feature `standard` (`Runtime` + `RunExecutor`) | feature `runtime` |
| feature `full` (the configured Agent Engine) | feature `standard` (default); `full` adds `remote-worker`, `document-tools`, `otel`, `acp` |
| `MicroClaw::configure(FullRuntimeConfig::new(p, m, key).base_url(u))` | `MicroClaw::builder().provider(p).model(m).api_key(key).base_url(u)` plus `.data_dir(path)` or `.temporary_storage()` (storage is required) |
| `FullRuntimeConfig` | removed |
| `MicroClaw::builder(path)` | `MicroClaw::builder_from_config_file(path)` |
| `MicroClawBuilder::from_config_file` / `from_environment` / `from_runtime_config` | `MicroClaw::builder_from_config_file` / `builder_from_environment` / `builder` |
| `.compact_instructions(Option<String>)`, `.context_window(Option<usize>)`, `.project_agents_dir(Option<PathBuf>)`, `.summary_model(Option<String>)`, `.subagent_model(Option<String>)` | the same setters take the value directly |
| `PluginSources { agents_dirs, skills_dirs, mcp_configs }` literal | `PluginSources::new().agents_dir(…).skills_dir(…).mcp_config(…)`; added to a configuration file's sources instead of replacing them |
| `.workspace(path)` changed context settings only where the configuration still had defaults | always applies its nine documented settings; call individual setters afterwards to override |
| `ShellSandbox::Off` | `ShellSandbox::off()` |
| `ShellSandbox::WorkspaceWrite { network, writable_roots }` | `ShellSandbox::workspace_write().network(bool).writable_root(path)` |
| sandbox silently off when the OS has none | `build()` returns `Error::SandboxUnavailable`; opt in with `.allow_unsandboxed_fallback(true)` |
| `local_sandbox() -> Option<&'static str>` | `available_sandbox() -> SandboxBackend`; `MicroClaw::sandbox_backend()` |
| caller channel `code` got in-run approvals and read-only sub-agents | `.approvals(ApprovalMode::HighRisk)` and `.subagents(SubagentAccess::ReadOnly)` on any channel |
| high-risk tools ran without asking on other channels | a runtime configured in code asks before high-risk tools; `.approvals(ApprovalMode::Never)` restores the old behaviour |
| `SdkError` | `Error`; `microclaw::Result<T>` |
| `SdkErrorCode`, `SdkError::code()` | `ErrorKind`, `Error::kind()` |
| `SdkError::retryable()` | `Error::is_retryable()` |
| `SdkError::Configuration(String)` | `Error::Configuration { message, .. }` |
| `SdkError::Initialization(String)` | `Error::Configuration`, `Error::Storage` or `Error::SandboxUnavailable` |
| `SdkError::Runtime(String)` | `Error::InvalidRequest`, `Error::Unavailable`, `Error::Storage`, `Error::Provider` or `Error::Internal` |
| `SdkError::EmptyAgentName` | `Error::InvalidRequest { .. }` |
| `SdkError::SkillUnavailable(String)` | `Error::SkillUnavailable { name, .. }` |
| `SdkError::SkillManagement(String)` | `Error::InvalidRequest { .. }` |
| failed runs always had `RuntimeErrorCode::Internal` | `Provider` (with `retryable`), `Storage`, `Configuration`, `Tool` or `Internal` |
| a cancelled run ended `Completed` with the text `Current run aborted.` | `RunStatus::Cancelled` with `RuntimeErrorCode::Cancelled` |
| `compact_session(session, keep_recent) -> (usize, usize)`, `compact_session_with(session, keep_recent, focus)` | `compact_session(session, keep_recent, focus) -> SessionCompaction` |
| `SessionCompaction::method: String` | `CompactionMethod` enum |
| struct literals for `SkillSummary`, `Checkpoint`, `SessionUsage`, `ContextUsage`, `DelegatedTask`, … | `#[non_exhaustive]`: build `SkillSummary::new(name, description)`, read the others |
| `AgentProfile { name, ..Default::default() }` | `AgentProfile::new(name)`, then set public fields |
| `RunRequest { .. }` literal | `RunRequest::new(prompt).session(id).with_metadata(key, value)` |
| `RuntimeError { code, message, retryable }` literal | `RuntimeError::new(code, message).with_retryable(bool)` |
| `RuntimeCapabilities { streaming: true, .. }` literal | `let mut c = RuntimeCapabilities::default(); c.streaming = true;` |
| `WorkerDescriptor { .. }` / `WorkerHealth { .. }` literals | `WorkerDescriptor::new(id, name)` / `WorkerHealth::new(id, status, observed_at)` |
| `ExecutionResult { .. }` literal | `ExecutionResult::new(session, text)`, then set `metadata` |
| exhaustive `match` on `RuntimeEvent`, `RunStatus`, `RuntimeErrorCode`, `ToolPolicy`, `RuntimeControl`, `WorkerCommand`, `WorkerFrame`, … | add a wildcard arm |
| `ToolGateOutcome { decision, updated_input }` literal | `ToolGateOutcome::allow()` / `approve()` / `ask(reason)` / `deny(reason)` / `with(decision)`, `.with_updated_input(json)` |
| default caller channel `embedded-app` | unchanged |

### Removed

- **DingTalk, QQ, WhatsApp, Signal, Nostr, Email and iMessage channels.** Six
  were copies of one template (inbound webhook, outbound URL or shell
  command) that never talked to the platform; move them to the generic
  webhook channel. iMessage (outbound-only `osascript`) has no replacement. A
  config that still has one of these sections (or `channels.matrix`, removed
  in 0.28.0) fails at load with a message naming the `webhook` channel.
  Migration: `site/docs/channel-setup-webhook.md`.
- **MicroClaw Code (`mccode`).** The terminal coding agent
  (`apps/microclaw-code`, `crates/microclaw-code-core`), the macOS desktop
  app preview (`apps/microclaw-code-desktop`), the `mccode` release
  archives, the `install-mccode` scripts, the `mccode` Homebrew formula, the
  ACP Registry packaging and the Code pages of the website are gone.
  Releases up to 0.31.0 keep their `mccode` downloads; they get no further
  updates. `~/.mccode` is not touched and can be deleted by hand.
- **`microclaw code`.** The Server subcommand that forwarded to `mccode`.
- **`/api/code/*`.** The Server endpoints a paired `mccode` used for
  notifications and approval cards in chat (`/api/code/notify`,
  `/api/code/approvals`), and their `mcc:` buttons on Telegram, Discord and
  Slack. The agent's own approval buttons are unchanged.

### Kept

- Device pairing (`/api/pairing/*`, the Paired devices settings panel) and
  `POST /api/runs/:run_id/cancel` stay as general Server API features.
- Engine and SDK features first built for coding hosts stay: workspace tool
  policies, checkpoints, the embedder tool gate, the local OS sandbox,
  `apply_patch`, background commands, token-based context compaction and
  `plugin_sources`. The special treatment of a caller channel named `code`
  is gone (see below).

### Security

- `url` 2.5.9 (RUSTSEC-2026-0592, stack overflow in `Url::origin()` on
  nested `blob:` URLs) and `zip` 9.9.0 (RUSTSEC-2026-0548, stream reader
  entry names).
- `chrono` and `chrono-tz` are now flagged unmaintained (RUSTSEC-2026-0543,
  RUSTSEC-2026-0555, no vulnerability); recorded in `deny.toml` until the
  date handling moves to a maintained crate.

## 0.31.0 - 2026-11-12

MicroClaw Code 0.31: private project memory, Claude Code plugins and idle
compaction (`docs/roadmap/mccode-competitive-plan-2026-11-cn.md`, N5–N7).

### Added

- **Private project memory.** Besides the shared `.microclaw/memory.md`
  (in the repository), trusted projects now have a private memory in
  `~/.mccode/projects/<repo>-<hash>/memory.md` for your preferences and this
  machine's setup. Both are in the prompt of every turn; the agent is told
  which kind of fact goes where (a stated preference never goes to the
  shared file), and writing the private file does not ask for the
  outside-the-project approval. Worktrees share the main checkout's private
  memory. `/memory` opens both files in `$EDITOR` (`shared`, `private`,
  `show`). `mccode import claude` adds Claude Code's auto memory of the same
  repository, `mccode import codex` the items of Codex's memories.
- **Plugins in the Claude Code layout.** `mccode plugin add <owner/repo |
  git URL | path> [--plugin <name>] [--project]`, `list`, `update`,
  `enable`, `disable` and `remove`. A plugin's commands (`/name` and
  `/plugin:name`), agents (for `explore` and `sessions_spawn`), skills,
  hooks and MCP servers work as in Claude Code, with `${CLAUDE_PLUGIN_ROOT}`
  resolved; marketplace repositories are followed to the plugin's own
  repository. Installing lists every hook and MCP command and asks first
  (`--yes` without a terminal); updating asks again when new commands
  appear. Unsupported parts (output styles, LSP servers, …) are listed as
  skipped. User plugins are copied to `~/.mccode/plugins/`, project plugins
  to `.microclaw/plugins/` and load only in trusted projects. `/plugins`
  shows what is in use. Engine: `extra_agents_dirs`, `extra_skills_dirs`,
  `extra_mcp_configs`; SDK: `MicroClawBuilder::plugin_sources`.
- **Idle compaction.** The terminal UI compacts a large session (at least
  half of the compaction budget) that has been idle for 90% of the
  provider's prompt cache lifetime, while the cache is still warm, so the
  next prompt does not write the whole conversation to the cache again.
  Anthropic only (the engine reports `prompt_cache_ttl` in
  `ContextUsage`); `tui.idle_compact: false` turns it off. `pre_compact`
  hooks see trigger `auto`.
- **MicroClaw Code desktop app (preview, macOS).** A GPUI app in
  `apps/microclaw-code-desktop` with onboarding, projects, sessions and a
  streaming transcript over the same `~/.mccode` home and Agent Engine as
  the terminal UI. Build it from source with `scripts/bundle.sh`; it is
  not signed or shipped as a download yet.

### Fixed

- `glob` no longer scans the disk for hours: its fallback for hidden,
  ignored and absolute paths walks from the pattern's literal prefix and
  stops after 50,000 entries (saying so), off the async workers.
- Plan mode and read-only profiles offer `activate_skill`, which only reads
  a skill's instructions.
- `mccode -p "/unknown"` reports the unknown command instead of sending an
  empty turn.
- The system prompt explains the `<context_budget>` line, which models
  otherwise read as text injected into tool output.

## [0.30.2] - 2026-11-12

### Changed

- Updated public support links, contact details and project copyright to AtomSprout.

## [0.30.1] - 2026-11-12

### Changed

- Updated public support links, contact details and project copyright to AtomSprout.

## 0.30.0 - 2026-11-11

MicroClaw Code closes four everyday gaps found by comparing it with Claude
Code, Codex CLI and OpenCode
(`docs/roadmap/mccode-competitive-plan-2026-11-cn.md`, N1–N4).

### Added

- **Ctrl+B moves a running shell command to the background.** The agent's
  `bash` call returns at once with the process id and the agent carries
  on; it reads the output later with `bash_output` and stops it with
  `bash_kill`. `/jobs` (terminal and Zed) lists background commands and
  sub-agent runs, `/jobs <id>` shows the latest output and `/jobs kill <id>`
  stops one, also while a turn runs. Foreground commands in a workspace now
  run through the process registry for this (stdout and stderr arrive
  interleaved, as in a terminal); a cancelled run still stops its command.
  SDK: `MicroClaw::background_running_commands`, `background_jobs`,
  `background_job_output`, `kill_background_job`.
- **`/rewind` also rewinds the conversation.** Going back to before a turn
  restores its files and cuts the conversation back to where it stood when
  the turn started, so the agent no longer remembers work that was undone.
  The timeline (Esc Esc) takes Enter for both, `f` for files only, `c` for
  the conversation only and `e` to just edit the prompt; `/rewind <id>
  files|chat|both` and Zed's `/rewind N [files|chat]` do the same. After a
  files-only rewind, `/undo` or a conversation-only rewind, the next prompt
  tells the agent that the files and the conversation may disagree. The
  whole conversation is archived before it is cut, and a conversation that
  was compacted since the turn is left as it is. SDK:
  `MicroClaw::session_mark` and `rewind_session`.
- **Sub-agents get their own model, and project agents can run as
  sub-agents.** `model.roles.subagent` (engine `aux_models.subagent`, SDK
  `MicroClawBuilder::subagent_model`) now sets the model of `sessions_spawn`
  runs and `explore`. `sessions_spawn` takes `agent: <name>` to run a task
  as a project agent from `.microclaw/agents/<name>.md` with its own
  instructions and `model`. A new `tools:` front-matter field (tool names
  or `read`, `write`, `edit`, `shell`, `search`, `web`) narrows the tools
  such an agent may use, for `explore` as well; it can never widen them.
- **The approval reviewer can approve.** `permissions.reviewer: approve`
  lets the reviewer model approve, in ask mode, the high-risk calls it
  rates SAFE (shell commands, writes outside the project, web fetches, MCP
  tools); everything else still asks you, destructive commands and `ask`
  rules always do, and a failed review asks too. The turn's receipt lists
  what the reviewer approved and why. `advise` is the former
  `--review-commands` behaviour (the flag still selects it), and the
  reviewer now runs on `model.roles.review`.

### Changed

- The side panel moves from Ctrl+B to Ctrl+] (Ctrl+5 in terminals without
  the kitty keyboard protocol); rebind `app.sidebar` / `app.background` in
  `tui.keymap` to change either.
- The approval reviewer's prompt says that a SAFE verdict may let a call run
  without asking a person, so it keeps SAFE for clearly harmless calls.

## 0.29.1 - 2026-11-11

### Fixed

- **`openai-codex` no longer stops working when its OAuth token expires.**
  The token from `~/.codex/auth.json` was read and refreshed only when the
  provider was created at startup, so a long-running Server or `mccode`
  session kept sending an expired token and every request failed with
  HTTP 401 until a restart. The auth file is now read before every request,
  the token is refreshed (and written back) five minutes before it expires,
  and a 401 triggers one refresh and retry. Concurrent refreshes are
  serialised, so a rotated refresh token is never used twice. The startup
  refresh also used a blocking HTTP client inside the async runtime, which
  could panic when the token had already expired.

## 0.29.0 - 2026-11-10

`/goal` works everywhere MicroClaw Code runs: the terminal, Zed and
`mccode -p`. Zed also gains the common terminal commands.

### Added

- **`/goal` in Zed and in `mccode -p`**, sharing one loop with the terminal
  UI (`microclaw-code-core::goal`). `--until <command>` makes a command the
  judge: the goal is reached only when it succeeds, it runs after every
  round, and its failing output goes into the next round. `--rounds N`
  sets the limit (default 8). In Zed one prompt runs every round and the
  stop button ends the goal; `mccode -p "/goal …"` exits 1 when the goal
  was not reached, and `--json` adds a `goal` object to the result.
- MicroClaw Code in Zed gains `/btw`, `/check`, `/diff`, `/rewind [N]`,
  `/status`, `/export` and `/init`, so the common terminal commands work
  there too. Trust stays a terminal decision (`mccode trust`).

### Changed

- `/goal` is stricter: `GOAL COMPLETE` counts only as the reply's last
  line, a reply ending in `GOAL BLOCKED: <reason>` stops the goal and says
  why, and two rounds in a row that change no files stop it as stalled
  instead of using up the remaining rounds.

## 0.28.0 - 2026-11-09

The Matrix channel is removed, and security advisories are fixed. Matrix
went because its SDK pinned a vulnerable SQLite for every product built
from this repository, and nothing showed that anyone used it.

### Removed

- **The Matrix channel** (`channel-matrix`), the `full` Cargo feature and
  the `microclaw-full` release archives, Homebrew formula, `install.sh
  --full` and `install.ps1 -Full` variant. The full variant differed from
  the default build only by Matrix. A `channels.matrix` block in an existing
  config is ignored with a warning. In the Homebrew tap, `microclaw-full`
  now renames to `microclaw`, so `brew update` moves existing installs over.
  `--full` and `-Full` are still accepted by the install scripts and only
  print a notice.

### Security

- `rusqlite` 0.41 (from 0.40), which bundles SQLite 3.54.1 through
  `libsqlite3-sys` 0.39.1, for RUSTSEC-2026-0459 (CVE-2026-119375): SQLite
  before 3.54.0 could return uninitialized page-cache memory for a database
  opened with a crafted `-wal` file. Every product bundles SQLite, so all
  were affected; the Matrix SDK's pin on `rusqlite` 0.40 blocked the
  upgrade until the channel was removed. Six `cargo deny` exceptions that
  only applied to Matrix's dependencies are gone too.

- `rmcp` 3.9 (from 1.8) for RUSTSEC-2026-0462: the MCP Streamable HTTP
  client read response bodies with no size limit, so a malicious or
  compromised MCP server could exhaust memory, even during `initialize`.
  Successful JSON bodies are now capped at 16 MiB and error bodies at
  64 KiB. Affects the Server, MicroClaw Code and the SDK wherever HTTP MCP
  servers are configured.
- `openssl` 0.10.82 (from 0.10.76) for RUSTSEC-2026-0463, an out-of-bounds
  write in `aes::unwrap_key`; it reaches the build through `native-tls`.

## 0.27.1 - 2026-11-09

Fixes found by testing MicroClaw Code 0.27.0 in Zed and in the terminal
with Anthropic's `claude-opus-5`, including image prompts.

### Fixed

- **Anthropic usage left out prompt-cache tokens** (all products).
  Anthropic's `input_tokens` excludes cache reads and writes, so with
  prompt caching a request counted only a few input tokens. Token counts
  and costs were too low, `/context` and the context meter showed 0%, and
  mid-turn context-pressure compaction measured the wrong number. Cache
  reads and writes now count as input, streamed and not, as they already
  did for OpenAI-compatible providers. A final `message_delta` that carries
  only `output_tokens` no longer drops the input count.
- MicroClaw Code's model pickers (Zed's model selector and the TUI
  `/model` list) offered preset family names such as `claude-sonnet`,
  `claude-opus` and `claude-1m`. These are not model names, and choosing
  one failed with `not_found_error`. The pickers now offer only presets
  that are real model names (`ModelPreset::model_name`).
- In Zed, a shell command that needed approval kept the title
  "Allow bash?" after the answer. The permission request now keeps the
  call's own title, the command; only an approval with no visible call is
  titled "Allow <tool>?".
- A failed run in `mccode acp`, such as an unknown model or a provider
  error, was reported as a thought or an info notice, so the turn looked
  empty. It is now part of the reply ("Error: …").
- Tool titles in `mccode acp` are Markdown code spans, so a path like
  `calc/__init__.py` no longer renders as bold "init".

## 0.27.0 - 2026-11-07

MicroClaw Code becomes a first-class agent in Zed (`mccode acp`), and the
website and docs now recommend Zed as the main way to use it, with the
terminal interface as the alternative.

### Added

- MicroClaw Code in Zed (`mccode acp`) now speaks ACP protocol v1 with schema
  1.15: mode and model selectors (session config options), slash commands
  (`/review`, `/compact`, `/undo`, `/cost`, `/context`, `/help` and custom
  commands), the context and cost indicator, real file diffs with old and new
  text, absolute paths so Zed can follow the agent, project checks as their
  own tool cards, thread titles and history (`session/list`, resume, close),
  notices and compaction updates, and a sign-in prompt that runs
  `mccode setup` in a terminal when no model is configured.
- `scripts/acp_registry_entry.py` writes the ACP Registry entry for a release
  (`packaging/acp-registry/`).

### Fixed

- `mccode acp` and `mccode mcp-server` use model profiles from
  `settings.yaml`; before, they required a configuration file and stopped at
  startup without one. They also apply `permissions.default_mode`,
  `disabled_modes` and the project's compaction settings.
- `mccode config show` and `config get` no longer print API keys; they show
  `sk-…abcd`.
- `mccode acp` lists every project's sessions when `session/list` has no
  `cwd`, so Zed's "Import Threads" finds them; before, it returned none.
- Edit diffs in Zed no longer come out empty when the edit had already been
  written by the time its start event was handled: the text before the edit
  is now rebuilt from the edit's own diff.
- A prompt that is only an attached file (Zed's "+" menu) names the thread
  after the file instead of its absolute path.
- `/config` and `/config get` in the terminal UI mask API keys like
  `mccode config show` does; before, they printed them in full.
- Docs: `mccode export` takes `--session` before the subcommand, `--trust`
  saves the trust decision, the sandbox also hides `~/.mccode`,
  `MCCODE_LOCAL_SANDBOX` accepts `landlock` or `none`, "always allow this
  command" rules live in `~/.mccode/allow-rules.json`, chat notifications
  need their event in `notify.events`, and admonitions on the website render
  again (Docusaurus v4 syntax).

### Changed

- Engine setup for every Code front end lives in
  `microclaw_code_core::launch`.
- `docs/schema/code-settings.v1.json` is written with sorted keys, so it is
  the same whichever crates share the build.
- The website, docs and READMEs recommend Zed as the main way to use
  MicroClaw Code (Agent Panel through `mccode acp`), with the terminal
  interface as the alternative; the editors page is now "Use with Zed" and
  comes first in the Code docs.
- The Code docs, READMEs and the website's Code card now help you get Zed
  first: a download link, the Homebrew, install-script and winget commands
  with system requirements, the "Add Custom Agent" route in Zed's agent
  settings, and a note that the Zed integration needs `mccode` 0.27.0 or later.

## 0.26.0 - 2026-11-06

MicroClaw Code becomes a fully separate product from the MicroClaw Server.
After upgrading, run `mccode setup` (or add a model profile to
`~/.mccode/settings.yaml`); an old `~/.microclaw/code` is not read.

### Changed

- **MicroClaw Code is fully separate from the MicroClaw Server.** Its home
  moves from `~/.microclaw/code` to `~/.mccode` (nothing is migrated: move the
  old directory by hand to keep settings and sessions). Code no longer
  borrows model credentials from `MICROCLAW_CONFIG` or
  `~/.microclaw/microclaw.config.yaml`: it uses `--config`, `MCCODE_CONFIG`,
  `~/.mccode/config.yaml` or a settings profile. Its variables are
  `MCCODE_HOME`, `MCCODE_CONFIG`, `MCCODE_SANDBOX`, `MCCODE_MANAGED`,
  `MCCODE_LOCAL_SANDBOX`, `MCCODE_PATH_ALLOWLIST` and `MCCODE_REPO` (the old
  `MICROCLAW_CODE_*` names are no longer read), and Server variables such as
  `MICROCLAW_CONFIG`, `MICROCLAW_SKILLS_DIR` and `MICROCLAW_LOCAL_SANDBOX`
  no longer affect it. Managed settings move to `/etc/mccode/managed.yaml`
  (macOS `/Library/Application Support/mccode/managed.yaml`, Windows
  `%ProgramData%\mccode\managed.yaml`). The OS sandbox hides `~/.mccode`
  from shell commands, like `~/.microclaw`.
- Documentation and the `mccode config init` template keep role models on the
  session's profile, and say that `model.roles.subagent` is not used yet.

## 0.25.0 - 2026-11-06

The MicroClaw Code interaction and configuration release. The planned 0.24
(TUI), 0.25 (settings and permissions) and 0.26 (innovations) ship together;
see `docs/roadmap/mccode-ux-config-plan-2026-11-cn.md`.

### Added

- **TUI look**: theme tokens with truecolor, 256- and 16-colour fallback;
  11 built-in themes, user YAML themes and OpenCode theme files; Markdown
  replies with syntax highlighting; diffs with line numbers, word-level
  highlights and a side-by-side layout on wide terminals; consecutive reads
  and searches grouped into one "Explored" row; a side panel for the plan,
  checks, changed files and running sub-agents; a per-item render cache; an
  inline mode that uses the terminal's own scrollback (`tui.screen: inline`,
  falling back to full screen when the terminal does not report the cursor).
- **TUI interaction**: Enter queues a message while the agent works and
  Ctrl+S steers the running turn; fuzzy `/` and `@` pop-ups and a Ctrl+P
  palette; per-project prompt history with Ctrl+R search; Ctrl+G edits in
  `$EDITOR`; `!` runs a shell command yourself; large pastes become a chip;
  Ctrl+V attaches a clipboard image; Ctrl+T opens the transcript with search;
  Esc Esc rewinds the files to an earlier turn; model, theme (live preview)
  and session pickers; mouse scrolling and click-to-expand; desktop
  notifications (OSC 9/777) when the terminal is unfocused; rebindable keys
  (`tui.keymap`, `/keys`).
- **Per-turn receipts** (files, checks, sandbox and network use, tokens, cost
  when the price is known, checkpoint), **hunk-level review** on F2 (revert a
  hunk, or turn comments into a prompt), **`/goal`** (keep going until a
  condition holds and the checks pass), **`/btw`** (a side question in a copy
  of the session) and **`/configure`** (describe a settings change; the model
  proposes it and you confirm).
- **Layered settings** for MicroClaw Code: user, project, local and managed
  YAML layers with a JSON schema (`docs/schema/code-settings.v1.json`) and
  per-key provenance; `mccode config show|get|set|unset|paths|doctor|init|schema|migrate|edit`;
  `mccode import claude|codex|opencode`; provider profiles that can replace
  the configuration file; per-role models (`plan`, `review`, `summary`).
- **Permission rules** (`allow` / `ask` / `deny` for `bash`, `read`, `edit`,
  `net`, `mcp`, `agent`, `tool`; Claude Code spellings accepted) and **hooks**
  compatible with the Claude Code protocol (ten events; exit code 2 blocks;
  `permissionDecision`, `updatedInput`, `additionalContext`). Both are
  enforced through a new engine `ToolGate` (SDK `MicroClawBuilder::tool_gate`),
  so sub-agents go through them too. ACP and MCP-server modes load the same
  settings.
- **Approvals and notifications in chat**: with a paired Server, MicroClaw
  Code sends approval cards (buttons on Telegram, Discord and Slack; numbered
  options on Feishu) and "done" notifications while you are away
  (`notify.chat`); Server endpoints `/api/code/notify` and
  `/api/code/approvals`.
- SDK: `MicroClawBuilder::summary_model`; the `ToolGate` types are re-exported.

### Fixed

Found by testing this release with DeepSeek (`deepseek-flash`,
`deepseek-v4-pro`):

- The shell tool ran commands in the login shell (`$SHELL`); zsh aborts on an
  unmatched glob such as `grep --include=*.rs`. Commands now run in bash when
  it is installed (Server and Code).
- `bash_kill` stopped only the shell, so a child (a dev server under
  `npm run dev`) kept running and the process stayed "running". Background
  commands now run in their own process group and are stopped as a group.
- Role models sent `profile/model` to the provider as the model name; an
  `ask` rule could be answered by auto mode; `-p 1` after a pause looped when
  a prompt hook added context to the answer.

### Changed

- Writing `.microclaw/settings.local.yaml` adds it to the repository's
  `.git/info/exclude`.
- `scripts/generate_docs_artifacts.mjs` leaves `#[serde(skip)]` config fields
  out of the generated defaults.

### Security

- vodozemac 0.11.2 (Matrix end-to-end encryption), which restores secret
  zeroization (RUSTSEC-2026-0445, published on release day).

### Known gaps

Ctrl+B does not move a running command to the background (it toggles the
side panel); Esc Esc rewinds files but not the conversation; there is no
sub-agent role model; model presets carry no prices; `read(...)` rules do not
cover shell commands and `net(...)` rules cover `web_fetch` only.

## 0.23.1 - 2026-11-05

Fixes found by running MicroClaw Code against real models (DeepSeek
`deepseek-flash` and `deepseek-v4-pro`) on the eval cases and by hand.

### Fixed

- **Approvals resumed later were not understood**: answering a paused
  approval with `1`/`2` or `3` in a later turn (`mccode --session <id> -p 1`,
  the MCP `run` tool, and the Telegram / Discord / Slack / web option cards)
  reached the model as a bare digit, which some models did not read as an
  approval. The reply is now rewritten into an explicit instruction to retry
  (or not run) the paused call.
- **Compaction never ran with small context windows**: the verbatim tail kept
  by a Code compaction (24k tokens) did not shrink with the target, so a
  session on a small window (a local model, an eval case) could not be
  compacted at all and ran into a context overflow. The tail is now capped at
  half of the compaction target.
- **DeepSeek V4 windows**: `deepseek-v4-pro` and `deepseek-flash`
  (`deepseek-v4-flash`) are counted as 1M-token models instead of 128k.
- **Language-server diagnostics**:
  - pyright never published diagnostics because MicroClaw Code did not send
    `workspace/didChangeConfiguration`;
  - a server on `PATH` that cannot start (rustup's `rust-analyzer` proxy
    without the component) was shown as a passing check; it is now reported
    once with an install hint and skipped;
  - a server that sends nothing in time is reported as not checked;
  - when diagnostics were the only check, a fix round that made them pass
    still ended `-p` with exit code 1.
- **`@image` mentions followed by punctuation** (`@shot.png?`, `@shot.png。`)
  were not attached.
- **`mccode export`** failed without a terminal ("the interactive interface
  needs a terminal").
- **`--worktree` summary** suggested `git merge` while the changes were still
  uncommitted in the worktree; it now says to commit them first.
- **Repositories without a `.gitignore`**: `review` lists at most 100
  untracked files (the rest counted per directory), and the per-turn change
  fingerprint no longer reads every large untracked file.

### Changed

- `mccode eval`: `min_compactions` in `case.yaml` fails a case that did not
  compact; the long-session cases use windows above the fixed prompt size so
  they really compact, and the compaction count no longer races the run.

### Security

- hyper 1.12.0, which drops the unmaintained `pin-utils`
  (RUSTSEC-2026-0441, published on release day).

## 0.23.0 - 2026-11-05

### Added

- **Images**:
  - `@path/to/image.png` in a MicroClaw Code prompt attaches the image
    (PNG, JPEG, GIF, WebP, up to 5 MB); Zed and other ACP clients can paste
    images (image prompt capability);
  - SDK: run metadata `image` (`IMAGE_METADATA`) and
    `HeadlessRunRequest::image`.
- **Worktree tasks**: `mccode --worktree [name]` runs a session in a new git
  worktree on branch `mccode/<name>` and prints how to review, merge or
  remove it; `mccode worktree list|remove`.
- **Pull request review**: `mccode review --pr N [focus] [--post]` reviews a
  PR's diff (`gh pr diff` or `origin` `refs/pull/N/head`) and can post the
  findings with `gh pr comment`.
- **Export**: `/export [file]` and `mccode export [--out file]` write a session
  as Markdown.
- **Token budget**: `--max-session-tokens` / `max_session_tokens` stop a
  session before the next request once the budget is used.
- **Anthropic context editing** (`anthropic_context_editing`, beta):
  server-side clearing of old tool results (`clear_tool_uses_20250919`) on
  top of local compaction.

### Changed

- MicroClaw Code states the sandbox situation per platform. On Windows there
  is no OS sandbox: commands ask first in `ask` mode, and `auto` mode without
  a sandbox shows a warning.

- **Model-managed context**:
  - with `context_budget_hint` (on in coding workspaces), the model sees how
    full its context is on every request; the note rides on the newest
    message, so the prompt cache is unaffected;
  - experimental `context_note` / `rewind_context` tools (`context_tools`,
    `mccode --context-tools`): the model checkpoints its own context and
    rewinds it, with a note to itself, dropping failed attempts.
- **`explore`**: a read-only helper with its own context that answers wide
  questions and returns a short report. Several calls run in parallel.
  Project agents in `.microclaw/agents/<name>.md` (front matter
  `description`, `model`) are offered to it in trusted projects
  (`explore_tool`, `project_agents_dir`).
- **Handoff**: SDK `MicroClaw::handoff_session` and `mccode /handoff <task>`
  start a new session from a summary focused on the next task.
- MicroClaw Code:
  - **project memory**: `.microclaw/memory.md`, loaded in trusted projects
    and kept up to date by the agent with the file tools;
  - **custom slash commands** from `.microclaw/commands/*.md` and
    `~/.microclaw/code/commands/*.md`, with `$ARGUMENTS` (also in `-p`);
  - **language-server diagnostics** (rust-analyzer,
    typescript-language-server, pyright, gopls) after edits, handed back like
    a failed check (`lsp: false` disables them);
  - **project hooks** `after_edit` / `after_turn`.

- **Token-aware context management** (all products). Each request is
  measured against the model's context window (known models are recognized by
  name; `model_context_window` / `model_context_windows` override it).
  Compaction starts at `context_pressure_compact_pct` (now 80, at most 90) of
  the usable window and runs in stages:
  - first, older tool outputs are cleared without a model call
    (`prune_protect_tokens`, `prune_minimum_tokens`), and a file read again
    later replaces the earlier read;
  - then older history becomes a structured, incremental summary (goal and
    constraints, decisions, files and state, errors and fixes, plan,
    verification, next step) that keeps the user's own earlier messages
    verbatim and lists the files changed;
  - long histories are summarized in chunks instead of being cut at 20,000
    characters.
- `compact_instructions`, `auto_compact` and `compact_keep_recent_tokens`
  settings. `max_session_messages: 0` compacts by tokens only.
- `RuntimeEvent::ContextCompacted` (runtime event schema 7). The Web stream
  publishes it as `context_compacted`.
- SDK: `MicroClaw::context_usage`, `compact_session_with(…, focus)`,
  `ContextUsage`, `SessionCompaction`, and the builder options
  `compact_instructions` and `context_window`.
- MicroClaw Code:
  - `/context` (window, compaction point and token breakdown);
  - `/compact <focus>`;
  - a `ctx N%` indicator in the status bar;
  - compaction notices in the TUI and in `-p` output;
  - `compact_instructions` in `.microclaw/project.yaml`.
- `mccode eval`:
  - multi-turn cases (`followups`) and a `context_window` override;
  - a `compactions` count per case;
  - two long-session cases (`long-session-recall`, `long-session-steps`).

### Changed

- When the summarizer fails, compaction keeps a mechanical digest (earlier
  summary, user requests, files changed, last commands) instead of dropping
  the older history.
- A turn stops compacting after two pressure compactions that cannot reduce
  the conversation further.
- The conversation is archived before mid-turn and overflow compactions too.
- SDK workspaces (MicroClaw Code):
  - compaction is by tokens, keeping about 24k tokens verbatim;
  - tool results are inlined up to 60,000 characters (previously 4,000), so
    whole source files reach the model and old outputs are pruned later
    instead of being truncated up front.

## 0.20.0 - 2026-11-04

### Added

- **MicroClaw Code** (`mccode`, `apps/microclaw-code`, Preview): a terminal
  coding agent and one of the three products, next to the Server and the SDK.
  It reaches the Agent Engine only through `microclaw-sdk`, and CI forbids a
  direct engine dependency. It has:
  - a full-screen TUI: streamed replies, tool calls, coloured diffs, plan
    checklists, and dialogs for approvals, project trust and executing a
    plan; `@file` / `/command` completion, steering while the agent works,
    and Shift+Tab mode switching;
  - `-p` one-shot runs with `--json` JSON Lines output and exit codes
    0 / 1 / 2 (2 = approval pending; resume with `--session <id> -p 1|3`);
  - `plan` / `ask` / `auto` permission modes, where auto still asks for
    destructive shell commands;
  - automatic verification with the project's checks (Rust, Node, Python,
    Go, Make) whenever a turn changed the git working tree, including
    through shell commands, with failures handed back for a bounded number
    of fix rounds;
  - `.microclaw/project.yaml`, honoured only after the user trusts that
    exact file content;
  - its own home, `~/.microclaw/code`, holding config, engine data,
    sessions and trust decisions, separate from a Server's `~/.microclaw`;
  - `setup`, `doctor`, `check`, `init`, `info`, `sessions` and `trust`
    subcommands; `microclaw code …` forwards to `mccode`.

  - in-run approvals: the TUI answers an approval inside the running turn
    (the engine waits) instead of starting a new run with "1/2/3";
  - per-project command allow rules ("always allow `cargo test` in this
    project"), limited to single simple commands, via the approval dialog,
    `/allow` and `mccode allow`;
  - resuming a session (`-c`, `--session`) shows its earlier messages;
  - `/undo` and `/rewind` (workspace checkpoints taken at every turn),
    `/review` and `mccode review` (read-only review of the uncommitted
    changes), `/model`, `/cost`, `/compact` and `/fork`;
  - trusted projects load `AGENTS.md` (or `CLAUDE.md` / `AGENT.md`) into the
    agent's instructions;
  - shell commands run in the OS sandbox by default (bubblewrap / Seatbelt):
    writes are limited to the repository, temp and tool caches, and
    credential directories are hidden. Use `--sandbox off` and
    `--no-network`; `mccode doctor` and `/status` show the state. With
    network off, ask mode runs sandboxed commands without asking;
    `--review-commands` lets a model flag dangerous commands (asked even in
    auto mode);
  - `mccode acp` (Agent Client Protocol for editors such as Zed, with
    permission requests, modes and session loading) and `mccode mcp-server`
    (tools `run` and `review`);
  - `mccode remote pair|status|forget` and `mccode -p … --remote`: hand a task
    to a paired MicroClaw Server and stream the result;
  - `mccode eval` (cases with a snapshot, a prompt and a check) and
    `mccode eval replay` (cases from bug-fix commits);
  - releases ship `mccode` as its own archive (`mccode-<version>-<target>`)
    with its own Homebrew formula (`brew install microclaw/tap/mccode`;
    `microclaw` installs only the Server), and `mccode update` installs the
    latest release after
    checking `SHA256SUMS.txt`.

  The UI-independent core (project discovery, trust, verification, session
  index, turn driver) is `crates/microclaw-code-core`. Proposal:
  `docs/roadmap/microclaw-code-proposal-cn.md`.
- In-run approval suspension in the Agent Engine: an embedding caller that
  sets the `interactive_approvals` run metadata (SDK: `INTERACTIVE_APPROVALS`)
  gets `ApprovalRequired` with a live `approval_id` and answers it with
  `RuntimeControl::ResolveApproval` / `RunController::resolve_approval_confirmed`
  (`1`/`approve`, `2`/`always`, `3`/`deny`); the same run then retries the
  tool, records the standing grant, or returns a denied tool result to the
  model. The headless executor now reports `approvals: true`. Channels and
  callers without the opt-in keep the text approval path. Decisions are
  audited (`in_run_decision`).
- `microclaw-sdk` (`full`) adds `MicroClaw::session_messages(session, limit)`
  for showing a session's history, plus per-session `checkpoint` /
  `checkpoints` / `restore_checkpoint`, `session_usage`, `session_model` /
  `set_session_model`, `compact_session` and `fork_session`.
- `approval_channels` (default `[web, code]`) and
  `read_only_subagent_channels` (default `[code]`) replace hard-coded channel
  names in the approval gate and the sub-agent restriction.
- `run_agent_turn(state, AgentTurn)` is the single entry point of the agent
  loop; the `process_with_agent*` functions are shorthands for it.
- `bash_input`: write to a background process's stdin (REPLs, debuggers,
  prompts) and read what it answers.
- In-run approvals accept `defer`, which ends the run with the text approval
  prompt (non-interactive callers).
- Landlock fallback for `sandbox.backend: local` on Linux without
  bubblewrap.
- `sandbox.backend: local`: the operating system's sandbox (bubblewrap on
  Linux, Seatbelt on macOS) as a container-free alternative to
  Docker/Podman. It allows writes to the working directory, temp, tool caches
  and `sandbox.writable_roots`, hides credential directories, and unshares
  the network when `no_network` is set. Unlike container backends it also
  confines `run_in_background` processes. `microclaw doctor` checks it. SDK:
  `MicroClawBuilder::shell_sandbox(ShellSandbox::…)` and `local_sandbox()`.
- `apply_patch` engine tool: add, delete, move and edit several files in one
  atomic call (`*** Begin Patch` format); every operation is checked,
  including the stale-read guard, before anything is written. It is a
  workspace tool (Medium risk), and each changed file streams a `FileDiff`
  event (new `file_diffs` result metadata for multi-file diffs).
- `microclaw-sdk` (`full`) exposes `model_providers()` and
  `validate_config_file()`.
- `bash` gains `run_in_background`, with new `bash_output` (incremental,
  filterable output) and `bash_kill` tools. Processes are scoped to the
  session and owned by the tool registry, which kills them when it is
  dropped. They are refused while the sandbox is on.
- `edit_file` accepts `edits[]` (several replacements applied
  all-or-nothing) and `replace_all`.
- `ToolPolicy::WorkspaceWrite` now has a meaning: the Agent Profile is
  offered workspace tools only, and calls to anything else are refused.
- ACP (`microclaw acp`) streams tool calls with kind, status and location,
  plus file diffs and plan updates. It also shows replies that only arrive
  as the final response, such as approval prompts.

### Changed

- `glob` and `grep` respect `.gitignore` / `.ignore` files, also outside a
  git checkout. `include_ignored: true` restores the old traversal, and
  `glob` falls back to a literal match when nothing visible matches.
- `edit_file` and `write_file` refuse to overwrite a file that changed on
  disk after the agent last read or wrote it (`stale_read`).
- In a direct workspace (`working_dir_isolation: direct`), `bash` runs in
  the workspace root instead of its `tmp/` subdirectory.
- The high-risk approval gate and the read-only sub-agent restriction apply
  to the `code` caller channel (`HeadlessRunRequest::code`,
  `{cancel,steer}_code_session`, `CODE_CHANNEL`).

## 0.11.1 - 2026-10-25

### Security

- `tool_policy.allow_tools` is now a real allowlist. Before, the global
  list was only an *exemption* from `deny_tools` / `max_risk`, so a config
  such as `mode: block, allow_tools: [read_file]` with no deny list
  restricted nothing, and the catalog sent to the model was never filtered
  by the policy, so the agent kept being offered tools the operator believed
  were off. Reported privately by nilo (nilo85). Now:
  - a non-empty global `allow_tools` blocks (or warns about, under
    `mode: warn`) every tool not listed; an empty list keeps the old
    "no allowlist" meaning;
  - `deny_tools` wins over `allow_tools`, and `max_risk` applies to
    allow-listed tools too, so each rule only ever removes tools;
  - global `allow_tools` / `deny_tools` accept `*` and trailing wildcards
    (`mcp_*`), as grant lists already did; previously a wildcard in a
    global list silently matched nothing;
  - the tool catalog sent to the model (main loop and sub-agent loop) is
    narrowed to what the policy lets the caller run
    (`ToolRegistry::definitions_for`); the choke point in
    `execute_with_auth` still enforces the policy on every call;
  - `microclaw doctor` gains a `security.tool_policy` check and
    `microclaw config check` warns when `tool_policy.mode` is on but
    `allow_tools`, `deny_tools` and `max_risk` are all empty.

  Operators who relied on the old exemption semantics (listing a tool in
  `allow_tools` to lift a `deny_tools` or `max_risk` rule for it) must
  remove it from `deny_tools` or raise `max_risk` instead.

### Removed

- Dependabot version-update configuration (`.github/dependabot.yml`). The
  grouped cargo and npm bump PRs were more noise than signal; dependency
  updates are now done deliberately per release, as the 0.10.1 and 0.11.0
  security updates were.

### Changed

- Web UI browser smoke test: one `microclaw` server per test instead of per
  worker, and the reload test waits until the server has stored the message
  (via `/api/history`) and navigates with `?session=` before asserting, so a
  slow provider round-trip on CI can no longer race the reload.

## 0.11.0 - 2026-10-25

### Added

- Web UI browser smoke test (`web/e2e`, Playwright): boots the built
  binary with a generated web-only config, signs in, types and sends in the
  real embedded composer, then reloads and types again; any uncaught browser
  error fails it. A new `Web UI Browser Smoke` CI job runs it on every push,
  so the first-keystroke crash class from #517 (shipped unnoticed in v0.8.0
  to v0.10.0) is now caught before release. `cargo build && npm --prefix
  web run e2e` runs it locally (#522).

### Changed

- Web UI: moved to `@assistant-ui/react` 0.15 (0.15.31) with
  `@assistant-ui/react-markdown` 0.14.24. `@assistant-ui/react-ui` has no
  release that works with 0.15 (it still imports `useThread`, see #496), so
  the chat thread is now built directly on the `@assistant-ui/react`
  primitives, keeping the same `aui-*` class names, a vendored base
  stylesheet (`web/src/assistant-ui.css`) and the existing look and
  behaviour (tool-call cards, think-segment disclosure, timestamps, approval
  button bar, no attachments or message editing). This retires the
  `@assistant-ui/tap` 0.9.12 override in `web/package.json` and the three
  assistant-ui Dependabot ignores from 0.10.1 (#517).

### Fixed

- Web UI: tool-call cards never appeared during a run. The server publishes
  `call_id` and `preview` on `tool_start` / `tool_result` stream events, but
  the chat adapter still looked for `tool_use_id` / `output` and dropped the
  events; both key names are accepted now, and `tool_start` also carries the
  tool `input` so the card shows the arguments.

## 0.10.1 - 2026-10-24

### Fixed

- Web UI: the first keystroke in the message composer threw
  `Maximum update depth exceeded` and froze the page (#517). The 2026-10-05
  dependency bump let the transitive `@assistant-ui/tap` float to 0.9.20,
  whose `getSnapshot` loop guard fires against the unfixed
  `@assistant-ui/core` 0.2.23 that the 0.14 line is frozen on; v0.8.0,
  v0.9.0 and v0.10.0 all shipped that pair. `web/package.json` now pins
  `@assistant-ui/tap` to 0.9.12 through `overrides`, and Dependabot holds it
  there until the UI moves to `@assistant-ui/react` 0.15.

### Security

- Targeted dependency updates for advisories published after 0.10.0:
  ctutils 0.4.5 (RUSTSEC-2026-0385), rustls-webpki 0.103.16
  (RUSTSEC-2026-0382), tokio 1.54.1 (RUSTSEC-2026-0386), webpki-root-certs
  1.0.11 (RUSTSEC-2026-0383) and webpki-roots 1.0.11 (RUSTSEC-2026-0381).

## 0.10.0 - 2026-10-18

### Added

- Server device pairing. The Web console's
  Access tab mints single-use pairing codes; `POST /api/pairing/claim` trades
  a code for a hashed, revocable device token (`operator.read` +
  `operator.write`, actor `device:<id>`), listed and revoked under
  `/api/pairing/devices`, with `GET /api/pairing/whoami` for clients to verify
  their identity. `POST /api/runs/:run_id/cancel` cancels one run over HTTP.

### Changed

- Schema v44 adds the `paired_devices` table (automatic migration).

### Security

- zip 2 → 9 with only the deflate feature (RUSTSEC-2026-0367/0368/0369; the
  ClawHub installer never used `ZipArchive::extract`), rustls 0.23.46
  (RUSTSEC-2026-0346..0349) and quinn-proto 0.11.19
  (RUSTSEC-2026-0338/0340/0343).

## 0.9.0 - 2026-10-07

### Changed

- Unified website, CLI help, Snap contact, and all localized README Discord
  links with the shared XNU community invite.
- `@assistant-ui/react-markdown` 0.14.7 in the web UI.
- The optional Matrix channel (`channel-matrix`, included in `full`) moved from
  matrix-sdk 0.16 to 0.19. Its TLS backend is now rustls with aws-lc
  (`rustls-aws-lc-rs`, matrix-sdk 0.19 dropped `native-tls`), and building it
  needs Rust 1.96. The pinned toolchain moves to 1.96.1; the workspace MSRV
  stays 1.93 for builds without Matrix (#510).
- rusqlite moved from 0.37 to 0.40 across the workspace (matrix-sdk-sqlite 0.19
  links the same `sqlite3`). `microclaw-core`'s optional `sqlite-errors`
  feature exposes `MicroClawError::Database(rusqlite::Error)`, so SDK consumers
  that match on that variant or convert their own rusqlite errors need
  rusqlite 0.40 too.

### Security

- matrix-sdk 0.19 fixes RUSTSEC-2026-0318 (matrix-sdk-crypto to-device panic)
  and, through imbl 7, RUSTSEC-2026-0292 (imbl-sized-chunks) and drops the
  unmaintained `bitmaps` (RUSTSEC-2026-0247); their audit/deny exceptions are
  removed. `anymap2` (RUSTSEC-2026-0319) is still pulled in by matrix-sdk 0.19
  and stays ignored.

## 0.8.0 - 2026-10-05

### Changed

- `microclaw-engine` `Config` gained the public `allow_governance_file_writes`
  field (default `false`). Code that builds `Config` with a struct literal must
  set it.

### Security

- `write_file` and `edit_file` now refuse to modify MicroClaw's own governance
  files: the active config file, `AGENTS.md` / `SOUL.md` / `USER.md` under the
  data directory, `souls_dir`, `context_dir` (and chat-scoped `context/`
  folders), configured `soul_path`s and the path allowlist. Previously these
  tools sidestepped the `write_memory` scope checks, so a prompt-injected agent
  could plant global memory that reached other users' chats (#501). Set
  `allow_governance_file_writes: true` to restore the old behavior. This guards
  the file tools only; `bash` without the sandbox still runs as the service
  user.

### Fixed

- `write_memory` no longer appends a duplicate structured memory row on every
  save. Rows store the first 180 characters of the written content, and
  global/bot writes resend the whole file, so repeated saves produced
  byte-identical rows. An existing live row with the same content is now
  refreshed in place (archived history is left alone); re-saving without
  `ttl_days` makes the fact durable again (#505).
- Telegram replies that quote part of a message now forward the selected text
  to the agent, and cross-chat quotes forward their text instead of nothing
  (#506).
- Dependency updates (cargo patch/minor groups, web dev dependencies).
  Dependabot now holds `@assistant-ui/react` below 0.15 and
  `@assistant-ui/react-markdown` below 0.14.8, which `@assistant-ui/react-ui`
  cannot use yet.
- Security Audit ignores RUSTSEC-2026-0318 and RUSTSEC-2026-0319: both come
  from matrix-sdk 0.16 behind the non-default `channel-matrix` feature, and the
  affected code path is not reachable. They are removed with the matrix-sdk
  0.19 upgrade (#510).

- Removed the retired `Build (Release)` job from the release finalizer CI gate,
  which made the Homebrew tap update wait until it timed out.

## 0.7.0 - 2026-09-29

### Changed

- `microclaw-core` `Usage` gained the public `cache_read_input_tokens` and
  `cache_creation_input_tokens` fields. Code that builds `Usage` with a struct
  literal must set them or use `..Default::default()`.

### Fixed

- Stabilized the cached prompt prefix so prompt caching actually takes effect
  across turns. The live clock, query-matched memories, ranked skill bodies,
  mood read, verified prior experiences, plugin context, and relationship hint
  moved out of the system prompt into a transient `<turn_context>` block that
  is attached to the latest user message at request time and never persisted,
  leaving the system prompt and the stored history byte-identical between turns.
- Stabilized plugin tool ordering by sorting manifests by name, so the tool
  definitions in the cached prefix no longer reshuffle between restarts.
- Rendered stored message timestamps in `<user_message ts="...">` at whole-second
  UTC precision, so re-rendering an unchanged history produces identical text.

### Added

- Added `system_prompt_time_detail` config (`none` / `date` / `full`), defaulting
  to `date`, controlling how much clock detail the system prompt carries.
- Added prompt-cache token accounting (`cache_read_input_tokens` and
  `cache_creation_input_tokens`) to LLM usage, provider response parsing, and
  agent metrics, so cache effectiveness is observable per run.

## 0.6.1 - 2026-09-04

### Changed

- Added reusable per-platform release caches and a bounded timeout for Server
  release builds, reducing repeated patch-release compilation time.
- Updated official artifact, Docker, and Nix actions to their current Node
  24-based major versions.
- Updated the public Rust SDK install examples and release guide to the stable
  `0.6.1` release.

### Fixed

- Restricted GitHub Release aggregation to distributable Server, and
  reliability artifacts so Docker Buildx's internal `.dockerbuild` records
  cannot break the final upload step.
- Added a strict release manifest check that rejects missing or unexpected
  Server and reliability assets before checksums or publication.
- Corrected the documentation home page release badge and link, which still
  referenced v0.5.5 after the v0.6.0 release.
- Added a release-version guard for public SDK snippets and stable-version
  references across the README files and documentation home page.

## 0.6.0 - 2026-09-04

### Added

- Added a CI release invariant that keeps Server, Core, Engine, SDK, and web package metadata on one
  product version.
- Extended the release asset CI guard to accommodate cold Docker and stability
  builds without timing out a healthy tagged release.
- Added durable, observable, and cancellable Main Agent delegation with
  stable SDK projections for delegated tasks.

### Changed

- Aligned the complete MicroClaw product and Rust workspace at 0.6.0.
- Formalized the single-writer Workspace model: Subagents can perform bounded
  parallel work while the Main Agent retains approvals, mutation ordering,
  cancellation, and the final response.
- Kept Server on one SDK and Agent Engine execution path while
  preserving the SDK's `minimal`, `standard`, and `full` dependency tiers.

## Rust SDK 0.5.1 - 2026-09-04

### Added

- Added a first-integration acceptance checklist and failure-recovery guidance
  to the SDK quickstart.

### Changed

- Removed the redundant cold `cargo build --release` job from ordinary CI;
  release-profile builds remain part of the artifact release workflow.
- Updated the three public Rust crates together to 0.5.1 without changing the
  0.5 public API.

## 0.5.0 - 2026-09-04

### Added

- Added live SDK Skill lifecycle APIs for refresh, enable/disable, governed
  local/GitHub/ClawHub installation, and recoverable removal.
- Added stable SDK projections for observing and cancelling durable tasks
  delegated by the Main Agent.
- Added configurable remote Worker reconnect attempts and backoff.

### Changed

- SDK Skill imports now share one Engine service with staged local
  copies, symlink rejection, injection scanning, and path-safe Skill names.

## 0.4.0 - 2026-09-04

### Added

- Added stable `SdkErrorCode` classification and graceful `Runtime::shutdown`
  lifecycle support for embedded hosts.
- Added a post-publication registry smoke test that downloads the immutable SDK
  release and verifies `minimal`, `standard`, and `full` consumers.

### Changed

- Made Core HTTP and SQLite error conversions opt-in compatibility features.
  Protocol-only SDK consumers no longer compile Reqwest, SQLite, Tokio, Typst,
  OpenTelemetry, or the Agent Engine.
- Moved the Typst/PDF renderer behind the Engine `document-tools` feature.
  `standard` SDK hosts avoid that dependency graph, while `full` and Server
  retain document generation.
- SDK errors no longer expose `RuntimeBuildError` as a public enum payload.

## 0.3.0 - 2026-09-04

### Changed

- Consolidated reusable runtime, storage, tool, channel, observability, ClawHub,
  and Worker implementations into `microclaw-engine`, removing eight duplicate
  implementation crates from the workspace.
- Replaced the public `microclaw_engine::internal` namespace with explicit
  Engine integration modules used by Server.
- Made SDK presets real dependency tiers: `minimal` is protocol-only,
  `standard` adds the embeddable runtime, and `full` adds configured Engine and
  Skill discovery.
- Updated SDK documentation and release validation for the 0.3 crates.io set.

### Added

- **Programmatic full-SDK configuration.** Rust hosts can now initialize the
  complete Agent Engine with `FullRuntimeConfig` and `MicroClaw::configure`
  without creating a Server-oriented YAML file.
- **Downstream SDK compatibility fixture.** CI now compiles a standalone Rust
  application outside the MicroClaw workspace against the `minimal`,
  `standard`, and `full` SDK feature presets and executes the minimal preset.

- **Embeddable Rust runtime foundation.** `microclaw-core` now defines stable
  Agent, Run, control, capability, and Worker contracts. The new
  `microclaw-runtime` crate owns reusable run handles, event streaming,
  cancellation, steering, concurrency, and Local Worker execution, while
  `microclaw-sdk` provides a small third-party facade and compiling example.
  The versioned remote Worker protocol covers discovery, health, submission,
  resumable events, controls, acknowledgements, and terminal results.
- **SDK-first Agent and Skill API.** `microclaw-sdk` now provides stable
  `MicroClawBuilder`, `MicroClaw`, `AgentBuilder`, and `SkillCatalog` entry
  points, validates selected Skills before execution, and reports setup
  failures through SDK-owned errors instead of leaking Engine internals.
- **Operational Local Workers.** Local Workers now report active and queued
  runs, support labels, draining, resume, unavailable state, and waiting for
  idle. Submission returns an explicit error when a Worker has stopped
  accepting work instead of creating an ambiguous failed run.
- **Transport-neutral Remote Worker client.** The SDK can discover a versioned
  remote Worker, validate frame and run identity, stream its events into a
  normal `RunHandle`, forward acknowledged controls, refresh health, and map
  terminal frames into the same result contract used by Local Workers.
- **Authenticated WebSocket Worker transport.** The new `microclaw-worker`
  crate hosts Local or custom Workers over WebSocket, uses constant-time Bearer
  token checks, and provides an SDK transport for discovery, health, events,
  controls, and terminal results without pulling Server or UI dependencies into
  the Worker boundary.

### Changed

- **Public Rust SDK 0.2.0.** The crates.io surface is now intentionally limited
  to `microclaw-core`, `microclaw-engine`, and `microclaw-sdk`. Runtime,
  persistence, tools, channels, observability, bundled Skills, ClawHub, and
  Worker implementation now ship inside the Engine package; application and
  migration-only workspace crates are marked non-publishable.

- **SDK-first project documentation.** The README and public documentation now
  present Server and the Rust SDK as three explicit entry points. The
  website gives each path a separate, color-coded quickstart card instead of a
  mixed installer, with reduced-motion-safe entrance and interaction animation,
  and gives the SDK first-class navigation plus task-focused
  guides for setup, lifecycle contracts, Skills, Workers, and feature/crate
  selection.

- **Publishable Rust SDK crate set.** Reusable crates now carry crates.io
  metadata, and a protected manual workflow publishes them in dependency order
  with exact version checks, duplicate-release handling, and index propagation
  waits before publishing `microclaw-sdk`. After the initial release, the same
  workflow blocks SemVer-incompatible public API changes before publication.

- **Resumable remote Worker runs.** WebSocket-hosted runs now survive client
  disconnects, retain ordered events for protocol resume, and treat repeated
  submissions with the same run ID as one execution. Remote SDK clients
  reconnect automatically and suppress already-delivered events.
- **Bounded Worker replay memory.** Worker hosts retain at most 256 completed
  runs and 4,096 events per run by default, expose configurable replay limits,
  and return an explicit retryable error when requested history has expired.

- **Removed redundant nightly build.** The scheduled Nightly Stability workflow
  duplicated the required stability-smoke job and a metrics test already run by
  the main test suite, so it no longer consumes a daily runner or creates noisy
  failure issues.

- **One execution lifecycle for every product surface.** Server channels, Web,
  ACP, Scheduler, and headless now enter Agent execution through the same
  `RunRequest`, `RunHandle`, and `RunResult` path. Runtime controls support
  explicit acceptance or rejection instead of reporting only queue delivery.
- **Effective embedded Agent profiles.** SDK Agent profiles now apply their
  custom system prompt, explicit Skill selection, and read-only tool policy to
  the real shared Agent Engine.
- **Physical Agent Engine library boundary.** The concrete provider-neutral
  Agent loop and its default runtime services now compile in
  `microclaw-engine`. Server re-exports that shared implementation, while SDK
  full depends on the Engine crate without pulling in the root Server
  product package, Web console, or concrete channel adapters.

## 0.5.1 - 2026-08-26

### Fixed

- **Codex streamed final-text recovery.** The OpenAI Codex Responses parser now
  retains `response.output_text.delta`/`done` text when the terminal
  `response.done` payload omits visible output. This prevents a successfully
  authenticated ChatGPT-backed Codex run from falling through to the Agent
  Engine's empty-reply retry and completion fallback.

## 0.5.0 - 2026-08-16

### Added

- **Plan mode.** `/plan` (or the ACP `plan` session mode) restricts the agent
  loop to read-only tools and presents a plan; an approving reply re-runs the
  work with the full toolset.
- **Headless one-shot CLI.** `microclaw run -p "<prompt>" [--session <name>]
  [--json]` runs a single prompt with no channels attached.
- **API-key pool rotation.** `api_keys` (top-level or per provider profile)
  forms a round-robin pool that rotates on 401/403/429 responses.
- **Per-chat model and provider overrides.** `/model here <name>` and
  `/provider here <alias>` scope an override to one chat.
- **Context-pressure compaction.** Mid-turn compaction triggers at
  `context_pressure_compact_pct` of `model_context_window`, with
  compact-and-retry on provider context-overflow errors. The compaction split
  is tool-block aware.
- **Interactive approval buttons.** High-risk approval option cards render as
  native buttons on Telegram, Discord, Slack, and web; a tap re-enters the
  existing text approval-parsing path.
- **`AfterTurn` hook event and opt-in self-recheck.** `self_recheck.enabled`
  adds a one-pass post-edit review before finalizing.
- **File-edit diffs and progress reporting.** `edit_file`/`write_file` attach a
  unified diff to tool metadata, forwarded to web SSE and to chat behind
  `file_diffs_in_chat`. Non-web channels gained a throttled edit-in-place
  progress heartbeat with a percent bar, live sub-agent count, and optional
  message pinning.
- **Reply-quote forwarding.** Replying to an earlier message prepends
  `[quoted from <author>: …]` on Telegram, Discord, and Weixin.
- **Group-concise soul preset.** `examples/soul/group-concise.md` tunes replies
  for busy group chats.

### Changed

- **Website and README refresh.** The public homepage now highlights the current
  release, project descriptions and skill counts match the v0.5.0 runtime, the
  roadmap is recast as durable project direction, and obsolete Docusaurus
  starter assets and internal iteration pages are removed.

- **Monolith source files decomposed.** The five remaining oversized files
  are split into domain modules behind unchanged import paths: `src/llm.rs`
  (5,280 lines -> provider/translation/resilience modules), `src/setup.rs`
  (11,276 -> eleven wizard modules), `src/web.rs` (6,775 -> state/dto/route
  modules alongside the existing submodules), `src/config.rs` (5,387 -> eight
  config domains), and `db/learning.rs` (6,923 -> experience/skills/tracks).
  All moves are verbatim with pub(crate) visibility promotions only; test
  counts are unchanged.
- **Storage layer decomposed.** `crates/microclaw-storage/src/db.rs` (17,178
  lines, 237 public methods in one `impl` block) is split into 14 domain
  modules under `db/` (chats, sessions, tasks, subagents, memory, learning,
  usage, auth, audit, outbox, turns, tool cache, runtime meta, schema) behind
  the unchanged `Database` facade. All moves are verbatim; public API,
  migration history, and test counts are identical, and no consumer code
  changed.
- **Web UI build moved to vite 8 and React 19**, closing the remaining
  build-tooling advisories (vite path traversal, esbuild dev-server origin).
  The bundle is now split into `react`, `markdown`, and `vendor` chunks instead
  of one ~957 kB file, so the assets embedded in the binary cache
  independently.
- **Web UI frontend decomposed.** `web/src/main.tsx` (4,927 lines, 61% of the
  frontend) is split into `lib/` modules (think-tag extraction, backend types,
  config model, session helpers, SSE parsing) and per-concern components
  (chat thread, config controls, all settings tabs); `main.tsx` is now 2,373
  lines with identical behavior, verified end-to-end against a running
  backend.
- **Docs site dark theme rebuilt for contrast.** The page, section, and card
  tones previously sat within ~5% lightness with card shadows disabled, which
  read as one flat grey field; they now form a deliberate lightness ladder with
  visible card edges. Site default color mode is `light` (an explicit OS
  preference still wins).
- **Web operator UI visual system refreshed.** The embedded console now uses a
  consistent surface, border, type, and elevation system across dark, light,
  and accent themes. The session sidebar, active-session state, runtime header,
  settings navigation, dialogs, forms, and mobile layout have clearer visual
  hierarchy without changing their behavior or API contracts.

### Fixed

- **A clean clone now builds on Node 22 LTS.** `web/package.json` pinned
  `engines.node` to `24.x` while `web/.npmrc` sets `engine-strict=true`, so the
  unconditional `npm ci` in `build.rs` aborted `cargo build` on any other Node
  major — including in `snap/snapcraft.yaml`, which pulls `node/22/stable` and
  therefore could not build the snap at all. The pin is now `>=22`.
- **`check.sh` no longer passes silently on failure.** It had no `set -e`, so it
  ran past failing steps and exited with the last command's status. It also
  still invoked `npm --prefix website`, left over from the `website/` → `site/`
  move, as did `deploy.sh` and five release checklists.
- **CI now builds the web UI and docs site on both supported Node LTS majors**,
  the gap that hid the `engines` break.

## 0.4.0 - 2026-08-07

### Added

- **Web approval option cards.** The web chat renders a paused high-risk
  approval as clickable option buttons (approve once / always allow / deny)
  driven by the structured `approval_required` stream event; clicking sends
  the same numbered reply the text contract defines.
- **Reliability scorecard publication.** Every release attaches
  `reliability-scorecard-<tag>.{json,md}` (the proof-pack results generated
  from the tagged source) to its GitHub release assets; CI uploads the same
  scorecard per push, and a docs page covers scope, schema, and one-script
  reproduction.
- **ClawHub load-time integrity verification.** Managed skills are
  re-verified against their lockfile tree hash whenever skills load.
  `clawhub_verify_on_load` (default `block`) hides tampered skills and fails
  activation with an actionable message; unpinned pre-hash installs warn
  instead of blocking.
- **Consolidated status surface.** `/status` and the web governance
  snapshot/panel report scheduler DLQ depth, 24h contract verdicts,
  token-budget usage, provider failover/circuit-breaker health, and
  supervised-loop restart counters.
- **Opt-in webhook alerts.** A supervised loop POSTs JSON alerts on DLQ
  growth, provider down, budget exhaustion, and restart storms — baseline
  first poll, per-class cooldowns, egress-governed webhook, audit-chained
  deliveries. Off by default.
- **Opt-in periodic trust report.** A digest of task runs, contract
  verdicts, token spend, guardrail audit events, and reliability health
  delivered to control chats on a restart-surviving cadence. No LLM calls;
  off by default.
- **Structured approvals.** High-risk approval prompts are numbered option
  cards (approve once / always allow in this chat / deny) with en/zh
  keywords; "always" records an audit-chained standing per-chat grant
  managed via the new `/approvals` command, and web clients receive a
  structured `approval_required` stream event. An opt-in
  `aux_models.approval_reviewer` annotates prompts with an advisory verdict
  and never decides.
- **MCP/A2A trust tiers.** Per-server (`trust: trusted|limited|sandboxed`
  in `mcp.json`) and per-peer (`a2a.peers.<name>.trust`) tiers map onto
  tool-policy risk; omitted = `limited` = historical behavior, `sandboxed`
  requires explicit approval.
- **Model-swap canary.** `microclaw canary <model>` probes a candidate
  model (response + tool-calling) through the exact configured provider
  path before an operator switches `model:`.
- **User message language.** `user_message_language` (`en` default / `zh` /
  `bilingual`) selects the language of approval prompts and token-budget
  refusals via a new message catalog.
- Plugin-host runtime decision recorded as RFC 0007 (hold RFC 0006's
  supervised Node host; reserve wasmtime for a future compute-skill
  surface), plus an OWASP agentic top-10 self-assessment and a published
  tokens-per-task benchmark method with extraction script.

### Changed

- Replaced the green MicroClaw identity with a blue cyber-claw mark across
  repository and documentation-site assets, and refreshed the public site's
  palette, typography, cards, controls, favicons, PWA icons, and social card.
- Reworked the root README files into concise project entry points, moved
  setup and integration detail into task-focused documentation, and added
  localized overview and quick-start pages for 10 widely used languages.

## 0.3.5 - 2026-08-01

### Changed

- Dependency maintenance now checks Cargo and Web npm updates weekly after a
  seven-day cooldown, keeps GitHub Actions on a predictable monthly schedule,
  and splits large update groups by SemVer level or dependency type. Web UI,
  CI, nightly, and release builds now require Node.js 24.x and enforce package
  engine compatibility during npm installs.

## 0.3.4 - 2026-07-31

### Added

- **Learning Foundry.** Durable user-directed learning tracks run bounded,
  read-only research epochs on a cron schedule and produce source-backed,
  test-bearing skill candidates. Candidates remain inert until an
  administrator explicitly promotes them; existing skills continue to require
  comparative reflection and shadow evidence for changes.
- **Learning Foundry evaluator.** New candidates run paired no-tool
  baseline/candidate scenarios, persist token use, latency, evidence and
  regressions, and fail closed unless evaluation improves on baseline before
  manual promotion.

## 0.3.3 - 2026-07-30

### Added

- **Reliability Proof Pack.** `scripts/ci/reliability_scorecard.sh` now exercises
  recovery, scheduler replay, durable delivery, payload integrity, rate-limit
  recovery, command timeout, malformed provider wrappers, output sanitization,
  cross-chat permissions, and sandbox fail-closed behavior. It emits a
  machine-readable JSON scorecard, a linked Markdown report, and per-scenario
  logs; the existing Stability Smoke release gate runs the proof pack.
- **Contract-governed deep research workflow.** The new built-in
  `deep-research-workflow` skill decomposes broad questions into distinct
  parallel research packages, requires source ledgers and completion
  contracts, runs an adversarial verifier, and reports citation coverage,
  source independence, conflict disposition, unsupported claims, and a final
  PASS/FAIL verdict before synthesis.

### Fixed

- Database schema v41 repairs incomplete historical `scheduled_tasks`
  migrations even when `db_meta.schema_version` was already advanced. Existing
  databases missing `exit_criteria`, `run_count`, `max_runs`, `not_after`, or
  `timezone` are repaired on open before scheduler queries execute.

## 0.3.2 - 2026-07-28

### Added

- **Comparative reflection and governed skill evolution.** Comparable
  success/failure runs now produce versioned, counterexample-bearing learning
  claims and immutable candidate skill patches. Paired shadow observations
  gate promotion using risk-adjusted utility, cost, and regression thresholds;
  promoted candidates automatically roll back to the previous trusted version
  on verified regression. Web and CLI Learning Journals expose evidence,
  impact scope, evaluation state, and undo actions.
- **Failure-aware retrieval and skill recovery.** Verified failures and active
  task-scoped skill contraindications are excluded from prompt injection while
  their rejection reasons remain visible in the Learning Journal. Structured
  failure patterns track environment, tool, error category, cooldown, recovery
  trials, and automatic resolution from verified successes.
- **Task-signature and risk-adjusted skill evaluation.** Experience runs now
  carry a deterministic v1 task type, task family, capability tags, and stable
  signature hash, with schema-v38 backfill for existing history. Skill quality
  is aggregated overall and per task family with a configurable Wilson lower
  bound. Trial promotion requires both raw success and conservative utility;
  applicability and verified-experience retrieval now incorporate task
  compatibility, capability overlap, and utility rather than relying only on
  text and environment matches.
- **Verified long-horizon learning substrate.** Agent turns now produce durable
  goal, experience-run, verifier-evidence, skill-version, and attributed
  skill-outcome records. Governed skills progress through
  `candidate -> trial -> trusted`, degrade on verified regressions, can be rolled
  back to a recorded version, and are blocked when repeated failures establish
  an environment-specific contraindication. `/usage` and Web learning APIs
  expose the evidence and lifecycle; users can attach human feedback to a run.
  Experience records also capture token, model-request, tool, error, duration,
  and estimated-cost metrics. Strongly verified prior runs are recalled for
  similar tasks as untrusted historical evidence. Multiple human reviews are
  confidence-aggregated, expiring evidence is excluded, ambiguous multi-skill
  credit cannot govern skills, and an admin-scoped policy controls promotion
  and degradation thresholds. All evidence producers now enter through a
  versioned outcome envelope, human corrections have a normalized
  `experience_feedback` projection, and retrieval audit logs identify every
  prior experience injected into a run. `/learning [run_id]` and the
  run-detail Web API expose the experiences used, activated skills, and
  supporting evidence for an individual run.
- **Durable coworker checkpoints.** Interactive agent turns now persist
  provider-neutral message snapshots at safe model/tool-result boundaries. Fresh safe
  checkpoints resume automatically after restart; interruptions during tool execution
  stop with progress/tool evidence and never blindly replay an uncertain side effect.
  `/status`, Web Governance, and `turn_recovery` audit events expose the lifecycle.
- **Scoped secure-runtime policy.** Tool authorization can now apply least-privilege
  grants by chat, channel, and principal (main, scheduler, channel, or subagent), with
  global policy blocks remaining authoritative. A central egress policy validates
  configured endpoints and tool-input HTTP(S) destinations, including private/metadata
  address blocking and host allow/deny lists.
- **Sandbox credential isolation.** Dotenv files are no longer forwarded wholesale to
  containers. Credential-like variables are withheld by default and require an exact
  `sandbox.credential_env_allowlist` entry. Doctor/config self-check and Web Governance
  expose the new capability, egress, and credential posture.
- Added RFC 0006 for TypeScript-authored plugins: deterministic locked builds,
  supervised stdio JSON-RPC host, per-plugin principals, mediated filesystem/network/
  secret APIs, container isolation, and a phased SDK/runtime/distribution plan.
- Added `scripts/trigger_release.ps1` so Windows operators can validate and trigger the audited
  tag plus native Windows, macOS, Linux, checksum, and container release workflows with one command.
- Added the equivalent `scripts/trigger_release.sh` entry point for macOS and Linux release operators.
- **Durable chunk-level outbound delivery.** User-visible channel messages are now persisted before
  the first network call and tracked as independently retryable chunks. Interrupted sends resume
  from the unfinished chunk after restart, the full logical reply is stored exactly once, and
  Weixin reuses a stable native `client_id` for safe retries. Scheduler runs distinguish immediate
  delivery from durable queued acceptance instead of duplicating the full message in the outbox.
- **Shared user-visible output sanitization.** Final channel delivery strips private reasoning tags
  and textual tool-call traces at the common delivery boundary, including scheduler and tool-driven
  messages, so runtime protocol details do not leak into Weixin or other chat channels.
- **`microclaw doctor delivery`.** A read-only diagnostic now reports durable-ledger totals,
  unfinished chunks, retry state, oldest unfinished work, and terminal delivery failures without
  sending a test message or exposing credentials.
- Long channel replies now preserve newline bytes at chunk boundaries, so concatenating delivered
  chunks reconstructs the sanitized logical reply exactly instead of losing one newline per split.

- **Output guardrail (credential leak protection).** A new `output_guardrail` config block
  (`mode: off | redact | block`, default **off**) scans outbound bot messages for credential-like
  strings (OpenAI/Anthropic keys, GitHub PATs, AWS keys, Slack/Google tokens, Bearer tokens, PEM
  private-key blocks, `api_key=` assignments) before they are delivered. `redact` masks the secret
  and still delivers; `block` withholds the message. Applied both to each channel's main reply and
  to the shared tool/scheduler delivery path, so a secret echoed from tool output, memory, or the
  model can't leak to a chat. Detection reuses `microclaw-core`'s `redact` module, split so the
  outbound path strips **credentials only** (emails/phone numbers the bot legitimately sends are
  left intact). Every trip is logged to the `output_guardrail` trace target.
- **Pluggable web-search backends.** `web_search` (and the new `deep_research` tool) can now run
  against DuckDuckGo (default, no key), a self-hosted **SearXNG** instance, **Brave Search**, or
  **Tavily** — selected via the new `web_search` config block (`backend`, `searxng_base_url`,
  `brave_api_key`, `tavily_api_key`, `max_results`). Defaults preserve the historical DuckDuckGo
  behavior exactly, and a backend selected without its credentials/endpoint transparently
  degrades to DuckDuckGo instead of failing.
- **`deep_research` tool** — a deterministic multi-source research pass: fans out several
  sub-queries across the configured search backend, deduplicates sources, concurrently fetches the
  top pages through the existing SSRF-guarded `web_fetch` path, and returns a citation-numbered
  evidence digest with source-agreement signals (corroboration across sub-queries, coverage gaps).
  Semantic cross-verification and synthesis are left to the agent reading the digest, so the tool
  runs no LLM and is fully deterministic. Available to the main agent and to research sub-agents.

### Changed

- Clearer channel auth-failure logs — when a channel can't start because its credentials are
  rejected, Telegram/Discord/Slack/Feishu now log an actionable message ("authentication
  failed … check the token / run `microclaw setup`") instead of a generic or silent error,
  so a bad token isn't mistaken for the bot just going quiet. Part of the usability push.

### Fixed

- Built-in skill frontmatter now parses consistently from LF and CRLF checkouts, so
  platform and dependency gates no longer install incompatible skills on Windows.
- Release verification tests now use platform-native commands, paths, and symlink
  capabilities across Windows and Unix hosts.

### Added

- More guidance in the CLI: after `microclaw setup` succeeds it now prints the next steps
  (`microclaw doctor` → `microclaw start`, with a note about `doctor --online`); and
  `microclaw eval --help`, `microclaw audit --help`, and `microclaw doctor --help` each end
  with an Examples section. (`doctor --help` now routes to the doctor parser so its options and
  examples actually show.) Part of the usability push.
- Setup wizard now labels every field `[required]` or `[optional]` (previously only required
  fields were marked, leaving "unmarked" ambiguous), so it's obvious at a glance what must be
  filled before saving. Part of the usability push.
- `microclaw --help` now ends with an **Examples** section (setup, doctor, `doctor --online`,
  start, `skill audit`, `audit verify`, `eval`) and a pointer to per-command `--help`, so the
  common workflows are discoverable without reading docs. Part of the usability push.
- `microclaw doctor` now checks that the data and working directories can be created and
  written to — the most common "won't start" cause (read-only path, wrong permissions, a
  typo'd `data_dir`). Reports each as ✅ writable or ❌ with the failure reason and a fix hint.
  Part of the usability push.
- Setup wizard now refuses to save a config with no channel enabled — the source-side fix for
  "configured a channel but forgot `enabled: true`". Clearing all channels blocks save with a
  clear instruction instead of producing a config that fails to start. (The field defaults to
  `web`, so a normal setup is unaffected.) Part of the usability push.
- `microclaw doctor --online` — verifies the LLM credentials by sending a minimal "hi" request
  to the configured provider (reusing the setup wizard's probe), so a bad API key or model is
  caught at preflight instead of surfacing as a confusing failure on the first chat. Rejected
  credentials are a ❌ FAIL with a fix hint; a network/transient failure is a ⚠️ WARN (so an
  offline run isn't falsely red); `openai-codex` is skipped (external auth). Without `--online`,
  `doctor` stays hermetic and notes that credentials weren't verified. Part of the usability push.
- Clearer "no channel enabled" diagnostics — the common trap of filling in a channel's
  credentials but forgetting `enabled: true` now produces an actionable message instead of a
  generic one: the config error (and `microclaw start`) name the configured-but-disabled
  channels and tell you to set `channels.<name>.enabled: true`. `microclaw doctor` now (a)
  actually loads & validates the config (previously it only checked the file exists, so an
  invalid config showed a misleading green), and (b) reports which channels are enabled plus
  warns about any configured-but-disabled ones. Part of the usability/onboarding push.
- Friendlier config parse errors — when `microclaw.config.yaml` fails to parse, the message now
  appends an actionable pointer (edit and re-run, or `microclaw setup`, plus a link to the
  annotated example config), and for an unknown field/variant (a mistyped key like `discrod`)
  it suggests the closest valid name ("did you mean `discord`?"). The original serde error
  with its line/column is preserved. Part of the usability/onboarding push.
- In-chat `/help` command (aliases `/commands`, `/?`) — lists every slash command with a
  one-line description, grouped by area (session & context, model & provider, skills,
  memory & usage). There was previously no way to discover the 15+ commands from inside a
  chat. The CLI quick-start (`microclaw --help`) now points new users to it. First of a
  usability/onboarding push.
- Per-task auxiliary models: a new `aux_models` config section lets a (typically
  cheaper) model handle ancillary work. Wired slots:
  - `aux_models.compaction` — context/history summarization.
  - `aux_models.reflector` — the background memory reflector (fact/triple extraction),
    which runs periodically per active chat.
  - `aux_models.title` — one-shot session-title generation.
  - `aux_models.vision` — image description (the `describe_image` tool); overrides
    `media.vision.model` when set, and an explicit per-call `model` argument still wins.

  (`session_search` has no LLM step — it is pure full-text search — so it has no slot.)
- Tamper-evident audit log — every new `audit_logs` entry is now sealed into a SHA-256
  hash chain (`entry_hash` over the entry's fields plus the previous entry's `entry_hash`,
  with a genesis link for the first). Modifying a field, deleting a row, or reordering rows
  breaks the chain. A new `microclaw audit verify` command walks the chain and reports the
  first broken link (exiting non-zero so it can gate monitoring/CI), and `microclaw audit
  list [--kind] [--limit]` prints recent entries. Sealing happens under the DB connection
  lock so concurrent writers can't race the chain; pre-migration rows stay unsealed and are
  simply excluded from verification. First slice of the v0.4.0 security-governance track
  (tamper-evident audit).

  Each auxiliary model reuses the main provider profile and credentials — only the
  model name is swapped — and falls back to the main model when unset, so default
  behavior is unchanged. First steps toward the v0.3.0 "Self-Improving Runtime" plan
  (`docs/roadmap/v0.3.0-self-improving-runtime.md`).
- Sleep-time memory consolidation (`sleep_time`, off by default) — when a chat has been
  idle for a while, a background loop runs a deterministic (no-LLM) pass that archives
  near-duplicate same-category memories, so the store stops accumulating redundancy
  between reflector runs. PROFILE (identity) memories are never touched, archiving is
  reversible, and the pass is throttled per chat (`min_interval_hours`) and capped
  (`max_archived_per_pass`). First slice of the v0.3.0 sleep-time consolidation (Pillar 1c).
- `microclaw eval` subcommand — a deterministic trajectory-evaluation gate for recorded
  agent sessions, with no LLM call. It replays a session fixture (a JSON array of
  messages, or an object with a `messages` array) and checks trajectory health:
  no dangling `tool_use`, no orphaned `tool_result`, the session ends on a real answer
  (not a raw `tool_result`), tool-call count within `--max-tool-calls`, and tool errors
  surfaced (failing only under `--strict-tool-errors`). It also flags **stuck loops**
  (the same tool + arguments repeated `--max-repeats` times) and **consecutive
  tool-error streaks** (`--max-error-streak`). Accepts a file or a directory of
  fixtures, supports `--json`, and exits non-zero on failure so it can gate CI. Sample
  fixtures and usage in `docs/test/eval-fixtures/`. First slice of the v0.3.0 evaluation
  gate (Pillar 5). Enforced in CI via a "Trajectory eval gate" step that runs the
  passing fixtures in `docs/test/eval-fixtures/` (negative examples live in
  `docs/test/eval-fixtures/negative/`).
- `microclaw skill audit` subcommand — a deterministic, read-only curation view over the
  local skill corpus (no LLM, no DB, no mutation). `skill_review` distills a skill from a
  single session and the reflector retires skills purely by inactivity age; neither gives a
  cross-skill picture. The audit surfaces the signals a curator needs: **near-duplicate**
  skills (token-Jaccard over name + description — merge candidates, and a retire signal when
  an `agent-created` skill shadows a built-in), **stale** `agent-created` skills (old/absent
  `updated_at`), **thin** `agent-created` skills (near-empty body), and **cap headroom**
  against the `agent-created` ceiling. Built-in/human-curated skills are never flagged for
  retirement (they stay immutable) but still participate in duplicate detection. Accepts an
  optional directory argument (defaults to the configured skills dir), supports `--json`,
  and `--strict` exits non-zero when anything actionable is found, so it can gate CI. First
  slice of the v0.3.0 skill curator (Pillar 2).

## 0.2.0 - 2026-06-01

Milestone release consolidating everything since the 0.1.12 maturity-hardening
baseline: a concurrent specialist team, humanlike behavior, graph-augmented
memory, mid-turn interactivity, a multimedia tool suite, more channels, and
hardened packaging/release automation.

#### Agent capabilities

- Concurrent specialist team with 30 factory-ready skills and a more human
  conversational style (#391); specialist-to-specialist collaboration via the
  `consult_specialist` tool (#394)
- Humanlike follow-ups — progress-reports toggle, relationship familiarity, and
  task ETA (#392); bounded research-hard traits: humor timing, per-user growth,
  and group interjection (#393)
- Graph-augmented memory recall over the temporal knowledge graph (#395); broader
  memory & skill optimizations inspired by hermes-agent (#329)
- Concurrent mode — per-chat turn serialization with parallel tool execution
  (#320) and a chat-abort method to interrupt in-flight turns (#318)
- Mid-turn message injection for interactive agent turns (#330), with a
  real-time injection acknowledgement on non-web channels (#345)
- ACP-backed external subagent runtime (#283)

#### Tools

- `session_search` tool backed by a new SQLite FTS5 index over messages, for cross-conversation recall (schema migration v21, ported from hermes-agent's `session_search_tool.py`). Scoped to the caller's chat by default; cross-chat access goes through `authorize_chat_access` and the new `all_chats: true` opt-in is gated to control chats.
- `osv_check` tool that queries the OSV.dev advisory database for package vulnerabilities across npm, PyPI, crates.io, RubyGems, Maven, NuGet, Packagist, Hex, Pub, and Go (ported from hermes-agent's `osv_check.py`)
- `clarify` tool that sends a structured multi-choice or open-ended question through the caller's channel and releases the turn so the next user message naturally supplies the answer (ported from hermes-agent's `clarify_tool.py`)
- SSRF pre-flight checks on `web_fetch` that block requests pointing at loopback, link-local, private, CGNAT, unique-local IPv6, and cloud-metadata addresses (new `block_private_ips` field on `web_fetch_url_validation`, on by default; ported from hermes-agent's `url_safety.py`)
- Six further hermes-agent ports: prompt caching, fuzzy edit, guardrails, checkpoints, `@`-references, and subdir hints (#342)
- Multimedia tool suite (OpenAI-compatible, disabled by default, opt-in per tool via `media.<tool>.enabled`):
  - `generate_image` — POST `/v1/images/generations`; saves PNG under `<data_dir>/media/images/` and delivers via channel attachment when supported
  - `describe_image` — POST `/v1/chat/completions` with an image content block; accepts file paths (inside working_dir), URLs, or `data:` URIs
  - `text_to_speech` — POST `/v1/audio/speech`; saves MP3/OGG/etc. under `<data_dir>/media/audio/` and delivers via channel attachment
  - `transcribe_audio` — POST `/v1/audio/transcriptions` (multipart); exposes Whisper-style STT as an agent tool
  - Shared `MediaClient` enforces SSRF guard on the configured base URL, redacts API keys from `Debug`, and resolves credentials from (in order) `media.api_key`, `MICROCLAW_OPENAI_API_KEY`, `OPENAI_API_KEY`, or the existing top-level `openai_api_key`

#### Skills

- `propagation-trace` built-in skill (#384)
- Improved skill scores for microclaw (#279)
- Automated skill review CI for `SKILL.md` pull requests (#311)

#### Channels

- Telegram reply-chain support (#383)
- Native WeChat/Weixin (openclaw-weixin) support (#289) with markdown rendering in outbound messages (#324)
- Feishu/Lark ACK reaction (已读标记), opt-in with simplified emoji selection (#290)
- Mission Control gateway/session bridge and web auth UI improvements (#273, #278)

#### Packaging & release

- Official container image release automation for GHCR, with optional Docker Hub mirroring when repository credentials are configured (#277)
- Windows installer and gateway service support (#269)
- Snap package for Ubuntu and other snap-enabled distros (#325)
- `--full` / `-Full` flag across installer and Homebrew tap for heavy integrations
- Governance documents for security reporting, contribution expectations, and operator support
- CI coverage and dependency-audit gates; release packaging coverage for macOS artifacts and checksum publication
- Stronger config self-check coverage for risky execution settings

### Changed

- Replaced the homepage's external architecture image with a responsive, theme-aware native diagram.
- Refined the documentation site's mobile navigation, typography, and neutral-first visual palette for clearer small-screen browsing.
- Heavy integrations are now optional build features; MCP returned to the default build, with `full` reserved for Matrix only (#313)
- Reduced release artifact size via release-profile tuning (#310)
- Raised the default web inflight limit to 10
- CI now builds the website docs alongside the web UI
- Docker builds now compile embedded web assets inside the image build and default the runtime image to `microclaw start`
- Release process documentation now points to explicit support and release-policy artifacts

### Fixed

- UTF-8-safe string slicing in `memory_backend.rs` and `web.rs` (#381)
- `install.ps1` renames the `$pid` parameter to avoid a PowerShell read-only variable (#344)
- Nix builds derive web npm deps from the lockfile via `importNpmLock` (#333)
- Config updates preserve YAML comments (#332)
- rustls websocket provider panic (#316) and restored websocket session compatibility (#298, #300)
- Normalized malformed OpenAI tool arguments (#304)
- Reflector strips thinking/variant tags from message content before LLM processing (#303)
- Runtime config loading and invalid-model fallback (#301)
- Feishu attachments, MiniMax tool calls, and scheduler retries (#299); WeChat PDF downloads (#302)

## 0.1.12

- Current release baseline before the maturity-hardening PR
