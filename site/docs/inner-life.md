---
id: inner-life
title: Safety, Dreaming and Proactive Turns
sidebar_position: 9
---

MicroClaw 1.2 gives the bot a little inner life: it tidies its memory while a chat is quiet ("dreaming"), keeps an agenda of things it means to do, and can speak first when one of them comes due. All of it is built to stay governable: every change and every decision is logged, has a budget, and can be inspected and undone. Two safety rules sit above all of it and above [the persona layer](./persona.md).

## Safety (on by default)

These apply to interactive turns on chat channels (Telegram, Discord, Slack, web, webhook and `persona.extra_channels`), whatever SOUL.md says.

- **AI disclosure.** The system prompt states that the bot is an AI and never claims to be human. When someone asks "are you a real person?" / "你是真人吗", that turn gets a reminder to answer plainly. `safety.first_contact_notice` can put a fixed line (say "I'm an AI assistant.") before the bot's first reply in every chat.
- **Questions about the bot's own nature** ("do you have feelings?", "who are you really?") get a grounding line: answer honestly and briefly, don't claim real emotions, don't take on a new identity. These are the conversations most likely to make a persona drift.
- **Crisis handling.** When a message shows signs of self-harm or suicide, the persona layer is switched off for the turn (no style line, no mood, no running jokes), a fixed safety reply goes out first, in the user's language (English with the US 988 line, or Chinese with mainland hotlines plus a pointer to local lines and 988 abroad; replace it with `safety.crisis.reply` for your region), and the model answers under crisis instructions, which forbid it to repeat the notice or write any phone number itself. With `mode: fixed` only the fixed reply is sent. The operator chat (`task_failure_fallback_chat_id`, else the first control chat, else an operator's own private chat with the bot on that channel) is told at most once an hour per chat; the message text is not forwarded.

Detection is a short list of phrases in English and Chinese, tuned for precision ("笑死", "this meeting is killing me" do not trigger). Add your own with `safety.crisis.extra_patterns`. It is a safety net, not a clinical tool.

```yaml
safety:
  ai_disclosure: true
  first_contact_notice: ""
  crisis:
    enabled: true
    mode: guided        # or fixed
    reply: ""
    notify_operator: true
    extra_patterns: []
```

## Dreaming (off by default)

When a chat has been quiet for `idle_hours`, one model call reads its active memories, its open loops and its recent messages and proposes a tidy-up. Version 1 does three things only:

1. **Consolidate**: merge memories that say the same thing, settle contradictions, archive weak memories.
2. **Open loops**: things someone said they would follow up on, or questions still unanswered. They go to the [agenda](#agenda).
3. **Dream log**: every run is recorded with what it changed and why (`/dream log`, the Web System page, `GET /api/v1/memory/dreams`). The log is for people; it is never used as memory.

The model only proposes. Fixed guardrails check the plan before anything is written:

- only this chat's active memories; PROFILE memories are never archived;
- memories about different people (owners) are never merged or settled against each other;
- "weak" only means never recalled and older than `weak_after_days`;
- a plan that would archive more than `max_archive_ratio` (25%) of the chat's active memories is refused as a whole;
- open loops must cite a message the dream was shown; text from bot replies, forwards and fetched pages is not shown at all;
- a message that already gave rise to an agenda item (open or closed) never opens a second one, and closing a loop must cite a shown message newer than the one the loop came from (a promise is not done until someone says so);
- the bot's own replies are shown as context (so a question it already answered is not an open loop) but never open a loop or feed memory, and the chat's scheduled reminders are listed so they are not added again;
- a close must repeat the loop's text (a mixed-up id is rejected) and is dropped when its reason says the loop stays open; ids written as strings and text after the plan are tolerated;
- the run is skipped when the estimated prompt exceeds `max_input_tokens` or a [budget](./usage-and-budgets.md) is used up, and its tokens count toward the budgets.

An accepted plan is applied in one transaction. Touched memories carry `origin_detail = dream:<run>`, and a snapshot of what the dream read is kept with the run. `/dream undo <run>` (or `POST /api/v1/memory/dreams/:id/undo`) reverses it; a memory edited since keeps the newer edit. `/dream` shows the chat's switch, `/dream on|off` sets it and `/dream now` runs a dream at once; where the channel has an operator list, only operators switch, run and undo.

```yaml
dreaming:
  enabled: false
  all_chats: false          # otherwise only chats with `/dream on`
  idle_hours: 4
  min_interval_hours: 20
  max_archive_ratio: 0.25
  weak_after_days: 30
  max_input_tokens: 24000
  recent_messages: 200
  # model: ...              # default: aux_models.reflector, then the main model
```

Insight, rehearsal, self-review and mood stages are not in 1.2; they will only ship once a replay shows they make next-day answers better.

## Agenda

Each chat has an agenda of things the bot means to do:

- **open loops** found by a dream;
- **intents** the bot added with the `agenda` tool ("ask how the launch went", due Friday 09:00);
- **watches**: "when *release* comes up, remind them of the checklist".

People see and edit it: `/agenda` (`/agenda all` includes closed items), `/agenda done <id>`, `/agenda drop <id>`, the Web System page, `GET/PATCH /api/v1/agenda`. Where the channel has an operator list, only operators close items from chat.

A reminder the user asked for at a set time is a scheduled task, not an agenda item: the `agenda` tool refuses an intent due within 15 minutes of an active scheduled task in the same chat, so nobody is pinged twice.

## Proactive turns (off by default)

With `proactive.enabled` and `/proactive on` in a chat (or `all_chats`), the bot may speak first when something happens:

| Trigger | When |
|---|---|
| `agenda_due` | an intent or open loop reaches its due time (quiet hours delay it) |
| `watch` | a message posted after the watch was set contains its word or phrase |
| `group` (opt-in, `group_interjection`) | a group is talking and the bot was not addressed |
| `group_unanswered` (with `group_interjection`) | a user's group message has had no reply for 10 minutes (once per message, up to an hour old): a question the bot can clearly help with may be answered now |
| `idle` (opt-in, `idle_checkin_hours`) | a chat has been silent that long |

Silence is the default. Each trigger first runs a **motive check**: a small model call (`evaluator_model`, else `aux_models.reflector`) with the chat's local time, the trigger and the last dozen messages (each with its age, so an earlier "tomorrow" reads as today), answering whether a message would be clearly welcome and how strongly (0–1). Only a motive at or above the threshold leads to a full agent turn, which may still decide to say nothing. That turn is offered only `agenda`, `read_memory`, `structured_memory_search` and `list_scheduled_tasks`, which keeps it at a third to a half of a normal turn's tokens. The threshold starts at `threshold` (0.7), drops a little for an extraverted SOUL persona and rises when the bot's own mood is low.

Cost is capped per chat per day (`daily_token_cap_per_chat`, motive checks and turns together) on top of the normal budgets. Unprompted messages are at least `min_interval_mins` apart (due agenda items and watches are exempt: someone asked for them), never in `quiet_hours` (when set), and never in chats that did not opt in.

Every decision is logged, including why the bot stayed quiet: `/proactive log`, the Web System page, `GET /api/v1/proactive/logs`.

```yaml
proactive:
  enabled: false
  all_chats: false
  threshold: 0.7
  daily_token_cap_per_chat: 60000
  min_interval_mins: 60
  # quiet_hours: "22:00-08:00"   # not set by default; the chat's local time
  group_interjection: false
  idle_checkin_hours: 0
  # evaluator_model: ...
```

The older top-level `interjection` and `idle_checkin` loops were removed in 1.3: a config that still has either section fails to load. Use `group_interjection` and `idle_checkin_hours` here instead. `heartbeat` (HEARTBEAT.md checklists) is unchanged.

## Why it works this way

- Peer projects ship dreaming on by default and with full rewrites of memory files; the common failure is a confident rewrite that loses things. Here the model only proposes, guardrails decide, and every run can be undone.
- The most common complaint about proactive agents is idle token burn, not interruptions. Hence the cheap motive check, the per-chat cap and the opt-in per chat.
- Persona drift is triggered mostly by questions about the model's own nature and by emotionally vulnerable users (Anthropic, *The Assistant Axis*), which is why those two get their own handling above the persona.
