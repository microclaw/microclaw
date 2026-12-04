---
id: usage-and-budgets
title: Usage, Cost and Budgets
sidebar_position: 6
---

MicroClaw logs every model call (agent turns, sub-agents, compaction and
other side calls) with its input, output and cached prompt tokens. From that
log it can show what each reply cost, enforce limits, and report usage in the
chat and on the Web console.

## Usage footer

Turn it on and every final reply ends with one short line for that turn —
all model calls of the turn in that chat, sub-agents included:

```text
Here is the summary you asked for…

— 12,345 in · 678 out · 10,000 cached tokens · ≈ $0.0012
```

```yaml
usage_footer: cost          # off (default) | tokens | cost
channels:
  telegram:
    usage_footer: tokens    # per channel
  webhook:
    accounts:
      quiet:
        usage_footer: off   # per webhook account
```

- `tokens` shows input / output / cached tokens. `cost` adds the estimated
  cost when the model has a known price; a model without one shows tokens
  only. `≈` means every call of the turn was priced, `≥` that some were not.
- The footer is shown, never stored: the model does not read it back in
  later turns.
- On channels that split long replies (Telegram 4096, Discord 2000, Slack 4000
  characters) the footer is appended to the last part.
  When that part is already full, the footer goes on the line right after it.
- The Web console shows the footer as a subtle line under the reply (from the
  `usage` field of the run's `done` event) instead of in the text.

## Prices

Cost is an estimate from per-million-token list prices. `model_prices`
entries win over the built-in table; an entry with `provider` matches only
that provider name or profile alias.

```yaml
model_prices:
  - provider: deepseek
    model: deepseek-chat
    input_per_million_usd: 0.28
    output_per_million_usd: 0.42
    cached_input_per_million_usd: 0.028
  - model: "*"                 # optional fallback for every other model
    input_per_million_usd: 1.0
    output_per_million_usd: 2.0
```

`cached_input_per_million_usd` prices the part of the prompt served from the
provider's cache; without it cached tokens are priced as normal input.

The built-in table covers model ids whose public list price is known:
`claude-fable-5-2`, `claude-opus-5-5`, `claude-opus-5`, `claude-opus-4-8`,
`claude-opus-4-7`, `claude-opus-4-6`, `claude-sonnet-5-5`, `claude-sonnet-5`,
`claude-sonnet-4-6`, `claude-haiku-4-5`, `gpt-4o` and `gpt-4o-mini` (a
`-<date>` suffix matches too). Every other model shows tokens only until you
add a price. Prices change: check your provider's page and override.

## Budgets

```yaml
budgets:
  daily_tokens: 2000000            # all chats together, per day
  daily_cost_usd: 5.0
  per_chat_daily_tokens: 300000    # one chat, per day
  per_chat_daily_cost_usd: 1.0
  per_session_tokens: 0            # one chat session, until /reset
  per_session_cost_usd: 0
  per_turn_tokens: 200000          # one turn, checked between model calls (1.3)
  per_turn_cost_usd: 0
  per_task_run_tokens: 100000      # one scheduled task run
  per_task_run_cost_usd: 0.25
  exempt_control_chats: true       # control chats skip per-chat/session limits
```

`0` turns a limit off (the default for all of them). A day is a calendar day
in the configured timezone (`override_timezone`, else the system timezone). Cost limits count only usage of priced models.

- **Before a turn** the limits are checked; a turn over a limit is not
  started and the chat gets one line saying which limit and how far usage
  is, for example `[budget] Usage limit reached, so I'm not starting this
  turn — daily budget for this chat: 312,004 of 300,000 used.`
- **During a turn** the limits are checked at every iteration boundary (after
  the tool results of the previous step are in). When a limit is crossed the
  turn stops there with a message saying so.
- **Scheduled tasks**: a run over a limit — refused at the start or stopped
  mid-run, including the per-task-run limit — ends `failed` with an error
  starting with `budget:` and goes through the usual failure notices (first
  failure, then at most hourly with a count, then "recovered").
- Every refusal or stop is also recorded in the [audit trail](./permissions#audit-trail)
  with outcome `budget`.

The older `token_budget.daily_per_chat` (rolling 24 hours) still works as
before.

## `/usage`

`/usage` in any chat answers with today's usage across all chats, today in
this chat, this session, and what is left of every configured limit:

```text
Usage
Today (all chats): 52,103 tokens (48,210 in / 3,893 out / 40,100 cached), ≈ $0.0153
Today (this chat): 12,400 tokens (11,900 in / 500 out), ≈ $0.0036
This session: 3,100 tokens (3,000 in / 100 out), ≈ $0.0009
Budgets:
- daily (all chats): 1,947,897 left of 2,000,000
- daily (this chat): 287,600 left of 300,000
```

`/usage detail` prints the older per-model report (24 hours, 7 days, all
time).

## Web console and API

The System page has a **Usage and budgets** card (today's tokens and cost, a
meter per limit, the busiest chats, today's tool calls by outcome) and an
**Activity** list (see [Permissions](./permissions#audit-trail)).

- `GET /api/v1/usage/summary[?session_key=…]` — today's totals, the session's
  totals, the five busiest chats, every limit with `used`, `limit`,
  `remaining` and `exceeded`, and tool calls by outcome.
- `GET /api/v1/usage?session_key=…` — the per-chat report (unchanged).
