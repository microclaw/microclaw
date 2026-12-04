---
id: provider-matrix
title: Provider Regression Matrix
sidebar_position: 41
---

MicroClaw has a table that shows, per model provider, whether tool calling, the reasoning round trip and prompt-cache hits work, and a release attaches it when the Provider Matrix workflow has run for its tag. The table is produced by one command, `microclaw canary providers`, which sends real requests through the same provider and agent-loop code the Server runs.

This page covers what the suite tests, how to run it with your own key, how to read the table, and the results recorded for 1.0.0. The recorded tables have not been replaced since; for a later release, read the `provider-matrix-<tag>.md` file attached to it or run the command yourself.

This is not the [Generated Provider Matrix](./generated-provider-matrix), which lists the provider presets (base URLs and default models) and makes no claim about behaviour.

## What was verified for 1.0.0

**Only DeepSeek was verified for 1.0.0.** A DeepSeek key was the only provider key available when the release was prepared. The DeepSeek rows below (`deepseek-chat`, `deepseek-reasoner` and the preset default `deepseek-v4-pro`) are real runs.

Kimi / Moonshot, Qwen / DashScope, GLM / Zhipu, MiniMax, Anthropic and OpenAI read `not run (no key)`. That means exactly what it says: nothing was sent to those providers, and the table makes no claim about them. A row without a key is never reported as passed.

## Run it

Each row is enabled by the environment variable that holds its key. Set the keys you have and run:

```sh
export DEEPSEEK_API_KEY=...        # your own key
microclaw canary providers
```

The command needs no `microclaw.config.yaml`. It reads keys only from the environment and writes nothing to the configuration. Agent-level cases use a temporary data directory that is deleted afterwards. A full row is about 25 requests and 80,000 to 90,000 input tokens, most of them served from the prompt cache on a repeat run.

| Option | Effect |
| --- | --- |
| `--only <rows>` | Run only these rows (comma-separated row ids). |
| `--cases <cases>` | Run only these cases (comma-separated case ids). The others are reported as `not run`. |
| `--json` | Print the JSON report on stdout instead of the text table. |
| `--markdown <file>` | Also write the Markdown report (the tables on this page) to a file. |

Progress is printed on stderr, one line per case. The exit code is `0` when no cell failed, `1` when at least one cell failed, and `2` for a bad argument. Rows without a key do not change the exit code.

### Rows and environment variables

| Row id | Provider preset | Default model | Key | Model override | Base URL override |
| --- | --- | --- | --- | --- | --- |
| `deepseek-chat` | `deepseek` | `deepseek-chat` | `DEEPSEEK_API_KEY` | `MICROCLAW_MATRIX_DEEPSEEK_CHAT_MODEL` | `MICROCLAW_MATRIX_DEEPSEEK_CHAT_BASE_URL` |
| `deepseek-reasoner` | `deepseek` | `deepseek-reasoner` | `DEEPSEEK_API_KEY` | `MICROCLAW_MATRIX_DEEPSEEK_REASONER_MODEL` | `MICROCLAW_MATRIX_DEEPSEEK_REASONER_BASE_URL` |
| `deepseek-default` | `deepseek` | preset default | `DEEPSEEK_API_KEY` | `MICROCLAW_MATRIX_DEEPSEEK_DEFAULT_MODEL` | `MICROCLAW_MATRIX_DEEPSEEK_DEFAULT_BASE_URL` |
| `moonshot` | `moonshot` | preset default | `MOONSHOT_API_KEY` | `MICROCLAW_MATRIX_MOONSHOT_MODEL` | `MICROCLAW_MATRIX_MOONSHOT_BASE_URL` |
| `qwen` | `alibaba` | preset default | `DASHSCOPE_API_KEY` | `MICROCLAW_MATRIX_QWEN_MODEL` | `MICROCLAW_MATRIX_QWEN_BASE_URL` |
| `glm` | `zhipu` | preset default | `ZHIPU_API_KEY` | `MICROCLAW_MATRIX_GLM_MODEL` | `MICROCLAW_MATRIX_GLM_BASE_URL` |
| `minimax` | `minimax` | preset default | `MINIMAX_API_KEY` | `MICROCLAW_MATRIX_MINIMAX_MODEL` | `MICROCLAW_MATRIX_MINIMAX_BASE_URL` |
| `anthropic` | `anthropic` | preset default | `ANTHROPIC_API_KEY` | `MICROCLAW_MATRIX_ANTHROPIC_MODEL` | `MICROCLAW_MATRIX_ANTHROPIC_BASE_URL` |
| `openai` | `openai` | preset default | `OPENAI_API_KEY` | `MICROCLAW_MATRIX_OPENAI_MODEL` | `MICROCLAW_MATRIX_OPENAI_BASE_URL` |

"Preset default" is the first model of the provider preset, the one `microclaw setup` proposes; base URLs come from the same preset. Both are listed in the [Generated Provider Matrix](./generated-provider-matrix). Use the base URL override for a regional endpoint (for example Moonshot's or MiniMax's international host).

Three more variables tune the run:

| Variable | Default | Effect |
| --- | --- | --- |
| `MICROCLAW_MATRIX_CACHE_MIN_RATIO` | `0.5` | Minimum cached share of the repeated request's input tokens for `prompt_cache`. |
| `MICROCLAW_MATRIX_AGENT_CACHE_MIN_RATIO` | `0.9` | Minimum cached share of a later agent turn's first request for `agent_cache` (since 1.1 every message already sent is replayed byte for byte). |
| `MICROCLAW_MATRIX_CASE_TIMEOUT_SECS` | `300` | Time limit per case. A case that exceeds it fails. |

If `ANTHROPIC_API_KEY` or `OPENAI_API_KEY` is already set in your shell, those rows run and bill that key. Use `--only` to limit the run.

## What is tested

Every case is a real request. The provider-level cases call the provider the Server builds for that configuration (`create_provider`), with the same message translation, retry and error handling. The agent-level cases run a whole turn through the agent loop (`run_agent_turn`) with the engine's own system prompt and tool executor.

| Case id | What it does | Passes when |
| --- | --- | --- |
| `completion` | One non-streaming request. | The reply is the requested word. |
| `streaming` | One streaming request. | Text deltas arrive, the reply is the requested word, and the stream reports input and output tokens. |
| `tool_call` | The model is told to call one tool. The harness returns a result and sends the follow-up. | The model calls the tool, and the answer contains the code from the tool result. |
| `parallel_tools` | The model is told to call two tools in the same turn. | Both tool calls arrive in one response, and the answer uses both results. |
| `thinking_default` | A reasoning model works a small sum and calls a tool, with the default configuration (`show_thinking: false`). The follow-up carries the assistant turn as the engine keeps it, plus the tool result. | The follow-up is accepted and the answer contains the tool result. |
| `thinking_visible` | The same with `show_thinking: true`, where the engine keeps the reasoning and sends it back as `reasoning_content`. | Reasoning comes back, the follow-up carrying it is accepted, and the answer contains the tool result. |
| `prompt_cache` | A long system prompt (about 8,000 tokens) and three tools are sent twice. | The repeat reports cached input tokens at or above the minimum ratio. The request is repeated up to three times, three seconds apart, because providers need a moment to make a new prefix available. |
| `agent_turn` | One agent turn with two tools: look up a code, submit it, report the receipt. | Both tools run, the second receives the code the first returned, and the final answer contains the receipt. |
| `agent_cache` | Later turns in the same session (turn 2, and turns 3 and 4 if needed). | The first request of a later turn reports cached input tokens at or above the minimum ratio (90%). This checks that the system prompt, the tool list and every message already sent are byte-identical from one turn to the next. The detail lists the ratio of each turn tried. |
| `auth_error` | A streaming and a non-streaming request with an invalid key. | Both fail as a provider error that is not retryable and carries HTTP 401 or 403, the engine's classification of a bad key. |
| `compaction` | A turn whose tool returns about 60,000 characters, a second turn, a forced compaction, then a third turn. | The long result is answered, the older history is summarized by the model, and the turn after compaction is answered. |

## Read the table

Each cell holds one of four values:

| Value | Meaning |
| --- | --- |
| `pass` | The case ran against the provider and its conditions held. |
| `fail` | The case ran and did not hold. The detail column says what was observed and, when the provider returned an error, quotes it with keys removed. |
| `unsupported` | The capability is not offered for this row, so nothing was sent. The detail column gives the reason. |
| `not run` | Nothing was sent: the row has no key (`not run (no key)` in the status column), or the case was left out with `--cases`. |

The JSON report (`--json`) carries the same data, with the cell values spelled `pass`, `fail`, `unsupported` and `not_run`.

The per-row tables add, for each case, the wall-clock latency of the whole case, the number of model requests, the input, output and cached tokens the provider reported for those requests, and, for the two cache cases, the hit ratio of the measured request.

Three points help when reading the numbers:

- Latency covers every request of the case and, for the cache cases, the three-second pause before the repeat.
- A `tool_call` or `parallel_tools` failure of the form "the model did not call the tool" is a model behaviour failure, not a wire-format one. Run the row again before treating it as a regression.
- `agent_cache` measures the first request of a new turn. In the 1.0.0 run it was about 65%: the per-turn context block (clock, matched skill instructions) moved from the previous user message to the latest one each turn, so the previous turn's messages were read uncached once. Since 1.1 the block is frozen into the message it was built for and replayed unchanged, so only the new tail of a turn (the previous answer, the new message and its block) misses the cache. A turn whose question ranks new skills pays for their instructions once; in the 1.1 DeepSeek run turn 2 measured 73–84% for that reason (every token sent before was a hit, up to the 64-token cache granularity) and turn 3, which repeats the question, 94–97%.

## Results for 1.0.0

These tables are the Markdown report of a run on 29 November 2026 against the `dev/v1.0.0` branch, whose crates still carried the version number 0.32.0.

Generated 2026-11-29T19:25:33Z by `microclaw canary providers` (MicroClaw 0.32.0). Prompt-cache cases pass at a hit ratio of at least 50%.

| Row | Model | Status | `completion` | `streaming` | `tool_call` | `parallel_tools` | `thinking_default` | `thinking_visible` | `prompt_cache` | `agent_turn` | `agent_cache` | `auth_error` | `compaction` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| DeepSeek (chat) (`deepseek-chat`) | `deepseek-chat` | ran | pass | pass | pass | pass | unsupported | unsupported | pass | pass | pass | pass | pass |
| DeepSeek (reasoning) (`deepseek-reasoner`) | `deepseek-reasoner` | ran | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| DeepSeek (preset default) (`deepseek-default`) | `deepseek-v4-pro` | ran | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass | pass |
| Kimi / Moonshot (`moonshot`) | `kimi-k3` | not run (no key) | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run |
| Qwen / DashScope (`qwen`) | `qwen3.8-max` | not run (no key) | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run |
| GLM / Zhipu (`glm`) | `glm-4.7` | not run (no key) | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run |
| MiniMax (`minimax`) | `MiniMax-M3` | not run (no key) | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run |
| Anthropic (reference) (`anthropic`) | `claude-fable-5` | not run (no key) | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run |
| OpenAI (reference) (`openai`) | `gpt-5.6-sol` | not run (no key) | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run | not run |

#### DeepSeek (chat) — `deepseek-chat` at `https://api.deepseek.com/v1`

| Case | Result | Latency | Requests | Input tokens | Output tokens | Cached tokens | Cache hit | Detail |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `completion` | pass | 611 ms | 1 | 43 | 2 | 0 | — | reply: PONG |
| `streaming` | pass | 2346 ms | 1 | 43 | 2 | 0 | — | 2 text deltas (4 chars); usage 43 in / 2 out |
| `tool_call` | pass | 2311 ms | 2 | 708 | 48 | 256 | — | lookup_code(\{"key":"alpha"\}) → tool result → answer contains MX-7431 |
| `parallel_tools` | pass | 1482 ms | 2 | 906 | 85 | 512 | — | 2 tool calls in one turn; answer uses both results |
| `thinking_default` | unsupported | 0 ms | 0 | 0 | 0 | 0 | — | deepseek-chat is the non-thinking model; see the reasoning rows |
| `thinking_visible` | unsupported | 0 ms | 0 | 0 | 0 | 0 | — | deepseek-chat is the non-thinking model; see the reasoning rows |
| `prompt_cache` | pass | 4328 ms | 2 | 16728 | 4 | 16384 | 98% | request 2: 8192 of 8364 input tokens from cache (hit ratio 0.98, minimum 0.50) |
| `agent_turn` | pass | 3273 ms | 3 | 16424 | 95 | 14080 | — | 3 iterations; matrix_lookup → matrix_submit; final answer contains the receipt |
| `agent_cache` | pass | 6645 ms | 4 | 21768 | 97 | 17536 | 65% | turn 2, first request: 3456 of 5344 input tokens from cache (hit ratio 0.65, minimum 0.50) |
| `auth_error` | pass | 606 ms | 2 | 0 | 0 | 0 | — | invalid key → provider error, HTTP 401 (non-streaming) / HTTP 401 (streaming), not retryable |
| `compaction` | pass | 5577 ms | 5 | 23038 | 319 | 15104 | — | long tool result answered; compaction summarized (6 → 4 messages, 669 → 436 tokens); next turn answered |

#### DeepSeek (reasoning) — `deepseek-reasoner` at `https://api.deepseek.com/v1`

| Case | Result | Latency | Requests | Input tokens | Output tokens | Cached tokens | Cache hit | Detail |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `completion` | pass | 593 ms | 1 | 68 | 18 | 0 | — | reply: PONG |
| `streaming` | pass | 740 ms | 1 | 68 | 14 | 0 | — | 2 text deltas (4 chars); usage 68 in / 14 out |
| `tool_call` | pass | 1650 ms | 2 | 766 | 57 | 384 | — | lookup_code(\{"key":"alpha"\}) → tool result → answer contains MX-7431 |
| `parallel_tools` | pass | 1437 ms | 2 | 957 | 84 | 640 | — | 2 tool calls in one turn; answer uses both results |
| `thinking_default` | pass | 1358 ms | 2 | 853 | 99 | 384 | — | record_answer(\{"value":514\}) → follow-up accepted → answer contains CF-5514 |
| `thinking_visible` | pass | 1548 ms | 2 | 831 | 123 | 384 | — | reasoning returned and sent back; record_answer(\{"value":514\}) → answer contains CF-5514 |
| `prompt_cache` | pass | 5082 ms | 2 | 16778 | 6 | 16384 | 98% | request 2: 8192 of 8389 input tokens from cache (hit ratio 0.98, minimum 0.50) |
| `agent_turn` | pass | 4349 ms | 3 | 16502 | 292 | 14080 | — | 3 iterations; matrix_lookup → matrix_submit; final answer contains the receipt |
| `agent_cache` | pass | 7827 ms | 4 | 21925 | 146 | 17536 | 64% | turn 2, first request: 3456 of 5409 input tokens from cache (hit ratio 0.64, minimum 0.50) |
| `auth_error` | pass | 586 ms | 2 | 0 | 0 | 0 | — | invalid key → provider error, HTTP 401 (non-streaming) / HTTP 401 (streaming), not retryable |
| `compaction` | pass | 9055 ms | 5 | 23102 | 830 | 15488 | — | long tool result answered; compaction summarized (6 → 4 messages, 669 → 405 tokens); next turn answered |

#### DeepSeek (preset default) — `deepseek-v4-pro` at `https://api.deepseek.com/v1`

| Case | Result | Latency | Requests | Input tokens | Output tokens | Cached tokens | Cache hit | Detail |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `completion` | pass | 1130 ms | 1 | 121 | 14 | 0 | — | reply: PONG |
| `streaming` | pass | 1071 ms | 1 | 121 | 11 | 0 | — | 2 text deltas (4 chars); usage 121 in / 11 out |
| `tool_call` | pass | 2545 ms | 2 | 907 | 97 | 768 | — | lookup_code(\{"key":"alpha"\}) → tool result → answer contains MX-7431 |
| `parallel_tools` | pass | 2672 ms | 2 | 1113 | 124 | 896 | — | 2 tool calls in one turn; answer uses both results |
| `thinking_default` | pass | 2784 ms | 2 | 1011 | 138 | 896 | — | record_answer(\{"value":514\}) → follow-up accepted → answer contains CF-5514 |
| `thinking_visible` | pass | 2907 ms | 2 | 1009 | 143 | 768 | — | reasoning returned and sent back; record_answer(\{"value":514\}) → answer contains CF-5514 |
| `prompt_cache` | pass | 5631 ms | 2 | 16904 | 26 | 16896 | 100% | request 2: 8448 of 8452 input tokens from cache (hit ratio 1.00, minimum 0.50) |
| `agent_turn` | pass | 4444 ms | 3 | 16792 | 151 | 14848 | — | 3 iterations; matrix_lookup → matrix_submit; final answer contains the receipt |
| `agent_cache` | pass | 8939 ms | 4 | 22260 | 171 | 18432 | 66% | turn 2, first request: 3584 of 5442 input tokens from cache (hit ratio 0.66, minimum 0.50) |
| `auth_error` | pass | 576 ms | 2 | 0 | 0 | 0 | — | invalid key → provider error, HTTP 401 (non-streaming) / HTTP 401 (streaming), not retryable |
| `compaction` | pass | 15312 ms | 5 | 23373 | 1174 | 16256 | — | long tool result answered; compaction summarized (6 → 4 messages, 669 → 322 tokens); next turn answered |

### What the run found

The first DeepSeek run failed `auth_error` on all three rows. An invalid key came back as `invalid_request_error authentication_error: Authentication Fails …` with no HTTP status, so the engine classified it as a retryable provider error with no status. The same was true of every error a provider described in a JSON error body, on both the OpenAI-compatible and the Anthropic protocol. The provider code now keeps the status (`HTTP 401: …`), and the tables above are from a run after that fix.

No other case failed. In particular, DeepSeek accepted the follow-up of a reasoning model's tool call both with `reasoning_content` sent back (`thinking_visible`) and without it (`thinking_default`).

## Add another provider's results

A maintainer who has a key for one of the `not run` rows does this:

1. Run that row locally: `MOONSHOT_API_KEY=... microclaw canary providers --only moonshot --markdown moonshot.md`.
2. If a cell fails, read the provider error in the detail column. Fix the defect in the provider code (`crates/microclaw/src/engine/llm/`) with a regression test. Do not change the harness to make the cell pass.
3. Add the key as a repository secret with the same name as the environment variable (`MOONSHOT_API_KEY`, `DASHSCOPE_API_KEY`, `ZHIPU_API_KEY`, `MINIMAX_API_KEY`, `ANTHROPIC_API_KEY`, `OPENAI_API_KEY`; `DEEPSEEK_API_KEY` for the DeepSeek rows).
4. Run the **Provider Matrix** workflow and replace the tables on this page with its Markdown report.

To add a provider that has no row yet, add a `RowSpec` to `row_specs()` in `src/provider_matrix.rs` and a line to the workflow's `env` block.

## In CI

The workflow `.github/workflows/provider-matrix.yml` runs when a `v*` tag is pushed and on manual dispatch (inputs `tag` and `rows`). Release tags are created by the Tag Release workflow, and a tag pushed by a workflow does not start other workflows, so for a release it is normally dispatched by hand with the tag. It reads the keys from repository secrets, runs the suite, and uploads `provider-matrix-<tag>.md` and `provider-matrix-<tag>.json` as workflow artifacts. For a release tag it also attaches both files to the GitHub release, next to the reliability scorecard.

A provider whose secret is missing produces `not run` cells and does not fail the job. A failing cell fails the job, after the reports have been uploaded.

The harness itself is covered by offline tests (`cargo test --lib provider_matrix`). They run the unmodified suite against a local server that speaks the OpenAI-compatible wire format and can imitate the failures the matrix exists to catch: a follow-up rejected for a missing `reasoning_content`, a provider that reports no cached tokens, and an invalid key answered with the wrong status. Each of those turns the corresponding cell to `fail`.
