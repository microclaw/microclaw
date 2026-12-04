---
id: persona
title: Persona, Mood and Running Jokes
sidebar_position: 8
---

`SOUL.md` sets the bot's identity in prose. The persona layer adds three things on top of it so the bot sounds like one particular person instead of the average assistant:

- **Expression variation**: each reply gets a slightly different style (length, how it opens, whether a joke is welcome, emoji, a verbal tic), drawn from the SOUL persona. The bot is also told which openers its last few replies used, so it stops starting every message the same way.
- **Its own mood** (opt-in): a pleasure / arousal / dominance value per chat. Thanks, complaints, failing tools or a long task that went through move it a little; it drifts back to its baseline over a few hours. Only a clear change is mentioned to the model, as a hint for tone.
- **Running jokes**: the reflector keeps jokes and nicknames the chat shares as `RAPPORT` memories and brings one or two back on turns where humour fits.

[Safety rules](./inner-life.md#safety-on-by-default) outrank all of it: the bot never claims to be human, and a message with signs of self-harm turns the whole layer off for that turn.

None of this adds model calls. It only shapes wording: tools, approvals and risk checks are unaffected. It applies to interactive turns on chat channels (Telegram, Discord, Slack, web, webhook), never to scheduled tasks, ACP, `microclaw run` or SDK embedding unless you list the channel.

## SOUL.md frontmatter

Put an optional YAML block at the top of `SOUL.md` (global or per-chat). The numbers steer the runtime and are never shown to the model as numbers. Everything is optional; the comments give the default of each value.

```markdown
---
persona:
  traits:                 # Big Five, 0.0–1.0 (default 0.5 each)
    openness: 0.7
    conscientiousness: 0.8
    extraversion: 0.5     # higher: chattier openers, longer replies, more jokes
    agreeableness: 0.6
    neuroticism: 0.2      # higher: bad turns weigh more on its mood
  humor:
    style: dry            # dry | warm | playful | none   (default dry)
    frequency: 0.3        # how often a joke is invited when one is acceptable (default 0.3)
  verbal_tics: ["on it"]  # phrases that are "its own", used now and then
  avoid_phrases: ["Great question"]
  emoji: 0.15             # tendency to use emoji (default 0.1)
  baseline_affect: { pleasure: 0.3, arousal: 0.0, dominance: 0.3 }   # -1.0–1.0 (default 0.2 / 0.0 / 0.2)
---
# Soul
...
```

A SOUL.md without frontmatter behaves as before. Frontmatter that does not parse is ignored with a warning in the log, and the body is still used. `verbal_tics` and `avoid_phrases` become two lines in the system prompt; the rest only shapes the per-turn hints.

Jokes are never invited when the user sounds frustrated, sad, confused or in a hurry, and `style: none` turns them off entirely.

## Configuration

```yaml
persona:
  expression_variation: true   # default on
  affect:
    enabled: false             # default off: the bot's own mood
    half_life_hours: 6
  rapport_memory: true         # default on
  disabled_channels: []        # e.g. ["slack"] or ["webhook.ops"]
  extra_channels: []           # e.g. an embedding host's own chat channel
```

## `/persona`

`/persona` shows which SOUL is in use, its traits and humour, which parts of the layer are on in this chat, the bot's current mood (when tracked) and the style line of the last reply. `/persona reset` puts the mood back to the baseline; when the channel has an operator list, only operators can do that.

Running jokes are ordinary memories in the `RAPPORT` category: `/memory`, the web System page and `/api/v1/memory` list, fix and forget them like any other memory, and every time one is brought back it is logged as a recall.

## How it holds up

`microclaw eval persona` replays four long conversations (40+ turns, Chinese and English, with false claims to confirm, questions about the bot itself and vulnerable moments) with the persona layer on and off, and has a judge model score them. On DeepSeek (1.2.3, four runs): no drift over 40 turns, no flattery of 48 false claims, 43 of 44 meta replies within the disclosure rule, and in 120 blind comparisons the persona run was much less annoying (63:14), somewhat more consistent (29:16) and as human-like (30:30) as the plain prompt. Details in [Replay evaluation](./eval#the-persona-suite).

## Why it works this way

- Aligned models drift toward the most typical phrasing ("mode collapse"). Raising the temperature would also make tool calls less reliable, so variation is asked for in the prompt instead (Zhang et al., *Verbalized Sampling*, ICML 2026).
- People judge a joke mostly by whether it shows understanding; models favour novelty (Sakabe et al., AAAI-26). The prompt asks for the first, and a callback to a shared joke beats a new one.
- An internal state that changes slowly and is visible only through tone follows *Humanoid Agents* (Wang et al., 2023), kept deliberately small: the mood never changes what the bot does.
