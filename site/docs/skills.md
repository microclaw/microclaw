---
id: skills
title: Skills
sidebar_position: 7
---

MicroClaw auto-discovers local skills from `<skills_dir>/*/SKILL.md`.

Path rules:
- If `skills_dir` is explicitly configured, that path is used.
- If `skills_dir` is not configured, skills default to `<data_dir>/skills` (with `data_dir` defaulting to `~/.microclaw`).

Use `/skills` in chat to list all available skills.  
When a request matches a skill, the model can call `activate_skill` to load and follow that skill's full workflow.

## Current bundled skills

MicroClaw ships **45 factory-ready built-in skills** so a fresh install is already a one-stop assistant — compute, coding, research, planning, writing, diagrams, and document handling — with nothing to wire up.

Built-in skills live under `crates/microclaw/skills/built-in/<name>/SKILL.md`, are embedded into the binary at compile time via `include_dir!`, and are auto-installed at runtime by compatibility (incompatible ones — e.g. the Apple skills on Linux — are silently skipped).

| Category | Skills |
|---|---|
| Documents | `pdf` · `docx` · `pptx` · `xlsx` |
| Apple (macOS-only) | `apple-notes` · `apple-reminders` · `apple-calendar` |
| Tools / platform | `weather` · `github` |
| Retrieval / tracing | `propagation-trace` |
| Meta | `skill-creator` · `find-skills` |
| Compute & data | `calculator` · `unit-converter` · `datetime` · `csv-tools` · `json-tools` · `sql` · `data-analysis` |
| Coding | `code-review` · `regex` · `debugging` · `shell-scripting` · `api-design` · `testing` · `git` |
| Research | `research` · `deep-research-workflow` · `wikipedia` · `define` |
| Planning | `planning` · `brainstorming` · `decision-matrix` · `meeting-notes` · `goal-setting` |
| Creative & diagrams | `mermaid` · `color-tools` · `algorithmic-art` · `qrcode` |
| Writing & productivity | `writing-editor` · `summarize` · `email-drafting` · `translate` |
| Long-form output | `write-book` (multi-chapter PDF) · `podcast` (audio episode) |

Built-ins are installed (and updated) by `microclaw start`, `microclaw run` and `microclaw skill available`. MicroClaw records the hash of every built-in file it writes in `<skills dir>/.builtin-manifest.json`. When a newer release ships a changed built-in file, the installed copy is replaced only if it still matches the recorded hash; a file you edited is kept (logged once) and a deleted file is restored. Files installed before 1.1.1 have no recorded hash: one that is byte-identical to a released built-in version is updated, any other is kept as edited (delete it to get the current version). Skills that are no longer built in are never removed.

Skills that need an external command (`git` / `jq` / `curl` / `qrencode` / `sqlite3`) carry fallback logic in their body, so they degrade gracefully rather than failing when the command is missing. Adding a new built-in skill is a "drop a folder in `crates/microclaw/skills/built-in/`" operation — auto-discovered, auto-embedded, auto-installed, no Rust changes.

## Selected skills in detail

### `apple-notes`

- Purpose: manage Apple Notes on macOS
- Typical tasks: create/search/edit/move/delete/export notes
- Dependency: `memo`

Install:

```bash
brew tap antoniorodr/memo
brew install antoniorodr/memo/memo
```

Examples:

```bash
memo notes
memo notes -s "weekly plan"
memo notes -a "Project Ideas"
memo notes -e
```

### `apple-reminders`

- Purpose: manage Apple Reminders on macOS
- Typical tasks: list/add/edit/complete/delete reminders and manage lists
- Dependency: `remindctl`

Install:

```bash
brew install steipete/tap/remindctl
```

Examples:

```bash
remindctl today
remindctl add "Buy milk"
remindctl complete 1
remindctl list
```

### `apple-calendar`

- Purpose: read and create Apple Calendar events on macOS
- Typical tasks: query upcoming events and create events
- Dependencies: `icalBuddy` (query), `osascript` (built-in on macOS)

Install:

```bash
brew install ical-buddy
```

Examples:

```bash
icalBuddy eventsToday
icalBuddy eventsFrom:today to:7 days from now
osascript -e 'tell application "Calendar" to tell calendar "Work" to make new event with properties {summary:"Team Sync", start date:date "Monday, February 10, 2026 10:00:00", end date:date "Monday, February 10, 2026 10:30:00"}'
```

### `weather`

- Purpose: quick weather lookup without API keys
- Typical tasks: current weather and short forecast by city
- Dependency: `curl`

Examples:

```bash
curl -s "wttr.in/San+Francisco?format=3"
curl -s "wttr.in/San+Francisco?format=%l:+%c+%t+%h+%w"
curl -s "wttr.in/San+Francisco?m"
```

### `find-skills`

- Purpose: discover reusable skills from [vercel-labs/skills](https://github.com/vercel-labs/skills) and map them into MicroClaw-compatible workflows
- Typical tasks: search by keyword, compare candidates, recommend best-fit + fallback, propose adaptation steps
- Dependency: `curl`

Examples:

```bash
curl -sL "https://raw.githubusercontent.com/vercel-labs/skills/main/README.md"
curl -s "https://api.github.com/search/code?q=repo:vercel-labs/skills+playwright"
```

## Sync skills from GitHub

Use the `sync_skills` tool to import a skill from a GitHub repository and normalize metadata (`source`, `version`, `updated_at`, `platforms`, `deps`).

Example tool input:

```json
{
  "skill_name": "find-skills",
  "source_repo": "vercel-labs/skills",
  "git_ref": "main",
  "target_name": "find-skills"
}
```

For skills from the ClawHub registry, use `clawhub_install` or `microclaw skill install` instead (see [ClawHub](./clawhub.md)).

## Write a skill to the Agent Skills spec

MicroClaw reads `SKILL.md` files in the [Agent Skills](https://agentskills.io/specification) format, so a skill written for another client works here and the other way round. `microclaw skill validate` (1.3) checks a skill, or a directory of skills, against the spec. It needs no config file and exits non-zero when it finds an error:

```bash
microclaw skill validate ./my-skill
microclaw skill validate ~/.microclaw/skills --json
```

| Field | Rule checked |
|---|---|
| `name` | required; 1-64 lowercase letters, digits and hyphens; no hyphen at either end or twice in a row; same as the directory name |
| `description` | required; 1-1024 characters; say what the skill does and when to use it |
| `compatibility` | optional; at most 500 characters |
| `metadata` | optional; a map (string values are expected) |
| `license`, `allowed-tools` | optional; `allowed-tools` is one space-separated string |

Warnings, which do not fail the check:
- A frontmatter key that is neither in the spec nor one of MicroClaw's own (`platforms`, `deps`, `source`, `version`, `updated_at`, `env_file`). Put custom fields under `metadata`.
- A body over 500 lines or about 5,000 tokens. Move the detail to `references/`.

All 45 bundled skills pass. Loading stays lenient: a skill with a spec error still loads if MicroClaw can parse it.

`allowed-tools` is shown with the skill but grants nothing. In MicroClaw, a skill never pre-approves a tool. Every call still goes through the tool policy, the approval policy and, in the SDK, the tool gate. A skill from someone else cannot widen what the agent may do.

## Notes

- Apple-related skills are macOS-only.
- First use may require granting Terminal automation/privacy permissions in macOS System Settings.
- You can add your own skills by creating a new subdirectory under the skills directory (default `~/.microclaw/skills/`) with a `SKILL.md` file.
- Skills are read from disk on every turn, so a new or edited `SKILL.md` applies from the next message; `/reload-skills` only re-runs the ClawHub integrity check.
- A `SKILL.md` that cannot be parsed (no `---` frontmatter, invalid YAML, no `name:`) is skipped with a warning in the log and listed with the reason under "Skills that failed to load" in `/skills` and as unavailable in `microclaw skill available --all`.
- The system prompt lists up to 64 skills, sorted by name. Above 20 skills each description is clipped to 80 characters; above 64 the list ends with a "+N more" line and the agent can still load any skill by name with `activate_skill`.
