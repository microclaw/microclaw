---
id: architecture-skills
title: Architecture - Skills System
sidebar_position: 11
---

Skills provide workflow intelligence without hardcoding every domain behavior into the core engine.

## Skill contract

A skill is a directory with a `SKILL.md` file: YAML frontmatter plus instructions.

Frontmatter fields (`SkillFrontmatter` in `crates/microclaw/src/engine/skills.rs`):

- `name`
- `description`
- `platforms` (optional, filtered against the current OS)
- `deps` (optional, commands that must be on `PATH`)
- `compatibility` (optional: `{ os, deps }`, or the Agent Skills free-text form)
- `source` / `version` / `updated_at` (provenance)
- `env_file`, `license`, `allowed-tools` (optional; `allowed-tools` never pre-approves a tool)

`microclaw skill validate <dir>` checks a skill directory against the Agent
Skills spec. Loading at runtime is lenient.

## Runtime behavior

```mermaid
flowchart TB
  builtin["Built-in skills<br/>embedded in the binary from<br/>crates/microclaw/skills/built-in"]
  dir["Skills directory<br/>DATA_DIR/skills, or skills_dir / MICROCLAW_SKILLS_DIR"]
  catalog["Skill catalog in the system prompt<br/>name + description"]
  full["Full SKILL.md instructions<br/>returned as the tool result"]
  builtin -- "copied at startup; files you edited are kept" --> dir
  dir -- "discover: parse SKILL.md, filter by platform and deps" --> catalog
  catalog -- "the model calls activate_skill when a skill fits" --> full
```

- The skill catalog is surfaced in the system prompt.
- The agent calls `activate_skill` only when needed.
- Platform and dependency filters hide incompatible skills from the catalog; activating one returns the reason.

## Where skills come from

- Built-in: embedded in the binary and written to the skills directory at startup.
- Local: any skill folder you add to the skills directory (`source` defaults to `local`).
- Remote: fetched by the `sync_skills` tool and stored locally with `source: remote:<repo>`.
- Agent-created: written by the `skill_manage` tool with `source: agent-created`.

## Why this boundary matters

Core framework should provide:

- discovery
- metadata parsing/validation
- activation APIs
- compatibility filtering

Core framework should not embed domain-specific business workflows.
Those belong in skills.
