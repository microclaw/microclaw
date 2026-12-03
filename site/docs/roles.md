---
id: roles
title: Roles
sidebar_position: 9
---

A role packs a persona, the skills it reaches for, its proactive and dreaming
defaults, and what it pays attention to remembering. Each chat can use a
different role; switch with `/role`.

## Using a role

| Command | What it does |
|---|---|
| `/role` | The role used in this chat |
| `/role list` | All roles, the current one marked |
| `/role use <name>` | Switch this chat to a role (by name, or by its title, e.g. `生活助理`) |
| `/role off` | Back to the default persona (SOUL.md) |

`/role use` also applies the role's `proactive` and `dreaming` switches to
this chat (the same switches as `/proactive on|off` and `/dream on|off`) and
says which it changed. `/role off` leaves those switches as they are.

The choice is stored in `<data_dir>/runtime/groups/<chat_id>/ROLE`, next to
the per-chat `SOUL.md` override. A role wins over every SOUL.md while it is
selected.

## Built-in roles

| Name | Title | For | Proactive | Dreaming |
|---|---|---|---|---|
| `life` | 生活助理 / Life assistant | notes, reminders (`schedule_task`), next-day follow-up through the agenda | on | on |
| `study` | 学习伙伴 / Study buddy | review plans with reminders, one-question quizzes, spaced re-tests | on | on |
| `writing` | 写作伙伴 / Writing partner | brainstorming and edits that keep the author's voice | off | on |

Their files are in the repository under `crates/microclaw/roles/built-in/`.

## Your own roles

Put a role in `<data_dir>/roles/<name>/ROLE.md` (default
`~/.microclaw/roles/<name>/ROLE.md`). A directory with the name of a
built-in role replaces it.

```markdown
---
title: 健身教练
title_en: Fitness coach
description: Plans workouts and checks in after them.
proactive: on
dreaming: on
memory_focus: Training goals, injuries, weekly schedule, recent workouts and how they went.
skills: [weekly-plan]
---
You are a friendly, careful fitness coach. Ask about injuries before
suggesting anything new. Keep replies short.
```

Frontmatter keys (all optional):

| Key | Meaning |
|---|---|
| `title` | Name shown in `/role list` (default: the directory name) |
| `title_en` | Second title, also accepted by `/role use` |
| `description` | One line, shown in `/role list` and the system prompt |
| `proactive` | `on` / `off`: set this chat's proactive switch on `/role use` |
| `dreaming` | `on` / `off`: set this chat's dreaming switch on `/role use` |
| `memory_focus` | What to pay attention to and remember; added to the system prompt |
| `skills` | Skill names the role reaches for first; listed in the system prompt |

An unknown key is an error, and so is a role with no text after the
frontmatter; a broken role is skipped with a warning in the log. The body
replaces the soul for chats using the role. The `# Role` section (title,
description, memory focus, skills) is stable per role, so it stays in the
cached prompt prefix.

## Calendars, notes and other daily tools

Roles do not bundle integrations. Connect calendars, notes or to-do apps
through MCP servers in `<data_dir>/mcp.json` (or a file in `mcp.d/`); their
tools are then available to every role:

```json
{
  "mcpServers": {
    "calendar": {
      "transport": "streamable_http",
      "endpoint": "http://127.0.0.1:8091/mcp",
      "headers": { "Authorization": "Bearer REPLACE_ME" }
    }
  }
}
```

See [MCP integration](./architecture-mcp.md) for the file format.
