// Read-only listing of the settings that are edited in the config file
// rather than in the console. Skills are the exception: they have no
// config-file switch, so their on/off toggle stays here.
import type { ConfigPayload, SkillItem } from '../api/types'
import { asObject } from '../lib/format'
import { Badge, Card, Disclosure, KeyValues, Notice, Switch } from '../ui'

const GROUPS: { title: string; keys: string[] }[] = [
  {
    title: 'Runtime',
    keys: [
      'bot_username', 'data_dir', 'working_dir', 'working_dir_isolation', 'souls_dir', 'max_tokens',
      'max_tool_iterations', 'max_document_size_mb', 'max_session_messages', 'max_history_messages',
      'high_risk_tool_user_confirmation_required', 'approval_channels', 'control_chat_ids',
    ],
  },
  {
    title: 'Memory',
    keys: ['memory_token_budget', 'reflector_enabled', 'reflector_interval_mins', 'auto_compact', 'compact_keep_recent'],
  },
  {
    title: 'Web limits',
    keys: [
      'web_max_inflight_per_session', 'web_max_requests_per_window', 'web_rate_window_seconds',
      'web_run_history_limit', 'web_session_idle_ttl_seconds',
    ],
  },
]

const NESTED = ['sandbox', 'tool_policy', 'egress_policy', 'token_budget', 'heartbeat', 'alerts', 'a2a']

function show(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—'
  if (Array.isArray(value)) return value.length > 0 ? value.join(', ') : '—'
  if (typeof value === 'object') return JSON.stringify(value)
  return String(value)
}

function rowsFor(source: Record<string, unknown>, keys: string[]): [string, string][] {
  return keys.filter((key) => key in source).map((key) => [key, show(source[key])])
}

export function ReadonlySettings({ config, path, skills, skillError, onToggleSkill }: {
  config: ConfigPayload | null
  path: string
  skills: SkillItem[]
  skillError: string
  onToggleSkill: (name: string, enabled: boolean) => void
}) {
  return (
    <Card
      title="Other settings"
      description={
        <>
          Read-only. Edit <code>{path || 'microclaw.config.yaml'}</code> and restart to change them.
        </>
      }
      testId="readonly-settings"
    >
      {!config ? <p className="muted small">Loading…</p> : null}
      {config
        ? GROUPS.map((group) => (
            <Disclosure key={group.title} title={group.title}>
              <KeyValues rows={rowsFor(config, group.keys)} />
            </Disclosure>
          ))
        : null}
      {config
        ? NESTED.filter((key) => key in config).map((key) => {
            const section = asObject(config[key])
            return (
              <Disclosure key={key} title={key} meta={'enabled' in section ? <Badge>{section.enabled ? 'on' : 'off'}</Badge> : 'mode' in section ? <Badge>{String(section.mode)}</Badge> : null}>
                <KeyValues rows={rowsFor(section, Object.keys(section))} />
              </Disclosure>
            )
          })
        : null}
      <Disclosure title="Skills" meta={<Badge>{skills.filter((s) => s.enabled !== false).length}/{skills.length}</Badge>} testId="skills">
        <p className="muted small">Skills have no config-file switch, so they are toggled here. Changes apply to new turns.</p>
        {skillError ? <Notice tone="danger">{skillError}</Notice> : null}
        {skills.map((skill) => (
          <Switch
            key={skill.name}
            label={<code>{skill.name}</code>}
            checked={skill.enabled !== false}
            onChange={(enabled) => onToggleSkill(skill.name, enabled)}
          />
        ))}
      </Disclosure>
    </Card>
  )
}
