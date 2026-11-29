// Renders one schema-defined config field.
import { Button, Field, SelectField, Switch, TextField } from '../ui'
import { CLEAR_SECRET, type ProfileDraft } from './model'
import type { FieldDef } from './schema'

const BOOL_OPTIONS = [
  { value: '', label: 'default' },
  { value: 'true', label: 'true' },
  { value: 'false', label: 'false' },
]

export type FieldContext = {
  profiles: ProfileDraft[]
  soulFiles: string[]
}

function profileOptions(profiles: ProfileDraft[], current: string) {
  const options = [{ value: '', label: 'main (global model)' }]
  const seen = new Set([''])
  for (const profile of profiles) {
    const id = profile.id.trim()
    if (!id || seen.has(id)) continue
    seen.add(id)
    options.push({ value: id, label: `${id} · ${profile.provider || 'custom'} / ${profile.default_model || '(no model)'}` })
  }
  if (current && !seen.has(current)) options.push({ value: current, label: `${current} (not defined)` })
  return options
}

function SoulField({ def, value, onChange, soulFiles }: {
  def: FieldDef
  value: string
  onChange: (value: string) => void
  soulFiles: string[]
}) {
  const fileName = value.replace(/\\/g, '/').split('/').pop() || ''
  const known = value !== '' && soulFiles.includes(fileName)
  return (
    <Field label={def.key} help={def.help}>
      {(id) => (
        <>
          {soulFiles.length > 0 ? (
            <select
              className="input"
              aria-label={`${def.key} file`}
              value={value === '' ? '' : known ? fileName : '__custom__'}
              onChange={(e) => onChange(e.target.value === '__custom__' ? value || 'my-bot.md' : e.target.value)}
            >
              <option value="">(none)</option>
              {soulFiles.map((name) => (
                <option key={name} value={name}>{name}</option>
              ))}
              <option value="__custom__">Custom path…</option>
            </select>
          ) : null}
          {soulFiles.length === 0 || (value !== '' && !known) ? (
            <input
              id={id}
              className="input"
              value={value}
              placeholder="my-bot.md or /abs/path/my-bot.md"
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => onChange(e.target.value)}
            />
          ) : null}
        </>
      )}
    </Field>
  )
}

export function ConfigField({ def, value, stored, onChange, context }: {
  def: FieldDef
  value: string
  stored?: boolean
  onChange: (value: string) => void
  context: FieldContext
}) {
  switch (def.kind) {
    case 'bool':
      return <SelectField label={def.key} help={def.help} value={value} options={BOOL_OPTIONS} onChange={onChange} />
    case 'profile':
      return (
        <SelectField
          label={def.key}
          help={def.help}
          value={value}
          options={profileOptions(context.profiles, value)}
          onChange={onChange}
        />
      )
    case 'soul':
      return <SoulField def={def} value={value} onChange={onChange} soulFiles={context.soulFiles} />
    case 'switch':
      return <Switch label={def.key} help={def.help} checked={value === 'true'} onChange={(on) => onChange(on ? 'true' : '')} />
    case 'secret':
      if (value === CLEAR_SECRET) {
        return (
          <Field label={def.key} help="The stored value is removed when you save.">
            {() => <Button small onClick={() => onChange('')}>Keep the stored {def.key}</Button>}
          </Field>
        )
      }
      return (
        <Field
          label={def.key}
          help={`${def.help || ''} ${stored ? 'A value is stored; leave blank to keep it.' : ''}`.trim()}
        >
          {(id) => (
            <>
              <input
                id={id}
                className="input"
                type="password"
                autoComplete="new-password"
                autoCapitalize="off"
                spellCheck={false}
                value={value}
                placeholder={stored ? '•••••••• (stored)' : def.placeholder}
                onChange={(e) => onChange(e.target.value)}
              />
              {stored && !def.required && !value ? (
                <button type="button" className="link small" onClick={() => onChange(CLEAR_SECRET)}>
                  Remove the stored {def.key}
                </button>
              ) : null}
            </>
          )}
        </Field>
      )
    default:
      return (
        <TextField
          label={def.key}
          help={def.help}
          value={value}
          placeholder={def.placeholder}
          inputMode={def.kind === 'number' ? 'numeric' : undefined}
          onChange={onChange}
        />
      )
  }
}
