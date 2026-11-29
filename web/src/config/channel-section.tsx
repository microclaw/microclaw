// One channel of the Channels & Model page, rendered from its schema entry.
import { Badge, Button, Disclosure, SelectField, Switch, TextField } from '../ui'
import { ConfigField, type FieldContext } from './fields'
import type { AccountDraft, ChannelDraft, ConfigDraft, WebDraft } from './model'
import { MAX_ACCOUNTS, type ChannelDef } from './schema'

type Update = (fn: (draft: ConfigDraft) => ConfigDraft) => void

function Steps({ steps, hint }: { steps: string[]; hint?: string }) {
  return (
    <details className="steps">
      <summary>Setup steps</summary>
      <ol>
        {steps.map((step) => (
          <li key={step}>{step}</li>
        ))}
      </ol>
      {hint ? <p className="muted small">{hint}</p> : null}
    </details>
  )
}

const StateBadge = ({ on }: { on: boolean }) => <Badge tone={on ? 'ok' : 'neutral'}>{on ? 'on' : 'off'}</Badge>

export function ChannelSection({ def, channel, update, context }: {
  def: ChannelDef
  channel: ChannelDraft
  update: Update
  context: FieldContext
}) {
  const patch = (changes: Partial<ChannelDraft>) =>
    update((d) => ({ ...d, channels: { ...d.channels, [def.name]: { ...d.channels[def.name], ...changes, dirty: true } } }))
  const patchAccount = (index: number, changes: Partial<AccountDraft>) =>
    patch({ accounts: channel.accounts.map((a, i) => (i === index ? { ...a, ...changes } : a)) })
  const addAccount = () =>
    patch({
      accounts: [
        ...channel.accounts,
        { id: `bot${channel.accounts.length + 1}`, values: {}, stored: {} },
      ],
    })

  return (
    <Disclosure title={def.title} meta={<StateBadge on={channel.enabled} />} testId={`channel-${def.name}`}>
      <Switch
        label="Enabled"
        help={`channels.${def.name}.enabled`}
        checked={channel.enabled}
        onChange={(enabled) => patch({ enabled, enabledTouched: true })}
      />
      <Steps steps={def.steps} hint={def.hint} />

      {def.fields.length > 0 ? (
        <div className="grid">
          {def.fields.map((field) => (
            <ConfigField
              key={field.key}
              def={field}
              value={channel.values[field.key] || ''}
              stored={channel.stored[field.key]}
              context={context}
              onChange={(value) => patch({ values: { ...channel.values, [field.key]: value } })}
            />
          ))}
        </div>
      ) : null}

      {def.accountFields ? (
        <>
          {channel.accounts.length > 1 ? (
            <SelectField
              label="default_account"
              help="Account used when a message does not name one."
              value={channel.defaultAccount}
              options={Array.from(new Set([channel.defaultAccount, ...channel.accounts.map((a) => a.id.trim() || 'main')])).map((id) => ({ value: id, label: id }))}
              onChange={(defaultAccount) => patch({ defaultAccount })}
            />
          ) : null}
          {channel.accounts.map((account, index) => (
            <div className="subcard" key={index} data-testid={`account-${def.name}-${index}`}>
              <div className="row between">
                <strong>Account {index + 1}</strong>
                {account.id === channel.defaultAccount ? <Badge>default</Badge> : null}
              </div>
              <div className="grid">
                <TextField
                  label="account id"
                  help={`Key under channels.${def.name}.accounts.`}
                  value={account.id}
                  onChange={(id) => {
                    // A lone account stays the default when it is renamed.
                    if (channel.accounts.length === 1) patch({ defaultAccount: id.trim() || 'main', accounts: [{ ...account, id }] })
                    else patchAccount(index, { id })
                  }}
                />
                {def.accountFields!.map((field) => (
                  <ConfigField
                    key={field.key}
                    def={field}
                    value={account.values[field.key] || ''}
                    stored={account.stored[field.key]}
                    context={context}
                    onChange={(value) => patchAccount(index, { values: { ...account.values, [field.key]: value } })}
                  />
                ))}
              </div>
            </div>
          ))}
          {channel.accounts.length < MAX_ACCOUNTS ? (
            <Button small onClick={addAccount}>Add account</Button>
          ) : null}
        </>
      ) : null}
    </Disclosure>
  )
}

export function WebSection({ web, update }: { web: WebDraft; update: Update }) {
  const patch = (changes: Partial<WebDraft>) => update((d) => ({ ...d, web: { ...d.web, ...changes, dirty: true } }))
  return (
    <Disclosure title="Web" meta={<StateBadge on={web.enabled} />} testId="channel-web">
      <Switch
        label="Enabled"
        help="web_enabled. Turning this off disables this console after the next restart."
        checked={web.enabled}
        onChange={(enabled) => patch({ enabled })}
      />
      <div className="grid">
        <TextField
          label="web_host"
          help="127.0.0.1 keeps the console local. Use 0.0.0.0 only when you mean to expose it."
          value={web.host}
          onChange={(host) => patch({ host })}
        />
        <TextField label="web_port" help="HTTP port for the console and API." inputMode="numeric" value={web.port} onChange={(port) => patch({ port })} />
        <TextField label="web_bot_username" help="Bot username override for the Web channel." value={web.bot_username} onChange={(bot_username) => patch({ bot_username })} />
      </div>
    </Disclosure>
  )
}
