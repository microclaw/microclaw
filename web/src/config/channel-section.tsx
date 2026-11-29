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
  const named = def.accounts === 'named'
  const addAccount = () => {
    const used = new Set(channel.accounts.map((a) => a.id.trim()))
    let n = channel.accounts.length + 1
    const stem = named ? 'bridge' : 'bot'
    while (used.has(`${stem}${n}`)) n += 1
    patch({ accounts: [...channel.accounts, { id: `${stem}${n}`, values: {}, original: {}, stored: {} }] })
  }
  // Removing a stored account deletes its key from the file on save.
  const removeAccount = (index: number) => {
    const account = channel.accounts[index]
    patch({
      accounts: channel.accounts.filter((_, i) => i !== index),
      removedAccounts: account.storedId ? [...channel.removedAccounts, account.storedId] : channel.removedAccounts,
    })
  }

  return (
    <Disclosure
      title={def.title}
      meta={
        <>
          {def.tier === 'experimental' ? <Badge tone="warn">experimental</Badge> : null}
          <StateBadge on={named ? channel.enabled && channel.accounts.length > 0 : channel.enabled} />
        </>
      }
      testId={`channel-${def.name}`}
    >
      {named ? null : (
        <Switch
          label="Enabled"
          help={`channels.${def.name}.enabled`}
          checked={channel.enabled}
          onChange={(enabled) => patch({ enabled, enabledTouched: true })}
        />
      )}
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
          {!named && channel.accounts.length > 1 ? (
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
                <span className="row">
                  {!named && account.id === channel.defaultAccount ? <Badge>default</Badge> : null}
                  {named || channel.accounts.length > 1 ? (
                    <Button small variant="ghost" onClick={() => removeAccount(index)} aria-label={`Remove account ${account.id || index + 1}`}>
                      Remove
                    </Button>
                  ) : null}
                </span>
              </div>
              {named ? (
                <p className="muted small" data-testid="webhook-inbound">
                  Inbound: <code>POST {`/api/v1/channels/${def.name}/${account.id.trim() || '<name>'}/messages`}</code>
                </p>
              ) : null}
              <div className="grid">
                <TextField
                  label={named ? 'account name' : 'account id'}
                  help={named
                    ? `Key under channels.${def.name}.accounts and part of the inbound URL. Letters, digits, - and _.`
                    : `Key under channels.${def.name}.accounts.`}
                  value={account.id}
                  onChange={(id) => {
                    // A lone bot account stays the default when it is renamed.
                    if (!named && channel.accounts.length === 1) patch({ defaultAccount: id.trim() || 'main', accounts: [{ ...account, id }] })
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
            <Button small onClick={addAccount}>{named && channel.accounts.length === 0 ? 'Add a webhook account' : 'Add account'}</Button>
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
