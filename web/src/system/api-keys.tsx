// Operator API keys: create, rotate, revoke. Changes apply immediately.
import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, errorText, isStatus, post } from '../api/client'
import { paths } from '../api/paths'
import type { ApiKeyIssued, ApiKeyRecord } from '../api/types'
import { copyText, formatTimestamp } from '../lib/format'
import { Badge, Button, Card, Disclosure, Notice, Switch, TextField } from '../ui'

const SCOPES = [
  { key: 'operator.read', help: 'Connect and read history.' },
  { key: 'operator.write', help: 'Send chats and start runs.' },
  { key: 'operator.admin', help: 'Change config and manage API keys.' },
  { key: 'operator.approvals', help: 'Approval queue operations.' },
] as const

export function ApiKeysCard() {
  const [keys, setKeys] = useState<ApiKeyRecord[]>([])
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [label, setLabel] = useState('mission-control')
  const [expiresDays, setExpiresDays] = useState('')
  const [scopes, setScopes] = useState<Record<string, boolean>>({ 'operator.read': true, 'operator.write': true })
  const [issued, setIssued] = useState<ApiKeyIssued | null>(null)

  const load = useCallback(async () => {
    try {
      const data = await api<{ keys?: ApiKeyRecord[] }>(paths.apiKeys())
      setKeys(Array.isArray(data.keys) ? data.keys : [])
    } catch (err) {
      setError(isStatus(err, 403) ? 'This session cannot manage API keys. Sign in with an operator session.' : errorText(err))
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const sorted = useMemo(
    () =>
      [...keys].sort((a, b) => {
        if (Boolean(a.revoked_at) !== Boolean(b.revoked_at)) return a.revoked_at ? 1 : -1
        return Date.parse(b.created_at || '') - Date.parse(a.created_at || '') || a.label.localeCompare(b.label)
      }),
    [keys],
  )

  const run = async (action: string, fn: () => Promise<string>) => {
    setBusy(action)
    setError('')
    setNotice('')
    try {
      setNotice(await fn())
      await load()
    } catch (err) {
      setError(errorText(err))
    } finally {
      setBusy('')
    }
  }

  const create = () => {
    const name = label.trim()
    const selected = SCOPES.map((s) => s.key).filter((key) => scopes[key])
    const days = expiresDays.trim() ? Number(expiresDays) : null
    if (!name) return setError('Label is required.')
    if (selected.length === 0) return setError('Select at least one scope.')
    if (days !== null && (!Number.isFinite(days) || days < 1)) return setError('Expiry days must be a positive number.')
    void run('create', async () => {
      const data = await post<ApiKeyIssued>(paths.apiKeys(), { label: name, scopes: selected, expires_days: days })
      if (!data.api_key) throw new Error('missing api_key in create response')
      setIssued({ ...data, scopes: data.scopes ?? selected })
      return `Created API key "${name}". Save the secret now; it is shown once.`
    })
  }

  const rotate = (item: ApiKeyRecord) => {
    if (!window.confirm(`Rotate API key "${item.label}" (${item.prefix})? The current key will be revoked.`)) return
    void run(`rotate:${item.id}`, async () => {
      const data = await post<ApiKeyIssued>(paths.apiKeyRotate(item.id), { label: item.label, scopes: item.scopes ?? [] })
      if (!data.api_key) throw new Error('missing api_key in rotate response')
      setIssued({ ...data, scopes: data.scopes ?? item.scopes ?? [] })
      return `Rotated API key "${item.label}". Save the new secret now; the old one is revoked.`
    })
  }

  const revoke = (item: ApiKeyRecord) => {
    if (!window.confirm(`Revoke API key "${item.label}" (${item.prefix})?`)) return
    void run(`revoke:${item.id}`, async () => {
      await api(paths.apiKey(item.id), { method: 'DELETE' })
      return `Revoked API key "${item.label}".`
    })
  }

  return (
    <Card
      title="API keys"
      description="For WebSocket clients, scripts and automation. Browser sessions already have operator rights."
      testId="api-keys"
    >
      {error ? <Notice tone="danger">{error}</Notice> : null}
      {notice ? <Notice tone="ok">{notice}</Notice> : null}
      {issued?.api_key ? (
        <div className="subcard" data-testid="issued-key">
          <div className="row between">
            <strong>New secret</strong>
            <Button small onClick={() => void copyText(issued.api_key || '').then((ok) => setNotice(ok ? 'Copied API key.' : 'Copy failed.'))}>
              Copy
            </Button>
          </div>
          <input className="input mono" readOnly value={issued.api_key} aria-label="New API key" onFocus={(e) => e.target.select()} />
          <div className="row wrap">
            {(issued.scopes ?? []).map((scope) => (
              <Badge key={scope}>{scope}</Badge>
            ))}
            <Badge>expires {formatTimestamp(issued.expires_at, 'never')}</Badge>
          </div>
        </div>
      ) : null}

      <ul className="list">
        {sorted.length === 0 ? <li className="muted">No API keys yet.</li> : null}
        {sorted.map((item) => {
          const revoked = Boolean(item.revoked_at)
          const itemBusy = busy === `rotate:${item.id}` || busy === `revoke:${item.id}`
          return (
            <li key={item.id} className="item">
              <div className="row wrap">
                <strong>{item.label}</strong>
                <Badge tone={revoked ? 'neutral' : 'ok'}>{revoked ? 'revoked' : 'active'}</Badge>
                <code>{item.prefix}</code>
              </div>
              <div className="row wrap">
                {(item.scopes ?? []).map((scope) => (
                  <Badge key={scope}>{scope}</Badge>
                ))}
              </div>
              <p className="muted small">
                created {formatTimestamp(item.created_at)} · last used {formatTimestamp(item.last_used_at, 'never')} · expires{' '}
                {formatTimestamp(item.expires_at, 'never')}
                {revoked ? ` · revoked ${formatTimestamp(item.revoked_at)}` : ''}
              </p>
              {revoked ? null : (
                <div className="row">
                  <Button small disabled={itemBusy} onClick={() => rotate(item)}>Rotate</Button>
                  <Button small variant="danger" disabled={itemBusy} onClick={() => revoke(item)}>Revoke</Button>
                </div>
              )}
            </li>
          )
        })}
      </ul>

      <Disclosure title="Create API key" testId="create-api-key">
        <div className="grid">
          <TextField label="Label" help="Who uses this key." value={label} onChange={setLabel} />
          <TextField label="Expiry (days)" help="Blank for no expiry." inputMode="numeric" placeholder="90" value={expiresDays} onChange={setExpiresDays} />
        </div>
        {SCOPES.map((scope) => (
          <Switch
            key={scope.key}
            label={scope.key}
            help={scope.help}
            checked={Boolean(scopes[scope.key])}
            onChange={(checked) => setScopes((prev) => ({ ...prev, [scope.key]: checked }))}
          />
        ))}
        <Button variant="primary" disabled={busy === 'create'} onClick={create}>
          {busy === 'create' ? 'Creating…' : 'Create API key'}
        </Button>
      </Disclosure>
    </Card>
  )
}
