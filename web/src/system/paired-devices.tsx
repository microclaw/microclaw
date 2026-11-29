// Paired devices: mint single-use pairing codes and revoke device tokens.
import { useCallback, useEffect, useMemo, useState } from 'react'
import { api, errorText, isStatus, post } from '../api/client'
import { paths } from '../api/paths'
import type { PairedDevice } from '../api/types'
import { copyText, formatTimestamp } from '../lib/format'
import { Badge, Button, Card, Disclosure, Notice, TextField } from '../ui'

type IssuedCode = { code: string; label: string; expiresAt?: string | null }

export function PairedDevicesCard() {
  const [devices, setDevices] = useState<PairedDevice[]>([])
  const [pendingCodes, setPendingCodes] = useState(0)
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [label, setLabel] = useState('')
  const [minutes, setMinutes] = useState('10')
  const [issued, setIssued] = useState<IssuedCode | null>(null)

  const load = useCallback(async () => {
    try {
      const data = await api<{ devices?: PairedDevice[]; pending_codes?: number }>(paths.pairingDevices())
      setDevices(Array.isArray(data.devices) ? data.devices : [])
      setPendingCodes(Number(data.pending_codes || 0))
    } catch (err) {
      setError(isStatus(err, 403) ? 'This session cannot manage paired devices. Sign in with an operator session.' : errorText(err))
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  const sorted = useMemo(
    () =>
      [...devices].sort((a, b) => {
        if (Boolean(a.revoked_at) !== Boolean(b.revoked_at)) return a.revoked_at ? 1 : -1
        return b.id - a.id
      }),
    [devices],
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

  const createCode = () => {
    const value = minutes.trim() ? Number(minutes) : 10
    if (!Number.isFinite(value) || value < 1 || value > 60) return setError('Expiry must be between 1 and 60 minutes.')
    void run('create', async () => {
      const data = await post<{ code?: string; label?: string; expires_at?: string | null }>(paths.pairingCodes(), {
        label: label.trim() || null,
        expires_minutes: value,
      })
      if (!data.code) throw new Error('missing code in response')
      setIssued({ code: data.code, label: String(data.label || ''), expiresAt: data.expires_at ?? null })
      return 'Pairing code ready. Enter it in the client that should connect to this Server.'
    })
  }

  const revoke = (item: PairedDevice) => {
    if (!window.confirm(`Revoke device "${item.label}" (${item.prefix})? It will have to pair again.`)) return
    void run(`revoke:${item.id}`, async () => {
      await api(paths.pairingDevice(item.id), { method: 'DELETE' })
      return `Revoked device "${item.label}".`
    })
  }

  return (
    <Card
      title="Paired devices"
      description="Clients connected with revocable device tokens (read and write scopes only)."
      testId="paired-devices"
    >
      {error ? <Notice tone="danger">{error}</Notice> : null}
      {notice ? <Notice tone="ok">{notice}</Notice> : null}
      {issued ? (
        <div className="subcard" data-testid="pairing-code">
          <div className="row between">
            <strong>Pairing code</strong>
            <Button small onClick={() => void copyText(issued.code).then((ok) => setNotice(ok ? 'Copied pairing code.' : 'Copy failed.'))}>
              Copy
            </Button>
          </div>
          <input className="input mono code-large" readOnly value={issued.code} aria-label="Pairing code" onFocus={(e) => e.target.select()} />
          <p className="muted small">
            Single use, valid until {formatTimestamp(issued.expiresAt, 'it is claimed')}.
            {issued.label ? ` Label: ${issued.label}.` : ''}
          </p>
        </div>
      ) : null}

      <ul className="list">
        {sorted.length === 0 ? <li className="muted">No paired devices yet.</li> : null}
        {sorted.map((item) => {
          const revoked = Boolean(item.revoked_at)
          return (
            <li key={item.id} className="item">
              <div className="row wrap">
                <strong>{item.label}</strong>
                <Badge tone={revoked ? 'neutral' : 'ok'}>{revoked ? 'revoked' : 'active'}</Badge>
                {item.platform ? <Badge>{item.platform}</Badge> : null}
                <code>{item.prefix}</code>
              </div>
              <p className="muted small">
                paired {formatTimestamp(item.created_at)} · last seen {formatTimestamp(item.last_seen_at, 'never')}
                {revoked ? ` · revoked ${formatTimestamp(item.revoked_at)}` : ''}
              </p>
              {revoked ? null : (
                <div className="row">
                  <Button small variant="danger" disabled={busy === `revoke:${item.id}`} onClick={() => revoke(item)}>Revoke</Button>
                </div>
              )}
            </li>
          )
        })}
      </ul>

      <Disclosure title="Create pairing code" meta={pendingCodes > 0 ? <Badge>{pendingCodes} pending</Badge> : null} testId="create-pairing-code">
        <div className="grid">
          <TextField label="Label" help="Optional prefix for the device name." placeholder="Laptop" value={label} onChange={setLabel} />
          <TextField label="Expiry (minutes)" help="1 to 60. Unclaimed codes are dropped on restart." inputMode="numeric" value={minutes} onChange={setMinutes} />
        </div>
        <Button variant="primary" disabled={busy === 'create'} onClick={createCode}>
          {busy === 'create' ? 'Creating…' : 'Create pairing code'}
        </Button>
      </Disclosure>
    </Card>
  )
}
