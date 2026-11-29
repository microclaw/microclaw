// Status and config self-check: version, risk level, warnings with doc
// links, and the security posture summary.
import { DOCS_BASE, warningDocUrl, type ConfigSelfCheck } from '../api/types'
import { Badge, Card, Disclosure, KeyValues, Notice, type Tone } from '../ui'

const RISK_TONE: Record<string, Tone> = { high: 'danger', medium: 'warn', none: 'ok', low: 'ok' }

export function SelfCheckBanner({ check }: { check: ConfigSelfCheck }) {
  const risk = String(check.risk_level || 'none')
  return (
    <Notice tone={RISK_TONE[risk] ?? 'neutral'} testId="self-check">
      Config self-check: risk <strong>{risk}</strong>, {Number(check.warning_count || 0)} warning(s).{' '}
      <a href={`${DOCS_BASE}/configuration`} target="_blank" rel="noreferrer">Docs</a>
    </Notice>
  )
}

export function StatusCard({ version, check, error }: { version: string; check: ConfigSelfCheck | null; error: string }) {
  const warnings = check?.warnings ?? []
  const posture = check?.security_posture
  return (
    <Card title="Status" testId="status">
      <KeyValues rows={[['Version', <span data-testid="version">{version ? `v${version}` : '—'}</span>]]} />
      {error ? <Notice tone="danger">Self-check failed: {error}</Notice> : null}
      {!check && !error ? <p className="muted small">Checking config…</p> : null}
      {check ? <SelfCheckBanner check={check} /> : null}
      {warnings.length > 0 ? (
        <Disclosure title="Warnings" meta={<Badge>{warnings.length}</Badge>} testId="warnings">
          <ul className="list">
            {warnings.map((warning, index) => (
              <li key={`${warning.code}-${index}`} className="item">
                <div className="row wrap">
                  <Badge tone={RISK_TONE[String(warning.severity)] ?? 'neutral'}>{String(warning.severity || 'unknown')}</Badge>
                  <code>{String(warning.code || 'warning')}</code>
                </div>
                <p className="small">
                  {String(warning.message || '')}{' '}
                  <a href={warningDocUrl(warning.code)} target="_blank" rel="noreferrer">Fix guide</a>
                </p>
              </li>
            ))}
          </ul>
        </Disclosure>
      ) : null}
      {posture ? (
        <Disclosure title="Security posture" testId="posture">
          <KeyValues
            rows={[
              ['Sandbox', `${posture.sandbox_mode || 'off'} (backend ${posture.sandbox_backend || 'auto'}, runtime ${posture.sandbox_runtime_available ? 'available' : 'unavailable'})`],
              ['Mount allowlist', `${posture.mount_allowlist?.path || '(default)'} — ${posture.mount_allowlist?.exists ? 'exists' : 'missing'}${posture.mount_allowlist?.has_entries ? ', has entries' : ''}`],
            ]}
          />
          <div className="row wrap">
            {(posture.execution_policies ?? []).map((policy) => (
              <Badge key={String(policy.tool)} tone={RISK_TONE[String(policy.risk)] === 'ok' ? 'neutral' : RISK_TONE[String(policy.risk)]}>
                {String(policy.tool)}: {String(policy.policy)}
              </Badge>
            ))}
          </div>
          <p className="small">
            <a href={`${DOCS_BASE}/permissions`} target="_blank" rel="noreferrer">Permission rules</a>
          </p>
        </Disclosure>
      ) : null}
    </Card>
  )
}
