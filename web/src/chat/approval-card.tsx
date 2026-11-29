// Approval card for a paused high-risk tool call. Each button sends the bare
// option number ("1"/"2"/"3") through the normal message path — the Server
// recognises numbered replies, so the card is sugar over the same contract
// as typing the number.
import { Button } from '../ui'
import type { PendingApproval } from './types'

const VARIANTS = ['primary', 'default', 'danger'] as const

export function ApprovalCard({ approval, onAnswer, disabled }: {
  approval: PendingApproval
  onAnswer: (reply: string) => void
  disabled?: boolean
}) {
  const labels = approval.options.length > 0
    ? approval.options
    : ['Approve once', `Always allow '${approval.tool}' in this chat`, 'Deny']
  return (
    <div className="approval" data-testid="approval-card" role="group" aria-label="Approval required">
      <div className="approval-title">
        Approval required: <code>{approval.tool}</code>
      </div>
      {approval.preview ? <pre>{approval.preview}</pre> : null}
      {approval.advisory ? <p className="muted small">Reviewer: {approval.advisory}</p> : null}
      <div className="approval-actions">
        {labels.map((label, index) => (
          <Button
            key={label}
            variant={VARIANTS[index] ?? 'default'}
            disabled={disabled}
            onClick={() => onAnswer(String(index + 1))}
          >
            {label}
          </Button>
        ))}
      </div>
    </div>
  )
}
