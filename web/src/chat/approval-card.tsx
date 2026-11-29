// Approval card for a paused high-risk tool call: approve once, always allow
// in this chat, or deny. The caller decides how the choice travels (the
// approvals route for a run that is waiting, or the option number as a
// message for a run that ended with a text prompt).
import type { ApprovalDecision } from '../api/types'
import { Button } from '../ui'
import type { PendingApproval } from './types'

const VARIANTS = ['primary', 'default', 'danger'] as const
export const DECISIONS: ApprovalDecision[] = ['approve', 'always', 'deny']

export function ApprovalCard({ approval, onAnswer, disabled }: {
  approval: PendingApproval
  onAnswer: (decision: ApprovalDecision) => void
  disabled?: boolean
}) {
  const labels = approval.options.length === DECISIONS.length
    ? approval.options
    : ['Approve once', `Always allow '${approval.tool}' in this chat`, 'Deny']
  return (
    <div className="approval" data-testid="approval-card" data-approval-id={approval.approvalId} role="group" aria-label="Approval required">
      <div className="approval-title">
        Approval required: <code>{approval.tool}</code>
      </div>
      {approval.preview ? <pre>{approval.preview}</pre> : null}
      {approval.advisory ? <p className="muted small">Reviewer: {approval.advisory}</p> : null}
      <div className="approval-actions">
        {labels.map((label, index) => (
          <Button
            key={DECISIONS[index]}
            variant={VARIANTS[index] ?? 'default'}
            disabled={disabled}
            onClick={() => onAnswer(DECISIONS[index])}
          >
            {label}
          </Button>
        ))}
      </div>
    </div>
  )
}
