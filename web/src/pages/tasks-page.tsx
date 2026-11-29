// Tasks page: pending approvals first, then scheduled tasks with their runs.
import { useCallback, useEffect, useState } from 'react'
import { api, errorText, post } from '../api/client'
import { paths, type TaskAction } from '../api/paths'
import type { TaskRun, TaskView } from '../api/types'
import { ApprovalCard } from '../chat/approval-card'
import type { ChatState } from '../chat/use-chat'
import { formatTimestamp } from '../lib/format'
import { Badge, Button, Card, Notice, PageHeader, type Tone } from '../ui'
import { ThemeToggle } from '../ui/theme-toggle'

const STATUSES = ['all', 'active', 'paused', 'running', 'completed', 'cancelled', 'failed']

const STATUS_TONE: Record<string, Tone> = {
  active: 'ok',
  paused: 'warn',
  running: 'accent',
  failed: 'danger',
}

function TaskCard({ task, onAction }: { task: TaskView; onAction: (id: number, action: TaskAction) => void }) {
  const [runs, setRuns] = useState<TaskRun[] | null>(null)
  const [error, setError] = useState('')

  const toggleRuns = async () => {
    if (runs) {
      setRuns(null)
      return
    }
    try {
      const res = await api<{ runs?: TaskRun[] }>(paths.taskRuns(task.id))
      setRuns(Array.isArray(res.runs) ? res.runs : [])
      setError('')
    } catch (err) {
      setError(errorText(err))
    }
  }

  return (
    <li className="task" data-testid="task-card">
      <div className="row wrap">
        <strong>#{task.id}</strong>
        <Badge tone={STATUS_TONE[task.status]}>{task.status}</Badge>
        <Badge>{task.cadence}</Badge>
        <Badge>chat {task.chat_id}</Badge>
        {task.max_runs != null ? <Badge>runs {task.run_count}/{task.max_runs}</Badge> : null}
        {task.max_runs == null && task.run_count > 0 ? <Badge>runs {task.run_count}</Badge> : null}
        {task.not_after ? <Badge>until {formatTimestamp(task.not_after)}</Badge> : null}
        {task.has_contract ? <Badge title="Completion contract: exit criteria verified after each run">contract</Badge> : null}
      </div>
      <p className="task-prompt">{task.prompt}</p>
      <p className="muted small">
        next: {formatTimestamp(task.next_run)}
        {task.next_run_in ? ` (in ${task.next_run_in})` : ''}
        {task.last_run ? ` · last: ${formatTimestamp(task.last_run)}` : ''}
      </p>
      <div className="row wrap">
        {task.status === 'active' ? <Button small onClick={() => onAction(task.id, 'pause')}>Pause</Button> : null}
        {task.status === 'paused' ? <Button small onClick={() => onAction(task.id, 'resume')}>Resume</Button> : null}
        {task.status === 'active' || task.status === 'paused' ? (
          <Button small variant="danger" onClick={() => onAction(task.id, 'cancel')}>Cancel</Button>
        ) : null}
        <Button small variant="ghost" onClick={() => void toggleRuns()} aria-expanded={Boolean(runs)}>
          {runs ? 'Hide runs' : 'Runs'}
        </Button>
      </div>
      {error ? <Notice tone="danger">{error}</Notice> : null}
      {runs ? (
        <ul className="runs" data-testid="task-runs">
          {runs.length === 0 ? <li className="muted small">No runs recorded yet.</li> : null}
          {runs.map((run) => (
            <li key={run.id}>
              <Badge tone={run.success ? 'ok' : 'danger'}>{run.success ? 'ok' : 'failed'}</Badge>
              <span className="muted small">{formatTimestamp(run.started_at)} · {run.duration_ms} ms</span>
              {run.result_summary ? <span className="small run-summary">{run.result_summary}</span> : null}
            </li>
          ))}
        </ul>
      ) : null}
    </li>
  )
}

export function TasksPage({ chat, onOpenChat }: { chat: ChatState; onOpenChat: () => void }) {
  const [tasks, setTasks] = useState<TaskView[]>([])
  const [filter, setFilter] = useState('all')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  const load = useCallback(async (status: string) => {
    setLoading(true)
    setError('')
    try {
      const res = await api<{ tasks?: TaskView[] }>(paths.tasks(status === 'all' ? undefined : status))
      setTasks(Array.isArray(res.tasks) ? res.tasks : [])
    } catch (err) {
      setError(errorText(err))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load(filter)
  }, [filter, load])

  const onAction = async (id: number, action: TaskAction) => {
    if (action === 'cancel' && !window.confirm(`Cancel task #${id}? This cannot be undone.`)) return
    setError('')
    try {
      await post(paths.taskAction(id, action))
      await load(filter)
    } catch (err) {
      setError(`Failed to ${action} task #${id}: ${errorText(err)}`)
    }
  }

  const approval = chat.pendingApproval

  return (
    <div className="page">
      <PageHeader title="Tasks">
        <ThemeToggle />
      </PageHeader>
      <div className="page-body">
        <Card title="Pending approvals" description="High-risk tool calls waiting for you." testId="approvals">
          {approval ? (
            <>
              <p className="muted small">
                Session <code>{approval.sessionKey}</code> ·{' '}
                <button type="button" className="link" onClick={onOpenChat}>open chat</button>
              </p>
              <ApprovalCard approval={approval} onAnswer={(reply) => void chat.send(reply)} disabled={chat.sending} />
            </>
          ) : (
            <p className="muted" data-testid="approvals-empty">
              Nothing is waiting. Approvals raised in other channels are answered there.
            </p>
          )}
        </Card>

        <Card
          title="Scheduled tasks"
          description="Every scheduled task across chats. Create them by asking the agent in a chat."
          testId="tasks"
          actions={
            <>
              <select className="input input-inline" aria-label="Status filter" value={filter} onChange={(e) => setFilter(e.target.value)}>
                {STATUSES.map((status) => (
                  <option key={status} value={status}>{status === 'all' ? 'All statuses' : status}</option>
                ))}
              </select>
              <Button small onClick={() => void load(filter)} disabled={loading}>Refresh</Button>
            </>
          }
        >
          {error ? <Notice tone="danger">{error}</Notice> : null}
          {!loading && tasks.length === 0 ? (
            <p className="muted" data-testid="tasks-empty">
              No scheduled tasks{filter !== 'all' ? ` with status "${filter}"` : ''}.
            </p>
          ) : null}
          <ul className="list">
            {tasks.map((task) => (
              <TaskCard key={task.id} task={task} onAction={(id, action) => void onAction(id, action)} />
            ))}
          </ul>
        </Card>
      </div>
    </div>
  )
}
