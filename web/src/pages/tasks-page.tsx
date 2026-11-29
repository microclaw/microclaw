// Tasks page: the approvals inbox first, then scheduled tasks (create, edit,
// pause / resume / cancel, delete) with the state of each run.
import { useCallback, useEffect, useState, type FormEvent } from 'react'
import { api, errorText, post, send } from '../api/client'
import { paths, type TaskAction } from '../api/paths'
import type { ApprovalDecision, SessionItem, TaskRun, TaskView, TaskWrite } from '../api/types'
import { ApprovalCard } from '../chat/approval-card'
import type { PendingApproval } from '../chat/types'
import { formatTimestamp } from '../lib/format'
import { Badge, Button, Card, Field, Notice, PageHeader, SelectField, TextField, type Tone } from '../ui'
import { ThemeToggle } from '../ui/theme-toggle'

const STATUSES = ['all', 'active', 'paused', 'running', 'completed', 'cancelled', 'failed']

const STATUS_TONE: Record<string, Tone> = {
  active: 'ok',
  paused: 'warn',
  running: 'accent',
  failed: 'danger',
}

const RUN_TONE: Record<string, Tone> = { succeeded: 'ok', failed: 'danger', running: 'accent' }
const DELIVERY_TONE: Record<string, Tone> = { delivered: 'ok', pending: 'warn', delivery_failed: 'danger' }
const DELIVERY_LABEL: Record<string, string> = {
  delivered: 'delivered',
  pending: 'delivery pending',
  delivery_failed: 'delivery failed',
}

const KIND_OPTIONS = [
  { value: 'agent', label: 'Prompt (the agent runs it)' },
  { value: 'exec', label: 'Shell command (no model call)' },
]
const SCHEDULE_OPTIONS = [
  { value: 'cron', label: 'Repeating (cron)' },
  { value: 'once', label: 'One time' },
]

// --- schedule form -------------------------------------------------------------

type TaskForm = {
  kind: 'agent' | 'exec'
  text: string
  scheduleType: 'cron' | 'once'
  cron: string
  /** Value of a `datetime-local` input (local time, no zone). */
  at: string
  timezone: string
  maxRuns: string
}

const EMPTY_FORM: TaskForm = { kind: 'agent', text: '', scheduleType: 'cron', cron: '', at: '', timezone: '', maxRuns: '' }

// `2027-01-01T09:00` in the browser's zone for a `datetime-local` input.
function toLocalInput(iso: string): string {
  const ms = Date.parse(iso)
  if (!Number.isFinite(ms)) return ''
  const date = new Date(ms)
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`
}

function formFromTask(task: TaskView): TaskForm {
  const once = task.schedule_type === 'once'
  return {
    kind: task.kind === 'exec' ? 'exec' : 'agent',
    text: task.kind === 'exec' ? task.command ?? task.prompt : task.prompt,
    scheduleType: once ? 'once' : 'cron',
    cron: once ? '' : task.schedule_value,
    at: once ? toLocalInput(task.schedule_value) : '',
    timezone: task.timezone || '',
    maxRuns: task.max_runs != null ? String(task.max_runs) : '',
  }
}

// The schedule fields of a create or update body. Throws an operator-facing
// message when a value does not validate.
function scheduleBody(form: TaskForm): Pick<TaskWrite, 'schedule_type' | 'schedule_value' | 'timezone'> {
  if (form.scheduleType === 'cron') {
    const cron = form.cron.trim().replace(/\s+/g, ' ')
    if (cron.split(' ').length !== 6) {
      throw new Error('The cron expression needs 6 fields: second minute hour day-of-month month day-of-week.')
    }
    return { schedule_type: 'cron', schedule_value: cron, ...(form.timezone.trim() ? { timezone: form.timezone.trim() } : {}) }
  }
  const ms = Date.parse(form.at)
  if (!form.at || !Number.isFinite(ms)) throw new Error('Pick the date and time of the run.')
  if (ms <= Date.now()) throw new Error('The run time must be in the future.')
  return { schedule_type: 'once', schedule_value: new Date(ms).toISOString() }
}

function maxRunsValue(raw: string): number | null {
  const value = raw.trim()
  if (!value) return null
  if (!/^\d+$/.test(value) || Number(value) < 1) throw new Error('max_runs must be a positive integer.')
  return Number(value)
}

function ScheduleFields({ form, set, editing }: { form: TaskForm; set: (changes: Partial<TaskForm>) => void; editing?: boolean }) {
  return (
    <>
      <Field
        label={form.kind === 'exec' ? 'Command' : 'Prompt'}
        help={form.kind === 'exec'
          ? 'Runs through the same sandboxed shell as the bash tool and posts its output. No model call, 0 tokens.'
          : 'What the agent should do at each run. The reply is posted to the chat.'}
      >
        {(id) => (
          <textarea
            id={id}
            className="input"
            rows={form.kind === 'exec' ? 2 : 3}
            value={form.text}
            spellCheck={form.kind !== 'exec'}
            autoComplete="off"
            placeholder={form.kind === 'exec' ? 'df -h /' : 'Summarise the overnight alerts'}
            onChange={(e) => set({ text: e.target.value })}
          />
        )}
      </Field>
      <div className="grid">
        <SelectField
          label="Schedule"
          value={form.scheduleType}
          options={SCHEDULE_OPTIONS}
          onChange={(value) => set({ scheduleType: value === 'once' ? 'once' : 'cron' })}
        />
        {form.scheduleType === 'cron' ? (
          <>
            <TextField
              label="Cron expression"
              help="6 fields: second minute hour day-of-month month day-of-week. Example: 0 0 9 * * * is every day at 09:00."
              value={form.cron}
              placeholder="0 0 9 * * *"
              autoComplete="off"
              spellCheck={false}
              onChange={(cron) => set({ cron })}
            />
            <TextField
              label="Timezone"
              help="IANA name, for example Asia/Shanghai. Blank uses the Server's timezone."
              value={form.timezone}
              placeholder="UTC"
              autoComplete="off"
              spellCheck={false}
              onChange={(timezone) => set({ timezone })}
            />
          </>
        ) : (
          <TextField
            label="Run at"
            help="In this browser's local time."
            type="datetime-local"
            value={form.at}
            onChange={(at) => set({ at })}
          />
        )}
        <TextField
          label="Max runs"
          help={editing ? 'Blank removes the limit.' : 'Optional: retire the task after this many runs.'}
          inputMode="numeric"
          value={form.maxRuns}
          placeholder="no limit"
          onChange={(maxRuns) => set({ maxRuns })}
        />
      </div>
    </>
  )
}

// --- new task ----------------------------------------------------------------

function NewTaskForm({ sessions, sessionKey, onCreated, onClose }: {
  sessions: SessionItem[]
  sessionKey: string
  onCreated: (message: string) => void
  onClose: () => void
}) {
  const [form, setForm] = useState<TaskForm>(EMPTY_FORM)
  const [target, setTarget] = useState(sessionKey)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const set = (changes: Partial<TaskForm>) => setForm((prev) => ({ ...prev, ...changes }))

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    setError('')
    let body: TaskWrite
    try {
      const text = form.text.trim()
      if (!text) throw new Error(form.kind === 'exec' ? 'Enter the command to run.' : 'Enter the prompt.')
      const session = sessions.find((item) => item.session_key === target)
      const maxRuns = maxRunsValue(form.maxRuns)
      body = {
        // A chat the Server already knows is addressed by id (it may live on
        // another channel); a new Web session by its key.
        ...(session && session.chat_id ? { chat_id: session.chat_id } : { session_key: target }),
        kind: form.kind,
        ...(form.kind === 'exec' ? { command: text } : { prompt: text }),
        ...scheduleBody(form),
        ...(maxRuns !== null ? { max_runs: maxRuns } : {}),
      }
    } catch (err) {
      setError(errorText(err))
      return
    }
    setBusy(true)
    try {
      const res = await post<{ task?: TaskView; message?: string }>(paths.tasks(), body)
      onCreated(res.task ? `Task #${res.task.id} created.` : String(res.message || 'Task created.'))
    } catch (err) {
      setError(errorText(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="subcard" data-testid="task-form" aria-label="New task" onSubmit={(e) => void submit(e)}>
      <div className="grid">
        <SelectField
          label="Kind"
          value={form.kind}
          options={KIND_OPTIONS}
          onChange={(value) => set({ kind: value === 'exec' ? 'exec' : 'agent' })}
        />
        <SelectField
          label="Reports to"
          help="The chat that receives the result of each run."
          value={target}
          options={sessions.map((item) => ({
            value: item.session_key,
            label: item.chat_type && item.chat_type !== 'web' ? `${item.label} (${item.chat_type})` : item.label,
          }))}
          onChange={setTarget}
        />
      </div>
      <ScheduleFields form={form} set={set} />
      {error ? <Notice tone="danger" testId="task-form-error">{error}</Notice> : null}
      <div className="row wrap">
        <Button variant="primary" type="submit" disabled={busy}>{busy ? 'Creating…' : 'Create task'}</Button>
        <Button onClick={onClose} disabled={busy}>Close</Button>
      </div>
    </form>
  )
}

// --- one task ----------------------------------------------------------------

function tokenText(run: TaskRun): string {
  const input = run.input_tokens ?? 0
  const output = run.output_tokens ?? 0
  if (run.kind === 'exec' || (input === 0 && output === 0)) return '0 tokens'
  return `${input.toLocaleString()} in / ${output.toLocaleString()} out tokens`
}

function RunRow({ run }: { run: TaskRun }) {
  const status = run.status || (run.success ? 'succeeded' : 'failed')
  const delivery = run.delivery_status && run.delivery_status !== 'none' ? run.delivery_status : ''
  return (
    <li data-testid="task-run" data-status={status}>
      <Badge tone={RUN_TONE[status]}>{status}</Badge>
      {delivery ? <Badge tone={DELIVERY_TONE[delivery]}>{DELIVERY_LABEL[delivery] ?? delivery}</Badge> : null}
      <span className="muted small">
        {formatTimestamp(run.started_at)}
        {status === 'running' ? '' : ` · ${run.duration_ms} ms`}
        {status === 'running' ? '' : ` · ${tokenText(run)}`}
      </span>
      {run.error ? <span className="small run-summary run-error">{run.error}</span> : null}
      {run.result_summary && run.result_summary !== run.error ? <span className="small run-summary">{run.result_summary}</span> : null}
    </li>
  )
}

function EditTaskForm({ task, onSaved, onClose }: { task: TaskView; onSaved: () => void; onClose: () => void }) {
  const [form, setForm] = useState<TaskForm>(() => formFromTask(task))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const set = (changes: Partial<TaskForm>) => setForm((prev) => ({ ...prev, ...changes }))

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    setError('')
    const original = formFromTask(task)
    const body: TaskWrite = {}
    try {
      const text = form.text.trim()
      if (!text) throw new Error(form.kind === 'exec' ? 'Enter the command to run.' : 'Enter the prompt.')
      if (text !== original.text.trim()) {
        if (form.kind === 'exec') body.command = text
        else body.prompt = text
      }
      const scheduleChanged = form.scheduleType !== original.scheduleType
        || form.cron.trim() !== original.cron.trim()
        || form.at !== original.at
        || form.timezone.trim() !== original.timezone.trim()
      if (scheduleChanged) Object.assign(body, scheduleBody(form))
      // An emptied limit is removed with an explicit null.
      if (form.maxRuns.trim() !== original.maxRuns) body.max_runs = maxRunsValue(form.maxRuns)
    } catch (err) {
      setError(errorText(err))
      return
    }
    if (Object.keys(body).length === 0) {
      onClose()
      return
    }
    setBusy(true)
    try {
      await send(`PATCH`, paths.task(task.id), body)
      onSaved()
    } catch (err) {
      setError(errorText(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="subcard" data-testid="task-edit-form" aria-label={`Edit task #${task.id}`} onSubmit={(e) => void submit(e)}>
      <ScheduleFields form={form} set={set} editing />
      {error ? <Notice tone="danger" testId="task-form-error">{error}</Notice> : null}
      <div className="row wrap">
        <Button variant="primary" type="submit" disabled={busy}>{busy ? 'Saving…' : 'Save changes'}</Button>
        <Button onClick={onClose} disabled={busy}>Close</Button>
      </div>
    </form>
  )
}

function TaskCard({ task, onAction, onDelete, onChanged }: {
  task: TaskView
  onAction: (id: number, action: TaskAction) => void
  onDelete: (id: number) => void
  onChanged: () => void
}) {
  const [runs, setRuns] = useState<TaskRun[] | null>(null)
  const [editing, setEditing] = useState(false)
  const [error, setError] = useState('')

  const loadRuns = async () => {
    try {
      const res = await api<{ runs?: TaskRun[] }>(paths.taskRuns(task.id))
      setRuns(Array.isArray(res.runs) ? res.runs : [])
      setError('')
    } catch (err) {
      setError(errorText(err))
    }
  }

  const editable = task.status === 'active' || task.status === 'paused'
  const exec = task.kind === 'exec'

  return (
    <li className="task" data-testid="task-card" data-task-id={task.id}>
      <div className="row wrap">
        <strong>#{task.id}</strong>
        <Badge tone={STATUS_TONE[task.status]}>{task.status}</Badge>
        <Badge tone={exec ? 'accent' : 'neutral'} title={exec ? 'Shell command, no model call' : 'The agent runs the prompt'}>
          {exec ? 'command' : 'prompt'}
        </Badge>
        <Badge>{task.cadence}</Badge>
        <Badge>chat {task.chat_id}</Badge>
        {task.max_runs != null ? <Badge>runs {task.run_count}/{task.max_runs}</Badge> : null}
        {task.max_runs == null && task.run_count > 0 ? <Badge>runs {task.run_count}</Badge> : null}
        {task.not_after ? <Badge>until {formatTimestamp(task.not_after)}</Badge> : null}
        {task.has_contract ? <Badge title="Completion contract: exit criteria verified after each run">contract</Badge> : null}
        {(task.consecutive_failures ?? 0) > 0 ? (
          <Badge tone="danger" title="Failed runs in a row">failing ×{task.consecutive_failures}</Badge>
        ) : null}
      </div>
      <p className={exec ? 'task-prompt task-command' : 'task-prompt'}>{exec ? task.command ?? task.prompt : task.prompt}</p>
      <p className="muted small">
        next: {formatTimestamp(task.next_run)}
        {task.next_run_in ? ` (in ${task.next_run_in})` : ''}
        {task.last_run ? ` · last: ${formatTimestamp(task.last_run)}` : ''}
      </p>
      <div className="row wrap">
        {task.status === 'active' ? <Button small onClick={() => onAction(task.id, 'pause')}>Pause</Button> : null}
        {task.status === 'paused' ? <Button small onClick={() => onAction(task.id, 'resume')}>Resume</Button> : null}
        {editable ? (
          <Button small variant="danger" onClick={() => onAction(task.id, 'cancel')}>Cancel</Button>
        ) : null}
        {editable ? (
          <Button small onClick={() => setEditing((open) => !open)} aria-expanded={editing}>Edit</Button>
        ) : null}
        {task.status !== 'running' ? (
          <Button small variant="ghost" onClick={() => onDelete(task.id)}>Delete</Button>
        ) : null}
        <Button
          small
          variant="ghost"
          onClick={() => (runs ? setRuns(null) : void loadRuns())}
          aria-expanded={Boolean(runs)}
        >
          {runs ? 'Hide runs' : 'Runs'}
        </Button>
        {runs ? <Button small variant="ghost" onClick={() => void loadRuns()}>Reload runs</Button> : null}
      </div>
      {error ? <Notice tone="danger">{error}</Notice> : null}
      {editing ? (
        <EditTaskForm
          task={task}
          onClose={() => setEditing(false)}
          onSaved={() => {
            setEditing(false)
            onChanged()
          }}
        />
      ) : null}
      {runs ? (
        <ul className="runs" data-testid="task-runs">
          {runs.length === 0 ? <li className="muted small">No runs recorded yet.</li> : null}
          {runs.map((run) => (
            <RunRow key={run.id} run={run} />
          ))}
        </ul>
      ) : null}
    </li>
  )
}

// --- page ----------------------------------------------------------------------

export function TasksPage({ approvals, approvalsError, onAnswer, sessions, sessionKey, onOpenSession }: {
  /** Every approval waiting for the operator, from any session. */
  approvals: PendingApproval[]
  approvalsError: string
  onAnswer: (approval: PendingApproval, decision: ApprovalDecision) => void
  sessions: SessionItem[]
  sessionKey: string
  onOpenSession: (sessionKey: string) => void
}) {
  const [tasks, setTasks] = useState<TaskView[]>([])
  const [filter, setFilter] = useState('all')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [creating, setCreating] = useState(false)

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
    setNotice('')
    try {
      await post(paths.taskAction(id, action))
      await load(filter)
    } catch (err) {
      setError(`Failed to ${action} task #${id}: ${errorText(err)}`)
    }
  }

  const onDelete = async (id: number) => {
    if (!window.confirm(`Delete task #${id} and its run history? This cannot be undone.`)) return
    setError('')
    setNotice('')
    try {
      await send('DELETE', paths.task(id))
      setNotice(`Task #${id} deleted.`)
      await load(filter)
    } catch (err) {
      setError(`Failed to delete task #${id}: ${errorText(err)}`)
    }
  }

  return (
    <div className="page">
      <PageHeader title="Tasks">
        <ThemeToggle />
      </PageHeader>
      <div className="page-body">
        <Card
          title="Pending approvals"
          description="High-risk tool calls waiting for you, from every session you can see."
          testId="approvals"
        >
          {approvalsError ? <Notice tone="danger">{approvalsError}</Notice> : null}
          {approvals.length === 0 ? (
            <p className="muted" data-testid="approvals-empty">
              Nothing is waiting. Approvals raised in chat channels such as Telegram are answered there.
            </p>
          ) : (
            <ul className="list">
              {approvals.map((approval) => (
                <li key={approval.approvalId} className="approval-item" data-testid="approval-item">
                  <p className="muted small">
                    Session <code>{approval.sessionKey}</code>
                    {approval.channel && approval.channel !== 'web' ? ` · ${approval.channel}` : ''}
                    {approval.createdAt ? ` · ${formatTimestamp(approval.createdAt)}` : ''}
                    {' · '}
                    <button type="button" className="link" onClick={() => onOpenSession(approval.sessionKey)}>open chat</button>
                  </p>
                  <ApprovalCard approval={approval} onAnswer={(decision) => onAnswer(approval, decision)} />
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card
          title="Scheduled tasks"
          description="Every scheduled task across chats. Create one here, or ask the agent in a chat."
          testId="tasks"
          actions={
            <>
              <select className="input input-inline" aria-label="Status filter" value={filter} onChange={(e) => setFilter(e.target.value)}>
                {STATUSES.map((status) => (
                  <option key={status} value={status}>{status === 'all' ? 'All statuses' : status}</option>
                ))}
              </select>
              <Button small onClick={() => void load(filter)} disabled={loading}>Refresh</Button>
              <Button small variant="primary" onClick={() => setCreating(true)} disabled={creating}>New task</Button>
            </>
          }
        >
          {creating ? (
            <NewTaskForm
              sessions={sessions}
              sessionKey={sessionKey}
              onClose={() => setCreating(false)}
              onCreated={(message) => {
                setCreating(false)
                setNotice(message)
                void load(filter)
              }}
            />
          ) : null}
          {notice ? <Notice tone="ok" testId="tasks-notice">{notice}</Notice> : null}
          {error ? <Notice tone="danger" testId="tasks-error">{error}</Notice> : null}
          {!loading && tasks.length === 0 ? (
            <p className="muted" data-testid="tasks-empty">
              No scheduled tasks{filter !== 'all' ? ` with status "${filter}"` : ''}.
            </p>
          ) : null}
          <ul className="list">
            {tasks.map((task) => (
              <TaskCard
                key={task.id}
                task={task}
                onAction={(id, action) => void onAction(id, action)}
                onDelete={(id) => void onDelete(id)}
                onChanged={() => void load(filter)}
              />
            ))}
          </ul>
        </Card>
      </div>
    </div>
  )
}
