// Chat state: session list, the selected thread, and the streamed run.
//
// Lives at the app level so a running turn (and a pending approval) survives
// switching between the four pages.
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { api, errorText, isStatus, openStream, post } from '../api/client'
import { paths } from '../api/paths'
import { parseSseFrames } from '../api/sse'
import type { BackendMessage, SessionItem } from '../api/types'
import { makeSessionKey, pickLatestSessionKey, readSessionFromUrl, writeSessionToUrl } from '../lib/session'
import { applyRunEvent, approvalFromEvent, replayNotice, statusFromEvent } from './run-events'
import type { ChatMessage, PendingApproval } from './types'

let localId = 0
const nextId = (prefix: string) => `${prefix}-${Date.now()}-${(localId += 1)}`

function fromHistory(items: BackendMessage[]): ChatMessage[] {
  return items.map((item, index) => ({
    id: item.id || `history-${index}`,
    role: item.is_from_bot ? 'assistant' : 'user',
    parts: [{ kind: 'text', text: item.content || '' }],
    createdAt: item.timestamp ? new Date(item.timestamp) : new Date(),
    status: 'done',
  }))
}

function placeholderSession(key: string): SessionItem {
  return { session_key: key, label: key, chat_id: 0, chat_type: 'web' }
}

function sortSessions(items: SessionItem[], pinnedKey: string | null): SessionItem[] {
  return [...items].sort((a, b) => {
    if (pinnedKey) {
      if (a.session_key === pinnedKey) return -1
      if (b.session_key === pinnedKey) return 1
    }
    const ta = Date.parse(a.last_message_time || '')
    const tb = Date.parse(b.last_message_time || '')
    const aOk = Number.isFinite(ta)
    const bOk = Number.isFinite(tb)
    if (aOk && bOk && tb !== ta) return tb - ta
    if (aOk !== bOk) return aOk ? -1 : 1
    return a.label.localeCompare(b.label)
  })
}

// One sent message: its run on the Server and the assistant message it fills.
type ActiveRun = {
  controller: AbortController
  runId: string
  sessionKey: string
  assistantId: string
  /** The approval this run is currently waiting on, if any. */
  approvalId: string
  /** Resolves with the run id once the Server accepted the message. */
  started: Promise<string>
}

export type ChatState = ReturnType<typeof useChat>

export function useChat(authenticated: boolean, onUnauthorized: (message?: string) => void, onApprovalChange?: () => void) {
  const [stored, setStored] = useState<SessionItem[]>([])
  const [sessionKey, setSessionKey] = useState<string>(() => makeSessionKey())
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [ready, setReady] = useState(false)
  const [sending, setSending] = useState(false)
  const [statusText, setStatusText] = useState('Idle')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [pendingApproval, setPendingApproval] = useState<PendingApproval | null>(null)
  // True when the pending approval ended its run with a text prompt and is
  // answered by sending the option number.
  const [approvalIsText, setApprovalIsText] = useState(false)

  // The run being read, and every run sent and not yet read to its end.
  const runRef = useRef<ActiveRun | null>(null)
  const jobsRef = useRef<ActiveRun[]>([])
  const onApprovalRef = useRef(onApprovalChange)
  onApprovalRef.current = onApprovalChange
  const sessionKeyRef = useRef(sessionKey)
  sessionKeyRef.current = sessionKey
  const onUnauthorizedRef = useRef(onUnauthorized)
  onUnauthorizedRef.current = onUnauthorized

  const guard = useCallback((err: unknown): boolean => {
    if (!isStatus(err, 401)) return false
    onUnauthorizedRef.current('Session expired. Please sign in again.')
    return true
  }, [])

  const loadSessions = useCallback(async (): Promise<SessionItem[]> => {
    const data = await api<{ sessions?: SessionItem[] }>(paths.sessions())
    const loaded = Array.isArray(data.sessions) ? data.sessions : []
    setStored(loaded)
    return loaded
  }, [])

  const loadHistory = useCallback(async (key: string): Promise<void> => {
    try {
      const data = await api<{ messages?: BackendMessage[] }>(paths.history(key))
      if (sessionKeyRef.current !== key) return
      setMessages(fromHistory(Array.isArray(data.messages) ? data.messages : []))
    } catch (err) {
      if (sessionKeyRef.current !== key) return
      // A session with nothing stored yet has no history.
      if (isStatus(err, 404)) setMessages([])
      else throw err
    }
  }, [])

  // Stop reading the current stream without cancelling the run on the Server.
  const detachRun = useCallback(() => {
    for (const job of jobsRef.current) job.controller.abort()
    jobsRef.current = []
    runRef.current = null
  }, [])

  const openSession = useCallback(async (key: string, existsOnServer: boolean): Promise<void> => {
    detachRun()
    sessionKeyRef.current = key
    setSessionKey(key)
    writeSessionToUrl(key)
    // A pending approval belongs to the session it was raised in; dropping it
    // here keeps its buttons from replying into an unrelated chat.
    setPendingApproval(null)
    setNotice('')
    setError('')
    setStatusText('Idle')
    setMessages([])
    if (!existsOnServer) return
    try {
      await loadHistory(key)
    } catch (err) {
      if (!guard(err)) setError(errorText(err))
    }
  }, [detachRun, guard, loadHistory])

  // Initial load after sign-in; reset on sign-out.
  useEffect(() => {
    if (!authenticated) {
      detachRun()
      setReady(false)
      setStored([])
      setMessages([])
      setPendingApproval(null)
      setSending(false)
      return
    }
    let cancelled = false
    ;(async () => {
      try {
        const loaded = await loadSessions()
        if (cancelled) return
        // A message sent before the list arrived already went to the session
        // on screen; switching now would hide its reply.
        if (jobsRef.current.length > 0) return
        const preferred = readSessionFromUrl()
        const web = loaded.filter((item) => item.chat_type === 'web')
        // Open the newest Web session: sessions from other channels are
        // read-only here, so landing in one leaves nothing to type into.
        // With none stored, keep the fresh key already on screen: a second
        // `makeSessionKey()` can fall in the next second and name another
        // session.
        const initial = preferred && loaded.some((item) => item.session_key === preferred)
          ? preferred
          : web.length > 0
            ? pickLatestSessionKey(web)
            : sessionKeyRef.current
        await openSession(initial, loaded.some((item) => item.session_key === initial))
      } catch (err) {
        if (!cancelled && !guard(err)) setError(errorText(err))
      } finally {
        if (!cancelled) setReady(true)
      }
    })()
    return () => {
      cancelled = true
    }
  }, [authenticated, detachRun, guard, loadSessions, openSession])

  const sessions = useMemo(() => {
    const known = stored.some((item) => item.session_key === sessionKey)
    const items = known ? stored : [placeholderSession(sessionKey), ...stored]
    return sortSessions(items, known ? null : sessionKey)
  }, [stored, sessionKey])

  const selected = sessions.find((item) => item.session_key === sessionKey)
  const readOnly = Boolean(selected && selected.chat_type !== 'web')

  const selectSession = useCallback((key: string) => {
    if (key === sessionKeyRef.current) return
    void openSession(key, stored.some((item) => item.session_key === key))
  }, [openSession, stored])

  const newSession = useCallback(() => {
    if (messages.length === 0) {
      setStatusText('Current session is empty. Reuse this session.')
      return
    }
    void openSession(makeSessionKey(), false)
  }, [messages.length, openSession])

  const refreshSession = useCallback(async (key: string) => {
    try {
      const loaded = await loadSessions()
      if (key === sessionKeyRef.current && !runRef.current && loaded.some((item) => item.session_key === key)) {
        await loadHistory(key)
      }
      setStatusText('Session refreshed')
    } catch (err) {
      if (!guard(err)) setError(errorText(err))
    }
  }, [guard, loadHistory, loadSessions])

  const resetSession = useCallback(async (key: string) => {
    try {
      await post(paths.resetSession(), { session_key: key })
      if (key === sessionKeyRef.current) {
        setPendingApproval(null)
        await loadHistory(key)
      }
      await loadSessions()
      setStatusText('Session reset')
    } catch (err) {
      if (!guard(err)) setError(errorText(err))
    }
  }, [guard, loadHistory, loadSessions])

  const deleteSession = useCallback(async (key: string) => {
    try {
      const resp = await post<{ deleted?: boolean }>(paths.deleteSession(), { session_key: key })
      const loaded = await loadSessions()
      if (key === sessionKeyRef.current) {
        const fallback = loaded.find((item) => item.session_key !== key)?.session_key
        await openSession(fallback || makeSessionKey(), Boolean(fallback))
      }
      setStatusText(resp.deleted === false ? 'No session data found to delete.' : 'Session deleted')
    } catch (err) {
      if (!guard(err)) setError(errorText(err))
    }
  }, [guard, loadSessions, openSession])

  // Read one run's event stream into its assistant message.
  const consume = useCallback(async (job: ActiveRun): Promise<void> => {
    const isCurrent = () => jobsRef.current[0] === job
    const patch = (fn: (message: ChatMessage) => ChatMessage) => {
      if (!isCurrent()) return
      setMessages((prev) => prev.map((m) => (m.id === job.assistantId ? fn(m) : m)))
    }
    const { controller } = job
    try {
      const runId = await job.started
      if (!isCurrent()) return
      const response = await openStream(paths.stream(runId), controller.signal)
      let finished = false
      for await (const event of parseSseFrames(response, controller.signal)) {
        if (!isCurrent()) return
        if (event.event === 'replay_meta') {
          setNotice(replayNotice(event.payload))
          continue
        }
        let shown = event
        if (event.event === 'approval_required') {
          const approval = approvalFromEvent(job.sessionKey, event.payload)
          job.approvalId = approval.approvalId
          setPendingApproval(approval)
          setApprovalIsText(false)
          onApprovalRef.current?.()
        } else if (job.approvalId && event.event === 'done') {
          // The run ended on the approval: this is the text path, and the
          // final response is the numbered prompt the card already shows.
          setApprovalIsText(true)
          shown = { ...event, payload: { ...event.payload, response: '' } }
        } else if (job.approvalId && event.event !== 'status') {
          // The run moved on, so the approval was answered (here or elsewhere).
          const answered = job.approvalId
          job.approvalId = ''
          setPendingApproval((prev) => (prev?.approvalId === answered ? null : prev))
          onApprovalRef.current?.()
        }
        const status = statusFromEvent(event)
        if (status) setStatusText(status)
        patch((message) => applyRunEvent(message, shown))
        if (event.event === 'done' || event.event === 'aborted' || event.event === 'error') {
          finished = true
          break
        }
      }
      if (!finished && !controller.signal.aborted) {
        patch((m) => (m.status === 'running' ? { ...m, status: 'done' } : m))
      }
    } catch (err) {
      if (controller.signal.aborted) {
        patch((m) => (m.status === 'running' ? { ...m, status: 'stopped' } : m))
      } else {
        if (guard(err)) setStatusText('Auth required')
        patch((m) => ({ ...m, status: 'error', error: errorText(err) }))
      }
    }
  }, [guard])

  // Runs are read one at a time, in the order they were sent; the Server
  // serializes the turns of a session the same way.
  const pump = useCallback(async (): Promise<void> => {
    while (jobsRef.current.length > 0) {
      const job = jobsRef.current[0]
      runRef.current = job
      await consume(job)
      // Detached or stopped while reading: the queue was reset.
      if (jobsRef.current[0] !== job) return
      jobsRef.current.shift()
    }
    runRef.current = null
    setSending(false)
    setStatusText((prev) => (prev === 'Sending…' || prev.startsWith('tool:') || prev === 'running' || prev.startsWith('iteration') ? 'Idle' : prev))
    void loadSessions().catch(() => {})
  }, [consume, loadSessions])

  // Send a message. While a turn is running the message is still posted at
  // once (the Server queues it behind the running turn) and its reply is read
  // when the earlier run has finished.
  const send = useCallback(async (raw: string): Promise<boolean> => {
    const text = raw.trim()
    if (!text) return false
    if (readOnly) {
      setError('This channel is read-only in the Web UI. Send messages from the original channel.')
      return false
    }

    const key = sessionKeyRef.current
    const queued = jobsRef.current.length > 0
    const job: ActiveRun = {
      controller: new AbortController(),
      runId: '',
      sessionKey: key,
      assistantId: nextId('assistant'),
      approvalId: '',
      started: Promise.resolve(''),
    }
    job.started = post<{ run_id?: string }>(paths.sendStream(), {
      session_key: key,
      sender_name: 'web-user',
      message: text,
      // A tool call that needs a human waits in the run and is answered
      // through the approvals route, from this tab or any other.
      interactive_approvals: true,
      // Becomes the chat's timezone if it has none, so reminders use local time.
      timezone: browserTimezone(),
    }).then((started) => {
      if (!started.run_id) throw new Error('missing run_id')
      job.runId = started.run_id
      return started.run_id
    })
    job.started.catch(() => {})

    setError('')
    setNotice('')
    if (!queued) {
      setSending(true)
      setStatusText('Sending…')
      // A message sent while nothing runs answers (or supersedes) an
      // approval that ended its run with a text prompt.
      setPendingApproval(null)
      setApprovalIsText(false)
    }
    setMessages((prev) => [
      ...prev,
      { id: nextId('user'), role: 'user', parts: [{ kind: 'text', text }], createdAt: new Date(), status: 'done' },
      { id: job.assistantId, role: 'assistant', parts: [], createdAt: new Date(), status: 'running' },
    ])
    jobsRef.current.push(job)
    if (!queued) void pump()
    return true
  }, [pump, readOnly])

  // Stop the running turn and anything queued behind it: tell the Server to
  // abort the runs, then stop reading.
  const cancel = useCallback(() => {
    const jobs = jobsRef.current
    if (jobs.length === 0) return
    for (const job of jobs) {
      void job.started.then((runId) => post(paths.runCancel(runId))).catch(() => {})
      job.controller.abort()
    }
    jobsRef.current = []
    runRef.current = null
    setMessages((prev) => prev.map((m) => (m.status === 'running' ? { ...m, status: 'stopped' } : m)))
    setPendingApproval(null)
    setApprovalIsText(false)
    setSending(false)
    setStatusText('Stopped')
    void loadSessions().catch(() => {})
  }, [loadSessions])

  const dismissApproval = useCallback((approvalId: string) => {
    setPendingApproval((prev) => (prev?.approvalId === approvalId ? null : prev))
  }, [])

  // Once the detached run is gone, `sending` must not stay stuck.
  useEffect(() => {
    if (!runRef.current) setSending(false)
  }, [sessionKey])

  return {
    ready,
    sessions,
    sessionKey,
    selectedLabel: selected?.label || sessionKey,
    readOnly,
    messages,
    sending,
    statusText,
    error,
    notice,
    pendingApproval,
    approvalIsText,
    dismissApproval,
    clearError: () => setError(''),
    selectSession,
    newSession,
    refreshSession,
    resetSession,
    deleteSession,
    send,
    cancel,
  }
}

function browserTimezone(): string | undefined {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || undefined
  } catch {
    return undefined
  }
}
