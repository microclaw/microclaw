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

type ActiveRun = { controller: AbortController; runId: string; sessionKey: string }

export type ChatState = ReturnType<typeof useChat>

export function useChat(authenticated: boolean, onUnauthorized: (message?: string) => void) {
  const [stored, setStored] = useState<SessionItem[]>([])
  const [sessionKey, setSessionKey] = useState<string>(() => makeSessionKey())
  const [messages, setMessages] = useState<ChatMessage[]>([])
  const [ready, setReady] = useState(false)
  const [sending, setSending] = useState(false)
  const [statusText, setStatusText] = useState('Idle')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [pendingApproval, setPendingApproval] = useState<PendingApproval | null>(null)

  const runRef = useRef<ActiveRun | null>(null)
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
    runRef.current?.controller.abort()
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
        const preferred = readSessionFromUrl()
        const initial = preferred && loaded.some((item) => item.session_key === preferred)
          ? preferred
          : pickLatestSessionKey(loaded)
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

  const send = useCallback(async (raw: string): Promise<boolean> => {
    const text = raw.trim()
    if (!text || runRef.current) return false
    if (readOnly) {
      setError('This channel is read-only in the Web UI. Send messages from the original channel.')
      return false
    }

    const key = sessionKeyRef.current
    const assistantId = nextId('assistant')
    const controller = new AbortController()
    const run: ActiveRun = { controller, runId: '', sessionKey: key }
    runRef.current = run
    const isCurrent = () => runRef.current === run
    const patch = (fn: (message: ChatMessage) => ChatMessage) => {
      if (!isCurrent()) return
      setMessages((prev) => prev.map((m) => (m.id === assistantId ? fn(m) : m)))
    }

    setSending(true)
    setStatusText('Sending…')
    setError('')
    setNotice('')
    // Any outgoing message answers (or supersedes) a pending approval.
    setPendingApproval(null)
    setMessages((prev) => [
      ...prev,
      { id: nextId('user'), role: 'user', parts: [{ kind: 'text', text }], createdAt: new Date(), status: 'done' },
      { id: assistantId, role: 'assistant', parts: [], createdAt: new Date(), status: 'running' },
    ])

    try {
      const started = await post<{ run_id?: string }>(
        paths.sendStream(),
        { session_key: key, sender_name: 'web-user', message: text },
        { signal: controller.signal },
      )
      if (!started.run_id) throw new Error('missing run_id')
      run.runId = started.run_id

      const response = await openStream(paths.stream(run.runId), controller.signal)
      let finished = false
      for await (const event of parseSseFrames(response, controller.signal)) {
        if (!isCurrent()) return true
        if (event.event === 'replay_meta') {
          setNotice(replayNotice(event.payload))
          continue
        }
        if (event.event === 'approval_required') {
          setPendingApproval(approvalFromEvent(key, event.payload))
        }
        const status = statusFromEvent(event)
        if (status) setStatusText(status)
        patch((message) => applyRunEvent(message, event))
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
    } finally {
      if (isCurrent()) {
        runRef.current = null
        setSending(false)
        setStatusText((prev) => (prev === 'Sending…' || prev.startsWith('tool:') || prev === 'running' || prev.startsWith('iteration') ? 'Idle' : prev))
        void loadSessions().catch(() => {})
      }
    }
    return true
  }, [guard, loadSessions, readOnly])

  // Stop the running turn: tell the Server to abort the run, then stop reading.
  const cancel = useCallback(() => {
    const run = runRef.current
    if (!run) return
    if (run.runId) void post(paths.runCancel(run.runId)).catch(() => {})
    run.controller.abort()
    setMessages((prev) => prev.map((m) => (m.status === 'running' ? { ...m, status: 'stopped' } : m)))
    runRef.current = null
    setSending(false)
    setStatusText('Stopped')
    void loadSessions().catch(() => {})
  }, [loadSessions])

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
