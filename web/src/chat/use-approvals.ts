// The approvals inbox: every in-run approval the Server is waiting on, from
// any session this operator may see. Polled while the console is open so an
// approval raised in another browser, or by a run this tab is not reading,
// shows up without a reload.
import { useCallback, useEffect, useRef, useState } from 'react'
import { api, errorText, isStatus, post } from '../api/client'
import { paths } from '../api/paths'
import type { ApprovalDecision, ApprovalItem } from '../api/types'

const POLL_MS = 3000

export type ApprovalsState = ReturnType<typeof useApprovals>

export function useApprovals(authenticated: boolean) {
  const [items, setItems] = useState<ApprovalItem[]>([])
  const [error, setError] = useState('')
  // Ids answered here: hidden at once, and kept hidden if a list that was
  // already in flight still contains them.
  const answered = useRef(new Set<string>())

  const refresh = useCallback(async (): Promise<void> => {
    try {
      const data = await api<{ approvals?: ApprovalItem[] }>(paths.approvals())
      const list = Array.isArray(data.approvals) ? data.approvals : []
      setItems(list.filter((item) => !answered.current.has(item.id)))
      setError('')
    } catch (err) {
      // A signed-out session is handled by the page that notices it first.
      if (!isStatus(err, 401)) setError(errorText(err))
    }
  }, [])

  useEffect(() => {
    if (!authenticated) {
      setItems([])
      setError('')
      answered.current.clear()
      return
    }
    void refresh()
    const timer = window.setInterval(() => {
      if (document.visibilityState !== 'hidden') void refresh()
    }, POLL_MS)
    const onVisible = () => {
      if (document.visibilityState !== 'hidden') void refresh()
    }
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', onVisible)
    }
  }, [authenticated, refresh])

  // Answer one approval. A 404 means it was answered elsewhere or its run
  // ended: either way it is no longer waiting.
  const resolve = useCallback(async (id: string, decision: ApprovalDecision): Promise<boolean> => {
    try {
      await post(paths.approval(id), { decision })
    } catch (err) {
      if (!isStatus(err, 404)) {
        setError(`Could not answer the approval: ${errorText(err)}`)
        return false
      }
      setError('That approval was already answered, or its run ended.')
    }
    answered.current.add(id)
    setItems((prev) => prev.filter((item) => item.id !== id))
    return true
  }, [])

  return { items, error, refresh, resolve }
}
