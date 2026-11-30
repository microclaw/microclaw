// Operator sign-in state: password status, login, first-time bootstrap,
// the "change the default password" prompt, and sign-out.
import { useCallback, useEffect, useState } from 'react'
import { api, errorText, isStatus, post } from '../api/client'
import { paths } from '../api/paths'
import type { AuthStatus } from '../api/types'
import { clearBootstrapTokenFromHash } from '../lib/session'

export const MIN_PASSWORD_LENGTH = 8

export function validatePassword(password: string, confirm: string): string {
  if (password.length < MIN_PASSWORD_LENGTH) return `Password must be at least ${MIN_PASSWORD_LENGTH} characters.`
  if (password !== confirm) return 'Passwords do not match.'
  return ''
}

export type AuthState = ReturnType<typeof useAuth>

export function useAuth() {
  const [ready, setReady] = useState(false)
  const [hasPassword, setHasPassword] = useState(false)
  const [authenticated, setAuthenticated] = useState(false)
  const [usingDefaultPassword, setUsingDefaultPassword] = useState(false)
  const [promptOpen, setPromptOpen] = useState(false)
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)

  const refresh = useCallback(async (): Promise<AuthStatus> => {
    try {
      const data = await api<AuthStatus>(paths.authStatus())
      setHasPassword(Boolean(data.has_password))
      setAuthenticated(Boolean(data.authenticated))
      setUsingDefaultPassword(Boolean(data.using_default_password))
      if (data.authenticated) setMessage('')
      // Offer to replace the default password right after signing in with it.
      setPromptOpen(
        Boolean(data.authenticated && data.using_default_password) && !passwordPromptSkipped(),
      )
      return data
    } finally {
      setReady(true)
    }
  }, [])

  useEffect(() => {
    refresh().catch((err) => setMessage(errorText(err)))
  }, [refresh])

  const lock = useCallback((text = 'Authentication required. Please sign in.') => {
    setAuthenticated(false)
    setMessage(text)
  }, [])

  const login = useCallback(async (password: string): Promise<boolean> => {
    const value = password.trim()
    if (!value) {
      setMessage('Please enter your password.')
      return false
    }
    setBusy(true)
    setMessage('')
    try {
      await post(paths.authLogin(), { password: value })
      await refresh()
      return true
    } catch (err) {
      if (isStatus(err, 401)) {
        setMessage('Password is incorrect. Try again, or reset it with `microclaw web password-generate`.')
      } else if (isStatus(err, 429)) {
        setMessage('Too many login attempts. Please wait and retry.')
      } else {
        setMessage(errorText(err))
      }
      return false
    } finally {
      setBusy(false)
    }
  }, [refresh])

  // First-time setup: no password exists yet, the bootstrap token from the
  // startup log authorises setting one.
  const bootstrap = useCallback(async (token: string, password: string, confirm: string): Promise<boolean> => {
    if (!token.trim()) {
      setMessage('Bootstrap token is required.')
      return false
    }
    const invalid = validatePassword(password.trim(), confirm.trim())
    if (invalid) {
      setMessage(invalid)
      return false
    }
    setBusy(true)
    setMessage('')
    try {
      await post(paths.authPassword(), { password: password.trim() }, { headers: { 'x-bootstrap-token': token.trim() } })
      clearBootstrapTokenFromHash()
    } catch (err) {
      setMessage(isStatus(err, 401)
        ? 'Bootstrap token is invalid or expired. Copy the latest token from the startup log.'
        : errorText(err))
      setBusy(false)
      return false
    }
    setBusy(false)
    return login(password)
  }, [login])

  // Change the password of the signed-in operator. Returns an error message,
  // or '' on success.
  const changePassword = useCallback(async (password: string, confirm: string): Promise<string> => {
    const invalid = validatePassword(password.trim(), confirm.trim())
    if (invalid) return invalid
    try {
      await post(paths.authPassword(), { password: password.trim() })
      await refresh()
      return ''
    } catch (err) {
      return errorText(err)
    }
  }, [refresh])

  const logout = useCallback(async () => {
    try {
      await post(paths.authLogout())
    } catch {
      // The session is dropped locally either way.
    }
    await refresh().catch(() => setAuthenticated(false))
    setMessage('Signed out. Please sign in again.')
  }, [refresh])

  return {
    ready,
    hasPassword,
    authenticated,
    usingDefaultPassword,
    promptOpen,
    dismissPrompt: () => {
      skipPasswordPrompt()
      setPromptOpen(false)
    },
    message,
    busy,
    lock,
    login,
    bootstrap,
    changePassword,
    logout,
  }
}

// "Skip for now" on the default-password prompt is remembered in this browser,
// so the prompt does not come back on every reload. The System page keeps
// saying the default password is in use until one is set.
const PROMPT_SKIPPED_KEY = 'microclaw.defaultPasswordPromptSkipped'

function passwordPromptSkipped(): boolean {
  try {
    return window.localStorage.getItem(PROMPT_SKIPPED_KEY) === '1'
  } catch {
    return false
  }
}

function skipPasswordPrompt(): void {
  try {
    window.localStorage.setItem(PROMPT_SKIPPED_KEY, '1')
  } catch {
    // Private mode or storage disabled: the prompt simply comes back.
  }
}
