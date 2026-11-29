// Full-screen sign-in and first-time setup, plus the prompt to replace the
// default password.
import { useState, type FormEvent, type ReactNode } from 'react'
import { assets } from '../api/paths'
import { generatePassword, readBootstrapTokenFromHash } from '../lib/session'
import { Button, Notice, TextField } from '../ui'
import type { AuthState } from './use-auth'

function AuthFrame({ title, children, onSubmit }: { title: string; children: ReactNode; onSubmit: () => void }) {
  const submit = (e: FormEvent) => {
    e.preventDefault()
    onSubmit()
  }
  return (
    <main className="auth">
      <form className="auth-card" onSubmit={submit} aria-label={title}>
        <div className="brand">
          <img src={assets.icon} alt="" width="28" height="28" />
          <span>MicroClaw</span>
        </div>
        <h1>{title}</h1>
        {children}
      </form>
    </main>
  )
}

export function LoginScreen({ auth }: { auth: AuthState }) {
  const [password, setPassword] = useState('')
  return (
    <AuthFrame title="Sign in" onSubmit={() => void auth.login(password)}>
      <p className="muted">Enter the operator password for this Server.</p>
      {auth.usingDefaultPassword ? (
        <Notice tone="warn">
          No custom password is set yet. The temporary default password is <code>helloworld</code>.
        </Notice>
      ) : null}
      <TextField
        label="Password"
        type="password"
        name="password"
        autoComplete="current-password"
        autoFocus
        value={password}
        onChange={setPassword}
      />
      {auth.message ? <Notice tone="danger">{auth.message}</Notice> : null}
      <Button variant="primary" type="submit" disabled={auth.busy}>
        {auth.busy ? 'Signing in…' : 'Sign in'}
      </Button>
    </AuthFrame>
  )
}

export function BootstrapScreen({ auth }: { auth: AuthState }) {
  const [token, setToken] = useState(() => readBootstrapTokenFromHash())
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [generated, setGenerated] = useState('')
  const generate = () => {
    const next = generatePassword()
    setPassword(next)
    setConfirm(next)
    setGenerated(next)
  }
  return (
    <AuthFrame title="Set operator password" onSubmit={() => void auth.bootstrap(token, password, confirm)}>
      <p className="muted">First-time setup: use the bootstrap token from the Server startup log.</p>
      <TextField label="Bootstrap token" help="Printed as x-bootstrap-token in the startup log." value={token} onChange={setToken} />
      <TextField label="Password" help="At least 8 characters." type="password" autoComplete="new-password" value={password} onChange={setPassword} />
      <TextField label="Confirm password" type="password" autoComplete="new-password" value={confirm} onChange={setConfirm} />
      {generated ? (
        <Notice tone="ok">
          Generated password: <code>{generated}</code>
        </Notice>
      ) : null}
      {auth.message ? <Notice tone="danger">{auth.message}</Notice> : null}
      <div className="row between">
        <Button onClick={generate} disabled={auth.busy}>Generate password</Button>
        <Button variant="primary" type="submit" disabled={auth.busy}>
          {auth.busy ? 'Applying…' : 'Set password'}
        </Button>
      </div>
    </AuthFrame>
  )
}

// New-password fields shared by the default-password prompt and the System page.
export function PasswordFields({ auth, onDone, cancel }: {
  auth: AuthState
  onDone?: () => void
  cancel?: ReactNode
}) {
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [done, setDone] = useState(false)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    setDone(false)
    const failure = await auth.changePassword(password, confirm)
    setBusy(false)
    if (failure) {
      setError(failure)
      return
    }
    setPassword('')
    setConfirm('')
    setDone(true)
    onDone?.()
  }

  return (
    <form className="stack" onSubmit={(e) => void submit(e)}>
      <TextField label="New password" help="At least 8 characters." type="password" autoComplete="new-password" value={password} onChange={setPassword} />
      <TextField label="Confirm password" type="password" autoComplete="new-password" value={confirm} onChange={setConfirm} />
      {error ? <Notice tone="danger">{error}</Notice> : null}
      {done ? <Notice tone="ok">Password updated.</Notice> : null}
      <div className="row end">
        {cancel}
        <Button variant="primary" type="submit" disabled={busy}>
          {busy ? 'Updating…' : 'Update password'}
        </Button>
      </div>
    </form>
  )
}

export function DefaultPasswordPrompt({ auth }: { auth: AuthState }) {
  return (
    <div className="modal" role="dialog" aria-modal="true" aria-labelledby="default-password-title">
      <div className="modal-card">
        <h2 id="default-password-title">Change the default password</h2>
        <p className="muted">
          You signed in with the default password <code>helloworld</code>. Set your own now, or skip and do it later
          from the System page.
        </p>
        <PasswordFields auth={auth} cancel={<Button onClick={auth.dismissPrompt}>Skip for now</Button>} />
      </div>
    </div>
  )
}
