// Fetch wrapper for the Server API: same-origin cookies, CSRF header, and
// errors normalised to ApiError. Paths come from ./paths.

export class ApiError extends Error {
  status: number

  constructor(message: string, status: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

export function errorText(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

export function isStatus(err: unknown, status: number): boolean {
  return err instanceof ApiError && err.status === status
}

function readCookie(name: string): string {
  const prefix = `${encodeURIComponent(name)}=`
  for (const item of document.cookie ? document.cookie.split('; ') : []) {
    if (item.startsWith(prefix)) return decodeURIComponent(item.slice(prefix.length))
  }
  return ''
}

export function makeHeaders(options: RequestInit = {}): Record<string, string> {
  const headers: Record<string, string> = { ...(options.headers as Record<string, string> | undefined) }
  const has = (key: string) => Object.keys(headers).some((k) => k.toLowerCase() === key)
  if (options.body && !has('content-type')) headers['Content-Type'] = 'application/json'
  // The Server validates CSRF by scope (including some admin GETs), so send
  // the token whenever the cookie exists.
  const csrf = readCookie('mc_csrf')
  if (csrf && !has('x-csrf-token')) headers['x-csrf-token'] = csrf
  return headers
}

// Error bodies are JSON on some routes and plain text on others.
async function errorMessage(res: Response): Promise<string> {
  const text = await res.text().catch(() => '')
  try {
    const data = JSON.parse(text) as Record<string, unknown>
    const message = data.error || data.message
    if (message) return String(message)
  } catch {
    // plain text body
  }
  return text.trim() || `HTTP ${res.status}`
}

export async function api<T = Record<string, unknown>>(path: string, options: RequestInit = {}): Promise<T> {
  const res = await fetch(path, { ...options, headers: makeHeaders(options), credentials: 'same-origin' })
  if (!res.ok) throw new ApiError(await errorMessage(res), res.status)
  return (await res.json().catch(() => ({}))) as T
}

export function post<T = Record<string, unknown>>(path: string, body?: unknown, options: RequestInit = {}): Promise<T> {
  return api<T>(path, {
    ...options,
    method: 'POST',
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  })
}

export function send<T = Record<string, unknown>>(method: 'PUT' | 'PATCH' | 'DELETE', path: string, body?: unknown): Promise<T> {
  return api<T>(path, { method, ...(body === undefined ? {} : { body: JSON.stringify(body) }) })
}

// Opens a streaming GET (SSE). The caller reads the body with parseSseFrames.
export async function openStream(path: string, signal: AbortSignal): Promise<Response> {
  const res = await fetch(path, {
    headers: makeHeaders(),
    credentials: 'same-origin',
    cache: 'no-store',
    signal,
  })
  if (!res.ok) throw new ApiError(await errorMessage(res), res.status)
  return res
}
