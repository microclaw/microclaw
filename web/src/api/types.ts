// Response and payload shapes of the Server API used by the Web UI.

export type ConfigPayload = Record<string, unknown>

export type AuthStatus = {
  authenticated?: boolean
  has_password?: boolean
  using_default_password?: boolean
}

export type HealthResponse = { version?: string }

export type SessionItem = {
  session_key: string
  label: string
  chat_id: number
  chat_type: string
  last_message_time?: string
  last_message_preview?: string | null
}

export type BackendMessage = {
  id?: string
  sender_name?: string
  content?: string
  is_from_bot?: boolean
  timestamp?: string
}

export type ConfigWarning = { code?: string; severity?: string; message?: string }

export type SecurityPosture = {
  sandbox_mode?: string
  sandbox_runtime_available?: boolean
  sandbox_backend?: string
  execution_policies?: { tool?: string; risk?: string; policy?: string }[]
  mount_allowlist?: { path?: string; exists?: boolean; has_entries?: boolean } | null
}

export type ConfigSelfCheck = {
  risk_level?: string
  warning_count?: number
  warnings?: ConfigWarning[]
  security_posture?: SecurityPosture
}

export type ConfigResponse = {
  config?: ConfigPayload
  path?: string
  soul_files?: string[]
}

export type TaskView = {
  id: number
  chat_id: number
  prompt: string
  schedule_type: string
  schedule_value: string
  timezone: string
  status: string
  next_run: string
  next_run_in?: string | null
  last_run?: string | null
  created_at: string
  cadence: string
  run_count: number
  max_runs?: number | null
  not_after?: string | null
  has_contract: boolean
  /** `agent` (a model turn over `prompt`) or `exec` (a shell command, no model call). */
  kind?: string
  /** The shell command of an `exec` task. */
  command?: string | null
  consecutive_failures?: number
}

export type TaskRun = {
  id: number
  started_at: string
  finished_at?: string | null
  duration_ms: number
  success: boolean
  result_summary?: string | null
  /** `running`, `succeeded` or `failed`. */
  status?: string
  /** `none`, `pending`, `delivered` or `delivery_failed`. */
  delivery_status?: string
  error?: string | null
  kind?: string
  input_tokens?: number
  output_tokens?: number
  llm_requests?: number
}

// Body of the create-task route; the update route takes a subset.
export type TaskWrite = {
  session_key?: string
  chat_id?: number
  kind?: 'agent' | 'exec'
  prompt?: string
  command?: string
  schedule_type?: 'cron' | 'once'
  schedule_value?: string
  timezone?: string
  max_runs?: number | null
}

// One in-run approval waiting for the operator (approvals route).
export type ApprovalItem = {
  id: string
  session_key: string
  chat_id: number
  channel: string
  tool: string
  summary?: string
  preview?: string | null
  created_at?: string
  options?: { value: string; label: string }[]
}

export type ApprovalDecision = 'approve' | 'always' | 'deny'

export type ApiKeyRecord = {
  id: number
  label: string
  prefix: string
  created_at?: string | null
  revoked_at?: string | null
  expires_at?: string | null
  last_used_at?: string | null
  scopes?: string[]
}

export type ApiKeyIssued = {
  api_key?: string
  prefix?: string
  scopes?: string[]
  expires_at?: string | null
}

export type PairedDevice = {
  id: number
  device_id: string
  label: string
  platform?: string | null
  prefix: string
  created_at?: string | null
  last_seen_at?: string | null
  revoked_at?: string | null
  scopes?: string[]
}

export type SkillItem = { name: string; description?: string; enabled?: boolean }

export type UsageResponse = {
  report?: string
  memory_observability?: { total?: number; active?: number; archived?: number } | null
}

export const DOCS_BASE = 'https://microclaw.org/docs'

export function warningDocUrl(code?: string): string {
  switch (code) {
    case 'sandbox_disabled':
    case 'sandbox_runtime_unavailable':
    case 'sandbox_mount_allowlist_missing':
      return `${DOCS_BASE}/configuration#sandbox`
    case 'auth_password_not_configured':
    case 'web_host_not_loopback':
      return `${DOCS_BASE}/permissions`
    case 'web_rate_limit_too_high':
    case 'web_inflight_limit_too_high':
    case 'web_rate_window_too_small_for_limit':
    case 'web_session_idle_ttl_too_low':
      return `${DOCS_BASE}/configuration#web`
    case 'hooks_max_input_bytes_too_high':
    case 'hooks_max_output_bytes_too_high':
      return `${DOCS_BASE}/hooks`
    case 'otlp_enabled_without_endpoint':
    case 'otlp_queue_capacity_low':
    case 'otlp_retry_attempts_too_low':
      return `${DOCS_BASE}/observability`
    default:
      return `${DOCS_BASE}/configuration`
  }
}
