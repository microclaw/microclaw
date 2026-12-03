// Every backend path the Web UI talks to lives here, and nowhere else.
//
// The Server serves its operator API under `/api/v1` (route map:
// docs/operations/api-v1-route-map.md). Do not write a literal "/api/..."
// string outside this file.

export const API_PREFIX = '/api/v1'

function q(params: Record<string, string | number | undefined | null>): string {
  const search = new URLSearchParams()
  for (const [key, value] of Object.entries(params)) {
    if (value === undefined || value === null || value === '') continue
    search.set(key, String(value))
  }
  const text = search.toString()
  return text ? `?${text}` : ''
}

const seg = (value: string | number) => encodeURIComponent(String(value))

export type TaskAction = 'pause' | 'resume' | 'cancel'

export const paths = {
  // --- status -----------------------------------------------------------
  health: () => `${API_PREFIX}/health`,

  // --- auth -------------------------------------------------------------
  authStatus: () => `${API_PREFIX}/auth/status`,
  authLogin: () => `${API_PREFIX}/auth/login`,
  authLogout: () => `${API_PREFIX}/auth/logout`,
  authPassword: () => `${API_PREFIX}/auth/password`,
  apiKeys: () => `${API_PREFIX}/auth/api_keys`,
  apiKey: (id: number) => `${API_PREFIX}/auth/api_keys/${seg(id)}`,
  apiKeyRotate: (id: number) => `${API_PREFIX}/auth/api_keys/${seg(id)}/rotate`,

  // --- device pairing -----------------------------------------------------
  pairingCodes: () => `${API_PREFIX}/pairing/codes`,
  pairingDevices: () => `${API_PREFIX}/pairing/devices`,
  pairingDevice: (id: number) => `${API_PREFIX}/pairing/devices/${seg(id)}`,

  // --- config -------------------------------------------------------------
  config: () => `${API_PREFIX}/config`,
  configSelfCheck: () => `${API_PREFIX}/config/self_check`,
  skills: () => `${API_PREFIX}/skills`,
  skillToggle: (name: string, enable: boolean) => `${API_PREFIX}/skills/${seg(name)}/${enable ? 'enable' : 'disable'}`,

  // --- sessions and chat --------------------------------------------------
  sessions: () => `${API_PREFIX}/sessions`,
  history: (sessionKey: string, limit = 200) =>
    `${API_PREFIX}/sessions/history${q({ session_key: sessionKey, limit })}`,
  resetSession: () => `${API_PREFIX}/sessions/reset`,
  deleteSession: () => `${API_PREFIX}/sessions/delete`,
  sendStream: () => `${API_PREFIX}/chat/stream`,
  stream: (runId: string) => `${API_PREFIX}/runs/${seg(runId)}/events`,
  runCancel: (runId: string) => `${API_PREFIX}/runs/${seg(runId)}/cancel`,

  // --- scheduled tasks ----------------------------------------------------
  tasks: (status?: string) => `${API_PREFIX}/tasks${q({ status })}`,
  task: (id: number) => `${API_PREFIX}/tasks/${seg(id)}`,
  taskRuns: (id: number) => `${API_PREFIX}/tasks/${seg(id)}/runs`,
  taskAction: (id: number, action: TaskAction) => `${API_PREFIX}/tasks/${seg(id)}/${action}`,

  // --- approvals ----------------------------------------------------------
  approvals: () => `${API_PREFIX}/approvals`,
  approval: (id: string) => `${API_PREFIX}/approvals/${seg(id)}`,

  // --- usage ----------------------------------------------------------------
  usage: (sessionKey: string) => `${API_PREFIX}/usage${q({ session_key: sessionKey })}`,
  usageSummary: (sessionKey?: string) => `${API_PREFIX}/usage/summary${q({ session_key: sessionKey })}`,

  // --- audit ----------------------------------------------------------------
  auditToolCalls: (filter: { sender?: string; tool?: string; outcome?: string; before_id?: number; limit?: number } = {}) =>
    `${API_PREFIX}/audit/tool-calls${q(filter)}`,

  // --- memory -----------------------------------------------------------------
  memories: (params: { q?: string; category?: string; include_archived?: boolean; limit?: number; offset?: number } = {}) =>
    `${API_PREFIX}/memory${q({
      q: params.q,
      category: params.category,
      include_archived: params.include_archived ? 'true' : undefined,
      limit: params.limit,
      offset: params.offset,
    })}`,
  memory: (id: number) => `${API_PREFIX}/memory/${seg(id)}`,
  memoryCompactions: (limit = 10) => `${API_PREFIX}/memory/compactions${q({ limit })}`,
  memoryCompaction: (id: number) => `${API_PREFIX}/memory/compactions/${seg(id)}`,
  // --- inner life (1.2) -------------------------------------------------------
  dreams: (limit = 10) => `${API_PREFIX}/memory/dreams${q({ limit })}`,
  dreamUndo: (id: number) => `${API_PREFIX}/memory/dreams/${seg(id)}/undo`,
  agenda: (includeClosed = false) => `${API_PREFIX}/agenda${q({ include_closed: includeClosed ? 'true' : undefined })}`,
  agendaItem: (id: number) => `${API_PREFIX}/agenda/${seg(id)}`,
  proactiveLogs: (limit = 20) => `${API_PREFIX}/proactive/logs${q({ limit })}`,
  roles: (chatId?: number) => `${API_PREFIX}/roles${q({ chat_id: chatId })}`,
  chatRole: (chatId: number) => `${API_PREFIX}/chats/${seg(chatId)}/role`,
} as const

// Static assets served next to the bundle (not part of the versioned API).
export const assets = {
  icon: '/icon.png',
} as const
