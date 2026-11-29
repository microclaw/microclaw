// Draft model behind the Channels & Model forms: build a draft from the
// Server config, and turn the edited parts back into a config update.
//
// Only sections the operator touched are sent. Blank values mean "keep the
// current value" (the Server ignores empty strings and never echoes secrets).
import type { ConfigPayload } from '../api/types'
import { asObject } from '../lib/format'
import { CHANNELS, MAX_ACCOUNTS, defaultModelForProvider, type ChannelDef, type FieldDef } from './schema'

export type Values = Record<string, string>

export type AccountDraft = {
  id: string
  values: Values
  /** Secret keys that already have a stored value. */
  stored: Record<string, boolean>
}

export type ChannelDraft = {
  dirty: boolean
  enabled: boolean
  enabledTouched: boolean
  defaultAccount: string
  values: Values
  stored: Record<string, boolean>
  accounts: AccountDraft[]
}

export type ModelDraft = {
  dirty: boolean
  llm_provider: string
  model: string
  llm_base_url: string
  llm_user_agent: string
  api_key: string
  show_thinking: boolean
  embedding_provider: string
  embedding_api_key: string
  embedding_base_url: string
  embedding_model: string
  embedding_dim: string
}

export type ProfileDraft = {
  id: string
  provider: string
  api_key: string
  hasStoredKey: boolean
  llm_base_url: string
  llm_user_agent: string
  default_model: string
  show_thinking: boolean
}

export type WebDraft = {
  dirty: boolean
  enabled: boolean
  host: string
  port: string
  bot_username: string
}

export type ConfigDraft = {
  model: ModelDraft
  profiles: ProfileDraft[]
  profilesDirty: boolean
  web: WebDraft
  channels: Record<string, ChannelDraft>
  soulsDir: string
}

const text = (value: unknown): string => (value === null || value === undefined ? '' : String(value))
const isStoredSecret = (value: unknown): boolean => typeof value === 'string' && value.trim() !== ''

function draftValue(raw: unknown, def: FieldDef): string {
  if (def.kind === 'secret') return ''
  if (def.kind === 'bool') {
    if (typeof raw === 'boolean') return raw ? 'true' : 'false'
    const lowered = text(raw).trim().toLowerCase()
    if (['true', '1', 'yes'].includes(lowered)) return 'true'
    if (['false', '0', 'no'].includes(lowered)) return 'false'
    return ''
  }
  if (Array.isArray(raw)) return raw.join(',')
  if (def.kind === 'profile') return text(raw).trim()
  return text(raw)
}

function readFields(source: Record<string, unknown>, defs: FieldDef[]): { values: Values; stored: Record<string, boolean> } {
  const values: Values = {}
  const stored: Record<string, boolean> = {}
  for (const def of defs) {
    const raw = def.kind === 'profile' ? source.provider_preset ?? source.llm_provider : source[def.key]
    values[def.key] = draftValue(raw, def)
    if (def.kind === 'secret') stored[def.key] = isStoredSecret(raw)
  }
  return { values, stored }
}

function defaultAccountId(cfg: Record<string, unknown>): string {
  const explicit = text(cfg.default_account).trim()
  if (explicit) return explicit
  const keys = Object.keys(asObject(cfg.accounts)).sort()
  if (keys.includes('default')) return 'default'
  return keys[0] || 'main'
}

function channelDraft(def: ChannelDef, cfg: Record<string, unknown>, configured: boolean): ChannelDraft {
  const defaultAccount = defaultAccountId(cfg)
  const accounts: AccountDraft[] = []
  if (def.accountFields) {
    const entries = Object.entries(asObject(cfg.accounts))
      .filter(([, value]) => value && typeof value === 'object' && !Array.isArray(value))
      .sort(([a], [b]) => (a === defaultAccount ? -1 : b === defaultAccount ? 1 : a.localeCompare(b)))
      .slice(0, MAX_ACCOUNTS)
    for (const [id, value] of entries) {
      accounts.push({ id, ...readFields(value as Record<string, unknown>, def.accountFields) })
    }
    if (accounts.length === 0) accounts.push({ id: defaultAccount, ...readFields({}, def.accountFields) })
  }
  return {
    dirty: false,
    enabled: typeof cfg.enabled === 'boolean' ? cfg.enabled : configured,
    enabledTouched: false,
    defaultAccount,
    ...readFields(cfg, def.fields),
    accounts,
  }
}

function profilesFromConfig(config: ConfigPayload): ProfileDraft[] {
  const raw = asObject(config.provider_presets ?? config.llm_providers)
  return Object.entries(raw)
    .filter(([id]) => id.trim() && id.trim().toLowerCase() !== 'main')
    .map(([id, value]) => {
      const entry = asObject(value)
      return {
        id,
        provider: text(entry.provider).trim(),
        api_key: '',
        hasStoredKey: isStoredSecret(entry.api_key),
        llm_base_url: text(entry.llm_base_url),
        llm_user_agent: text(entry.llm_user_agent),
        default_model: text(entry.default_model),
        show_thinking: Boolean(entry.show_thinking),
      }
    })
    .sort((a, b) => a.id.localeCompare(b.id))
}

export function draftFromConfig(config: ConfigPayload): ConfigDraft {
  const channelsCfg = asObject(config.channels)
  const provider = text(config.llm_provider)
  const channels: Record<string, ChannelDraft> = {}
  for (const def of CHANNELS) {
    channels[def.name] = channelDraft(def, asObject(channelsCfg[def.name]), def.name in channelsCfg)
  }
  return {
    model: {
      dirty: false,
      llm_provider: provider,
      model: text(config.model) || defaultModelForProvider(provider || 'anthropic'),
      llm_base_url: text(config.llm_base_url),
      llm_user_agent: text(config.llm_user_agent),
      api_key: '',
      show_thinking: Boolean(config.show_thinking),
      embedding_provider: text(config.embedding_provider),
      embedding_api_key: '',
      embedding_base_url: text(config.embedding_base_url),
      embedding_model: text(config.embedding_model),
      embedding_dim: text(config.embedding_dim),
    },
    profiles: profilesFromConfig(config),
    profilesDirty: false,
    web: {
      dirty: false,
      enabled: Boolean(config.web_enabled),
      host: text(config.web_host) || '127.0.0.1',
      port: text(config.web_port ?? 10961),
      bot_username: text(asObject(channelsCfg.web).bot_username),
    },
    channels,
    soulsDir: text(config.souls_dir) || (text(config.data_dir).trim() ? `${text(config.data_dir).trim()}/souls` : ''),
  }
}

export function isDirty(draft: ConfigDraft): boolean {
  return draft.model.dirty || draft.profilesDirty || draft.web.dirty || Object.values(draft.channels).some((c) => c.dirty)
}

// --- provider profile references ---------------------------------------------

function eachProfileRef(draft: ConfigDraft, visit: (where: string, values: Values) => void): void {
  for (const def of CHANNELS) {
    const channel = draft.channels[def.name]
    if (!channel) continue
    if (def.fields.some((f) => f.kind === 'profile')) visit(`${def.name} channel`, channel.values)
    if (def.accountFields?.some((f) => f.kind === 'profile')) {
      for (const account of channel.accounts) visit(`${def.name}.${account.id || 'main'}`, account.values)
    }
  }
}

export function profileReferences(draft: ConfigDraft, profileId: string): string[] {
  const needle = profileId.trim().toLowerCase()
  const refs: string[] = []
  if (!needle) return refs
  eachProfileRef(draft, (where, values) => {
    if ((values.provider_preset || '').trim().toLowerCase() === needle) refs.push(where)
  })
  return refs
}

// Points every reference to `from` at `to` ('' = the main profile).
export function repointProfile(draft: ConfigDraft, from: string, to: string): ConfigDraft {
  const needle = from.trim().toLowerCase()
  if (!needle || needle === to.trim().toLowerCase()) return draft
  const fix = (values: Values): Values =>
    (values.provider_preset || '').trim().toLowerCase() === needle ? { ...values, provider_preset: to } : values
  const channels: Record<string, ChannelDraft> = {}
  for (const [name, channel] of Object.entries(draft.channels)) {
    const values = fix(channel.values)
    const accounts = channel.accounts.map((a) => {
      const next = fix(a.values)
      return next === a.values ? a : { ...a, values: next }
    })
    const changed = values !== channel.values || accounts.some((a, i) => a !== channel.accounts[i])
    channels[name] = changed ? { ...channel, values, accounts, dirty: true } : channel
  }
  return { ...draft, channels }
}

export function nextProfileId(profiles: ProfileDraft[], base = ''): string {
  const used = new Set(profiles.map((p) => p.id.trim().toLowerCase()))
  const stem = base.trim().toLowerCase()
  for (let i = stem ? 2 : 1; i < 10_000; i += 1) {
    const candidate = stem ? `${stem}-${i}` : `provider${i}`
    if (!used.has(candidate)) return candidate
  }
  return stem ? `${stem}-2` : 'provider1'
}

// --- encoding ------------------------------------------------------------------

function parseIntList(input: string, name: string): number[] {
  const trimmed = input.trim()
  if (!trimmed) return []
  let items: unknown[]
  if (trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(trimmed)
      if (!Array.isArray(parsed)) throw new Error('not an array')
      items = parsed
    } catch (err) {
      throw new Error(`${name} must be a valid JSON array of integers (${err instanceof Error ? err.message : String(err)})`)
    }
  } else {
    items = trimmed.split(',').map((part) => part.trim()).filter(Boolean)
  }
  const out: number[] = []
  for (const item of items) {
    const n = typeof item === 'number' ? item : /^-?\d+$/.test(String(item)) ? Number(item) : NaN
    if (!Number.isSafeInteger(n)) throw new Error(`${name} must be a CSV or JSON array of integers`)
    out.push(n)
  }
  return Array.from(new Set(out))
}

function encodeField(def: FieldDef, raw: string, name: string): unknown {
  const value = raw.trim()
  if (!value) return undefined
  switch (def.kind) {
    case 'bool':
      if (value !== 'true' && value !== 'false') throw new Error(`${name} must be true or false`)
      return def.asString ? value : value === 'true'
    case 'number':
      if (!/^\d+$/.test(value) || !Number.isSafeInteger(Number(value))) {
        throw new Error(`${name} must be a non-negative integer`)
      }
      return def.asString ? value : Number(value)
    case 'int-list': {
      const list = parseIntList(value, name)
      return list.length > 0 ? list : undefined
    }
    default:
      return value
  }
}

export function normalizeSoulPath(raw: string, soulsDir: string): string {
  const trimmed = raw.trim()
  if (!trimmed) return ''
  if (trimmed.includes('/') || trimmed.includes('\\')) return trimmed
  const base = soulsDir.trim().replace(/[\\/]+$/, '') || 'souls'
  return trimmed.toLowerCase().endsWith('.md') ? `${base}/${trimmed}` : `${base}/${trimmed}.md`
}

function encodeFields(defs: FieldDef[], values: Values, prefix: string, soulsDir: string): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const def of defs) {
    const name = `${prefix}.${def.key}`
    const encoded = def.kind === 'soul'
      ? normalizeSoulPath(values[def.key] || '', soulsDir) || undefined
      : encodeField(def, values[def.key] || '', name)
    if (encoded !== undefined) out[def.key] = encoded
  }
  return out
}

function channelPayload(def: ChannelDef, channel: ChannelDraft, soulsDir: string): Record<string, unknown> {
  const out: Record<string, unknown> = encodeFields(def.fields, channel.values, def.name, soulsDir)
  if (channel.enabledTouched) out.enabled = channel.enabled
  if (def.accountFields) {
    const defaultAccount = channel.defaultAccount.trim() || 'main'
    const accounts: Record<string, unknown> = {}
    for (const account of channel.accounts) {
      const id = account.id.trim() || 'main'
      const fields = encodeFields(def.accountFields, account.values, `${def.name}.${id}`, soulsDir)
      const keepsSecret = Object.values(account.stored).some(Boolean)
      if (Object.keys(fields).length === 0 && !keepsSecret && id !== defaultAccount) continue
      if (id in accounts) throw new Error(`Duplicate ${def.title} account id: ${id}`)
      accounts[id] = { enabled: true, ...fields }
    }
    if (Object.keys(accounts).length > 0) {
      out.default_account = defaultAccount
      out.accounts = accounts
    }
  }
  return out
}

function profilesPayload(profiles: ProfileDraft[]): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const profile of profiles) {
    const id = profile.id.trim().toLowerCase()
    if (!id) throw new Error('Every provider profile needs an id.')
    if (id === 'main') throw new Error('"main" is reserved for the global model settings.')
    if (id in out) throw new Error(`Duplicate provider profile id: ${id}`)
    // The Server replaces the profile map as a whole and never returns stored
    // keys, so a blank key here would erase the stored one.
    if (profile.hasStoredKey && !profile.api_key.trim()) {
      throw new Error(`Re-enter the API key for profile "${id}": saving profiles replaces them, and the stored key cannot be read back.`)
    }
    out[id] = {
      ...(profile.provider.trim() ? { provider: profile.provider.trim().toLowerCase() } : {}),
      ...(profile.api_key.trim() ? { api_key: profile.api_key.trim() } : {}),
      ...(profile.llm_base_url.trim() ? { llm_base_url: profile.llm_base_url.trim() } : {}),
      ...(profile.llm_user_agent.trim() ? { llm_user_agent: profile.llm_user_agent.trim() } : {}),
      ...(profile.default_model.trim() ? { default_model: profile.default_model.trim() } : {}),
      show_thinking: profile.show_thinking,
    }
  }
  return out
}

function modelPayload(model: ModelDraft): Record<string, unknown> {
  const provider = model.llm_provider.trim().toLowerCase()
  const apiKey = model.api_key.trim()
  const baseUrl = model.llm_base_url.trim()
  if (provider === 'openai-codex' && (apiKey || baseUrl)) {
    throw new Error('openai-codex ignores api_key and llm_base_url. Configure ~/.codex/auth.json and ~/.codex/config.toml.')
  }
  const out: Record<string, unknown> = {
    llm_provider: model.llm_provider.trim(),
    model: model.model.trim(),
    llm_user_agent: model.llm_user_agent.trim() || null,
    show_thinking: model.show_thinking,
    embedding_provider: model.embedding_provider.trim() || null,
    embedding_base_url: model.embedding_base_url.trim() || null,
    embedding_model: model.embedding_model.trim() || null,
    embedding_dim: model.embedding_dim.trim() ? Number(model.embedding_dim) : null,
  }
  if (model.embedding_dim.trim() && !/^\d+$/.test(model.embedding_dim.trim())) {
    throw new Error('embedding_dim must be a positive integer')
  }
  if (provider === 'custom') out.llm_base_url = baseUrl || null
  if (provider === 'openai-codex') {
    out.llm_base_url = null
    out.api_key = ''
  } else if (apiKey) {
    out.api_key = apiKey
  }
  if (model.embedding_api_key.trim()) out.embedding_api_key = model.embedding_api_key.trim()
  return out
}

// The body for the config update. Throws an Error with an operator-facing
// message when a value does not validate.
export function buildUpdate(draft: ConfigDraft): Record<string, unknown> {
  const payload: Record<string, unknown> = {}
  if (draft.model.dirty) Object.assign(payload, modelPayload(draft.model))
  if (draft.profilesDirty) payload.provider_presets = profilesPayload(draft.profiles)
  if (draft.web.dirty) {
    const port = Number(draft.web.port)
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('web_port must be between 1 and 65535')
    payload.web_enabled = draft.web.enabled
    payload.web_host = draft.web.host.trim() || '127.0.0.1'
    payload.web_port = port
    if (draft.web.bot_username.trim()) payload.web_bot_username = draft.web.bot_username.trim()
  }
  const channelConfigs: Record<string, unknown> = {}
  for (const def of CHANNELS) {
    const channel = draft.channels[def.name]
    if (!channel?.dirty) continue
    const body = channelPayload(def, channel, draft.soulsDir)
    if (Object.keys(body).length > 0) channelConfigs[def.name] = body
  }
  if (Object.keys(channelConfigs).length > 0) payload.channel_configs = channelConfigs
  return payload
}
