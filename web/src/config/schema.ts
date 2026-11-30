// Declarative channel forms for the Channels & Model page.
//
// CHANNELS is the one list of channels in the console: every channel the
// Server can run, in the Server's order. The page, the
// draft model and the save payload all iterate it; the browser tests compare
// it with the Server's generated capability matrix.
//
// `fields` are written to `channels.<name>.<key>`; `accountFields` to
// `channels.<name>.accounts.<id>.<key>`. To add a channel, append an entry —
// the page renders it without further code.

export type FieldKind =
  | 'text'
  | 'secret'
  | 'bool'
  | 'number'
  /** Numeric platform ids (Discord snowflakes, Telegram chat ids). They do
   * not fit a JS number, so they are read and sent as strings of digits. */
  | 'id-list'
  | 'profile'
  | 'soul'
  /** A shell command line, or a JSON array of strings run without a shell. */
  | 'command'

export type FieldDef = {
  /** YAML key. */
  key: string
  help?: string
  placeholder?: string
  kind?: FieldKind
  /** A new account cannot be saved without it. */
  required?: boolean
}

export type ChannelDef = {
  name: string
  title: string
  steps: string[]
  hint?: string
  fields: FieldDef[]
  /** Present for channels that run one or more accounts. */
  accountFields?: FieldDef[]
  /**
   * `bots`: at least one account and a `default_account`. `named`: zero or
   * more accounts whose name is part of the channel's address (webhook).
   */
  accounts?: 'bots' | 'named'
  /** Allowed account names, when the channel restricts them. */
  accountNamePattern?: RegExp
  /** Checks one account before saving; returns the problem, if any. */
  checkAccount?: (values: Record<string, string>, stored: Record<string, boolean>) => string | undefined
  /** Rendered by its own section (the Web channel's settings are top-level keys). */
  custom?: boolean
}

const profile = (help: string): FieldDef => ({ key: 'provider_preset', kind: 'profile', help })
const soul: FieldDef = { key: 'soul_path', kind: 'soul', help: 'Soul file for this account.' }
const username = (help = 'Bot username override for this channel.'): FieldDef => ({ key: 'bot_username', help })

export const MAX_ACCOUNTS = 10

export const CHANNELS: ChannelDef[] = [
  {
    name: 'telegram',
    title: 'Telegram',
    steps: [
      'Open Telegram and chat with @BotFather.',
      'Run /newbot, set a name and a username ending in "bot".',
      'Paste the bot token below.',
      'In groups, mention the bot to trigger replies.',
    ],
    fields: [
      profile('Channel-level LLM provider profile.'),
      { key: 'allowed_user_ids', kind: 'id-list', placeholder: '123,456', help: 'Allowlist of user ids (CSV or JSON array). Merged with each account\'s list.' },
    ],
    accounts: 'bots',
    accountFields: [
      { key: 'bot_token', kind: 'secret', placeholder: '123456:ABC…', help: 'BotFather token.' },
      username('Telegram username without @, used as the group mention trigger.'),
      profile('LLM provider profile for this bot.'),
      soul,
      { key: 'allowed_user_ids', kind: 'id-list', placeholder: '123,456', help: 'Private-chat allowlist for this bot (CSV or JSON array).' },
    ],
  },
  {
    name: 'discord',
    title: 'Discord',
    steps: [
      'Create an application and bot in the Discord Developer Portal.',
      'Enable Message Content Intent under Bot settings.',
      'Invite the bot with: bot, View Channels, Send Messages, Read Message History.',
      'Paste the bot token below.',
    ],
    fields: [profile('Channel-level LLM provider profile.')],
    accounts: 'bots',
    accountFields: [
      { key: 'bot_token', kind: 'secret', placeholder: 'MTA…', help: 'Discord bot token.' },
      { key: 'allowed_channels', kind: 'id-list', placeholder: '1234567890', help: 'Only these channel ids can trigger the bot (CSV).' },
      username(),
      profile('LLM provider profile for this bot.'),
    ],
  },
  {
    name: 'slack',
    title: 'Slack',
    steps: [
      'Create an app at api.slack.com/apps.',
      'Enable Socket Mode and create an app-level token (xapp-).',
      'Add bot scopes: chat:write, channels:history, groups:history, im:history, mpim:history, app_mentions:read.',
      'Install to the workspace and copy the Bot User OAuth Token (xoxb-).',
      'Subscribe to: message.channels, message.groups, message.im, message.mpim, app_mention.',
    ],
    hint: 'Required: bot token and app token.',
    fields: [],
    accounts: 'bots',
    accountFields: [
      { key: 'bot_token', kind: 'secret', placeholder: 'xoxb-…', help: 'Bot User OAuth Token.' },
      { key: 'app_token', kind: 'secret', placeholder: 'xapp-…', help: 'App-level token for Socket Mode.' },
      username(),
      profile('LLM provider profile for this account.'),
      { key: 'capture_unmentioned_images', kind: 'bool', help: 'Capture inbound images without an @mention in group channels.' },
      { key: 'inbound_image_max_mb', kind: 'number', placeholder: '20', help: 'Max inbound image size in MB.' },
      soul,
    ],
  },
  {
    name: 'feishu',
    title: 'Feishu / Lark',
    steps: [
      'Create a custom app on the Feishu Open Platform (or Lark Developer).',
      'Copy the App ID and App Secret from Credentials.',
      'Add permissions: im:message, im:message:send_as_bot, im:resource.',
      'Enable Long Connection mode (recommended) or configure a webhook URL.',
      'Subscribe to event: im.message.receive_v1.',
    ],
    hint: 'Required: App ID and App Secret. Domain is "feishu" (China) or "lark" (international).',
    fields: [],
    accounts: 'bots',
    accountFields: [
      { key: 'app_id', placeholder: 'cli_xxx', help: 'App ID.' },
      { key: 'app_secret', kind: 'secret', help: 'App Secret.' },
      { key: 'domain', placeholder: 'feishu', help: '"feishu", "lark", or a custom base URL.' },
      username(),
      profile('LLM provider profile for this account.'),
      { key: 'topic_mode', kind: 'bool', help: 'Reply in topics.' },
      { key: 'show_progress', kind: 'bool', help: 'Progress updates in topic mode.' },
      soul,
    ],
  },
  {
    name: 'web',
    title: 'Web',
    steps: [],
    fields: [],
    custom: true,
  },
  {
    name: 'webhook',
    title: 'Webhook (custom bridge)',
    steps: [
      'Add an account; its name is part of the inbound URL.',
      'Your bridge POSTs each message as JSON to /api/v1/channels/webhook/<account>/messages with "Authorization: Bearer <token>".',
      'Replies leave through outbound_url (a JSON POST) or outbound_command (message in the environment and on stdin). Set exactly one.',
      'Save, then restart MicroClaw.',
    ],
    hint: 'This channel replaces the DingTalk, QQ, WhatsApp, Signal, Nostr and Email bridges of 0.31, and the Weixin and IRC channels removed in 1.1.1.',
    fields: [],
    accounts: 'named',
    accountNamePattern: /^[A-Za-z0-9_-]{1,64}$/,
    accountFields: [
      { key: 'token', kind: 'secret', required: true, help: 'Required. The bridge sends it as a Bearer token on every inbound POST.' },
      { key: 'outbound_url', placeholder: 'https://bridge.example/reply', help: 'Replies are POSTed here as JSON.' },
      { key: 'outbound_token', kind: 'secret', help: 'Optional Bearer token sent with outbound POSTs.' },
      { key: 'outbound_command', kind: 'command', placeholder: '/usr/local/bin/send-reply', help: 'Alternative to the URL. A command line (run with sh -c) or a JSON array of arguments (run directly).' },
      { key: 'allowed_senders', placeholder: 'alice,bob', help: 'Only these sender ids are answered (CSV). Blank allows everyone the bridge forwards.' },
      { key: 'max_text_len', kind: 'number', placeholder: 'no limit', help: 'Split replies into parts of at most this many bytes.' },
      username(),
      { key: 'model', placeholder: 'gpt-5.2', help: 'Model override for this account.' },
      { key: 'enabled', kind: 'bool', help: 'false keeps the account in the file but stops it.' },
    ],
    checkAccount: (values) => {
      const url = (values.outbound_url || '').trim()
      const command = (values.outbound_command || '').trim()
      if (url && command) return 'set either outbound_url or outbound_command, not both'
      if (!url && !command) return 'set outbound_url or outbound_command so replies can leave'
      if (url && !/^https?:\/\//.test(url)) return 'outbound_url must be an http(s) URL'
      return undefined
    },
  },
]

export const PROVIDER_SUGGESTIONS = [
  'anthropic', 'openai', 'openai-codex', 'ollama', 'openrouter', 'google', 'deepseek', 'aliyun-bailian',
  'alibaba', 'moonshot', 'mistral', 'azure', 'bedrock', 'zhipu', 'minimax', 'cohere', 'tencent', 'xai',
  'nvidia', 'huggingface', 'together', 'custom',
]

export const MODEL_SUGGESTIONS: Record<string, string[]> = {
  anthropic: ['claude-sonnet-4-5-20250929', 'claude-opus-4-1-20250805', 'claude-3-7-sonnet-latest'],
  openai: ['gpt-5.2'],
  'openai-codex': ['gpt-5.3-codex'],
  ollama: ['llama3.2', 'qwen2.5', 'deepseek-r1'],
  openrouter: ['openai/gpt-5', 'anthropic/claude-sonnet-4-5', 'google/gemini-2.5-pro'],
  deepseek: ['deepseek-chat', 'deepseek-reasoner'],
  google: ['gemini-2.5-pro', 'gemini-2.5-flash'],
  'aliyun-bailian': ['qwen3.5-plus', 'qwen3-max', 'qwen-plus-latest'],
  nvidia: ['meta/llama-3.3-70b-instruct', 'meta/llama-3.1-70b-instruct'],
}

export function defaultModelForProvider(provider: string): string {
  return MODEL_SUGGESTIONS[provider.trim().toLowerCase()]?.[0] ?? 'gpt-5.2'
}
