// Declarative channel forms for the Channels & Model page.
//
// `fields` are written to `channels.<name>.<key>`; `accountFields` to
// `channels.<name>.accounts.<id>.<key>`. To add a channel, append an entry —
// the page renders it without further code.

export type FieldKind = 'text' | 'secret' | 'bool' | 'number' | 'int-list' | 'profile' | 'soul'

export type FieldDef = {
  /** YAML key. */
  key: string
  help?: string
  placeholder?: string
  kind?: FieldKind
  /** Send bool/number values as the strings the channel's config expects. */
  asString?: boolean
}

export type ChannelDef = {
  name: string
  title: string
  steps: string[]
  hint?: string
  fields: FieldDef[]
  /** Present for channels that run one or more bot accounts. */
  accountFields?: FieldDef[]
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
      { key: 'allowed_user_ids', kind: 'int-list', placeholder: '123,456', help: 'Allowlist of user ids (CSV or JSON array). Merged with each account\'s list.' },
    ],
    accountFields: [
      { key: 'bot_token', kind: 'secret', placeholder: '123456:ABC…', help: 'BotFather token.' },
      username('Telegram username without @, used as the group mention trigger.'),
      profile('LLM provider profile for this bot.'),
      soul,
      { key: 'allowed_user_ids', kind: 'int-list', placeholder: '123,456', help: 'Private-chat allowlist for this bot (CSV or JSON array).' },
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
    accountFields: [
      { key: 'bot_token', kind: 'secret', placeholder: 'MTA…', help: 'Discord bot token.' },
      { key: 'allowed_channels', kind: 'int-list', placeholder: '1234567890', help: 'Only these channel ids can trigger the bot (CSV).' },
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
    name: 'weixin',
    title: 'Weixin',
    steps: [
      'Enable Weixin, then log in once per account.',
      'Run `microclaw weixin login` (or `microclaw weixin login --account ops`).',
      'Configure webhook forwarding only if you relay inbound traffic externally.',
    ],
    hint: 'Native polling works after login.',
    fields: [
      { key: 'webhook_path', placeholder: '/weixin/messages', help: 'Inbound webhook path override.' },
      { key: 'webhook_token', kind: 'secret', help: 'Channel-level webhook token.' },
      { key: 'allowed_user_ids', placeholder: 'alice@im.wechat,bob@im.wechat', help: 'Channel-level allowlist (CSV).' },
      { key: 'model', placeholder: 'gpt-5.2', help: 'Channel-level model override.' },
      { key: 'base_url', placeholder: 'https://ilinkai.weixin.qq.com', help: 'Weixin API base URL.' },
      { key: 'cdn_base_url', placeholder: 'https://novac2c.cdn.weixin.qq.com/c2c', help: 'Weixin CDN base URL.' },
    ],
    accountFields: [
      { key: 'allowed_user_ids', placeholder: 'alice@im.wechat', help: 'Per-account allowlist (CSV).' },
      { key: 'webhook_token', kind: 'secret', help: 'Per-account webhook token.' },
      username(),
      { key: 'model', placeholder: 'gpt-5.2', help: 'Per-account model override.' },
      { key: 'base_url', help: 'Per-account API base URL.' },
      { key: 'cdn_base_url', help: 'Per-account CDN base URL.' },
      soul,
    ],
  },
  {
    name: 'irc',
    title: 'IRC',
    steps: [
      'Set the server and nick.',
      'List channels comma-separated, for example #general,#bot.',
      'Use the TLS fields for secure endpoints.',
    ],
    fields: [
      { key: 'server', placeholder: 'irc.libera.chat', help: 'Server hostname.' },
      { key: 'port', kind: 'number', asString: true, placeholder: '6697', help: 'Usually 6667, or 6697 with TLS.' },
      { key: 'nick', placeholder: 'microclaw', help: 'Bot nickname.' },
      { key: 'username', help: 'Defaults to the nick.' },
      { key: 'real_name', help: 'Real name / gecos field.' },
      { key: 'channels', placeholder: '#general,#bot', help: 'Comma-separated channels to join.' },
      { key: 'password', kind: 'secret', help: 'Server password.' },
      { key: 'mention_required', kind: 'bool', asString: true, help: 'Require a mention before replying in channels.' },
      { key: 'tls', kind: 'bool', asString: true, help: 'Connect with TLS.' },
      { key: 'tls_server_name', help: 'TLS SNI name. Defaults to the server.' },
      { key: 'tls_danger_accept_invalid_certs', kind: 'bool', asString: true, help: 'Accept invalid certificates. Testing only.' },
      profile('LLM provider profile for IRC.'),
    ],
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
