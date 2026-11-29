import { readFileSync } from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import type { Page } from '@playwright/test'
import { test, expect } from '../fixtures/test'
import { apiPath, expectNoHorizontalOverflow, openPage, signIn } from '../fixtures/console'

const CONFIG = apiPath('/config')
const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..', '..')

// Save and wait for the Server's answer; returns the request body.
async function save(page: Page): Promise<Record<string, any>> {
  const put = page.waitForResponse((res) => res.request().method() === 'PUT' && new URL(res.url()).pathname === CONFIG)
  await page.getByTestId('save-bar').getByRole('button', { name: 'Save' }).click()
  const response = await put
  expect(response.status(), await response.text()).toBe(200)
  await expect(page.getByTestId('save-status')).toContainText('Saved.')
  return response.request().postDataJSON()
}

async function reloadChannels(page: Page) {
  await page.reload()
  await page.getByRole('button', { name: 'Skip for now' }).click()
  await expect(page.getByTestId('channels-card')).toBeVisible()
}

test('lists exactly the channels the Server supports, with their tier', async ({ page }) => {
  // The capability matrix is generated from the Server's channel
  // declarations (src/channels/capabilities.rs); the console must offer the
  // same channels, no more and no fewer, and mark the same ones experimental.
  const matrix = readFileSync(path.join(repoRoot, 'docs', 'generated', 'channel-capabilities.md'), 'utf8')
  const declared = [...matrix.matchAll(/^\| [^|]*\(`([a-z_]+)`\) \| (supported|experimental) \|/gm)].map((m) => ({ name: m[1], tier: m[2] }))
  expect(declared.length).toBeGreaterThanOrEqual(8)

  await signIn(page)
  await openPage(page, 'Channels & Model')
  const sections = page.getByTestId('channels-card').locator('details[data-testid^="channel-"]')
  await expect(sections).toHaveCount(declared.length)
  const shown = await sections.evaluateAll((nodes) =>
    nodes.map((node) => ({
      name: node.getAttribute('data-testid')!.replace(/^channel-/, ''),
      tier: node.querySelector('summary')!.textContent!.includes('experimental') ? 'experimental' : 'supported',
    })),
  )
  expect(shown).toEqual(declared)
})

test('changes a channel field and saves it to the config file', async ({ page, microclaw, errors }) => {
  await signIn(page)
  await openPage(page, 'Channels & Model')

  const saveBar = page.getByTestId('save-bar')
  const save = saveBar.getByRole('button', { name: 'Save' })
  await expect(save).toBeDisabled()

  const web = page.getByTestId('channel-web')
  await web.locator('summary').click()
  const port = web.getByLabel('web_port')
  const original = await port.inputValue()
  expect(Number(original)).toBeGreaterThan(0)

  await port.fill('18999')
  await expect(saveBar).toContainText('Unsaved changes.')
  await expect(save).toBeEnabled()

  const put = page.waitForResponse((res) => res.request().method() === 'PUT' && new URL(res.url()).pathname === CONFIG)
  await save.click()
  expect((await put).status()).toBe(200)
  await expect(page.getByTestId('save-status')).toContainText('Saved. Restart MicroClaw to apply the changes.')
  await expect(save).toBeDisabled()

  // Written to the file, and read back by the Server after a reload. The
  // running Server keeps its port until it is restarted.
  expect(readFileSync(microclaw.configPath, 'utf8')).toMatch(/^web_port: 18999$/m)
  await page.reload()
  await page.getByRole('button', { name: 'Skip for now' }).click()
  await page.getByTestId('channel-web').locator('summary').click()
  await expect(page.getByTestId('channel-web').getByLabel('web_port')).toHaveValue('18999')
  expect(errors.pageErrors).toEqual([])
  expect(errors.consoleErrors).toEqual([])
})

test('sends only the edited channel and model sections', async ({ page }) => {
  let body: Record<string, any> | null = null
  await page.route(`**${CONFIG}`, async (route) => {
    if (route.request().method() !== 'PUT') return route.fallback()
    body = route.request().postDataJSON()
    return route.fulfill({ json: { ok: true, path: 'microclaw.config.yaml', requires_restart: true } })
  })

  await signIn(page)
  await openPage(page, 'Channels & Model')

  // Telegram: enable it and fill the first bot account.
  const telegram = page.getByTestId('channel-telegram')
  await telegram.locator('summary').first().click()
  await telegram.getByRole('switch', { name: /Enabled/ }).check()
  await telegram.getByLabel('bot_token', { exact: true }).fill('123456:telegram-test-token')
  await telegram.getByLabel('bot_username', { exact: true }).fill('claw_bot')
  await telegram.getByLabel('allowed_user_ids').first().fill('11, 22')

  // IRC is experimental and needs its opt-in; it keeps its string-typed values.
  const irc = page.getByTestId('channel-irc')
  await irc.locator('summary').first().click()
  await expect(irc.locator('summary').first()).toContainText('experimental')
  await irc.getByRole('switch', { name: /experimental/ }).check()
  await irc.getByLabel('server', { exact: true }).fill('irc.example.org')
  await irc.getByLabel('port', { exact: true }).fill('6697')
  await irc.getByLabel('tls', { exact: true }).selectOption('true')

  // Model.
  await page.getByTestId('model-card').getByLabel('model', { exact: true }).fill('claude-opus-4-1-20250805')

  await page.getByTestId('save-bar').getByRole('button', { name: 'Save' }).click()
  await expect(page.getByTestId('save-status')).toContainText('Saved.')

  expect(body).not.toBeNull()
  expect(body!.model).toBe('claude-opus-4-1-20250805')
  expect(body!.llm_provider).toBe('anthropic')
  // The stored API key is not resent, and untouched sections are left alone.
  expect(body!).not.toHaveProperty('api_key')
  expect(body!).not.toHaveProperty('provider_presets')
  expect(body!).not.toHaveProperty('web_port')
  expect(Object.keys(body!.channel_configs).sort()).toEqual(['irc', 'telegram'])
  expect(body!.channel_configs.telegram).toEqual({
    enabled: true,
    // Platform ids travel as strings, never through a JS number.
    allowed_user_ids: ['11', '22'],
    default_account: 'main',
    accounts: { main: { enabled: true, bot_token: '123456:telegram-test-token', bot_username: 'claw_bot' } },
  })
  expect(body!.channel_configs.irc).toEqual({ experimental: true, server: 'irc.example.org', port: '6697', tls: 'true' })
})

test('rejects invalid values before saving', async ({ page }) => {
  let puts = 0
  await page.route(`**${CONFIG}`, (route) => {
    if (route.request().method() !== 'PUT') return route.fallback()
    puts += 1
    return route.fulfill({ json: { ok: true } })
  })
  await signIn(page)
  await openPage(page, 'Channels & Model')
  const telegram = page.getByTestId('channel-telegram')
  await telegram.locator('summary').first().click()
  await telegram.getByLabel('allowed_user_ids').first().fill('alice, bob')
  await page.getByTestId('save-bar').getByRole('button', { name: 'Save' }).click()
  await expect(page.getByTestId('save-status')).toContainText('Save failed: telegram.allowed_user_ids must be a CSV or JSON array of integers')
  await telegram.getByLabel('allowed_user_ids').first().fill('')

  // IRC without its opt-in would stop the Server from starting.
  const irc = page.getByTestId('channel-irc')
  await irc.locator('summary').first().click()
  await irc.getByLabel('server', { exact: true }).fill('irc.example.org')
  await page.getByTestId('save-bar').getByRole('button', { name: 'Save' }).click()
  await expect(page.getByTestId('save-status')).toContainText('Save failed: IRC is experimental')
  await expect(page.getByTestId('save-status')).toContainText('channels.irc.experimental: true')
  expect(puts).toBe(0)
})

test('Discord channel ids keep every digit from the form to the file and back', async ({ page, microclaw, errors }) => {
  // 19-digit snowflakes: both are above Number.MAX_SAFE_INTEGER, and the
  // second one is not representable as a double at all.
  const ids = ['1234567890123456789', '9007199254740993']
  await signIn(page)
  await openPage(page, 'Channels & Model')
  const discord = page.getByTestId('channel-discord')
  await discord.locator('summary').first().click()
  await discord.getByLabel('bot_token', { exact: true }).fill('discord-test-token')
  await discord.getByLabel('allowed_channels', { exact: true }).fill(ids.join(', '))

  const body = await save(page)
  expect(body.channel_configs.discord.accounts.main.allowed_channels).toEqual(ids)

  const file = readFileSync(microclaw.configPath, 'utf8')
  for (const id of ids) expect(file).toContain(id)
  expect(file).not.toContain('1234567890123456800')
  expect(file).not.toContain('9007199254740992')
  // Nested form only.
  expect(file).not.toMatch(/^discord_(bot_token|allowed_channels)/m)

  await reloadChannels(page)
  await page.getByTestId('channel-discord').locator('summary').first().click()
  await expect(page.getByTestId('channel-discord').getByLabel('allowed_channels', { exact: true })).toHaveValue(ids.join(','))
  expect(errors.pageErrors).toEqual([])
})

test('emptying a field sends null and removes the key from the file', async ({ page, microclaw, errors }) => {
  await signIn(page)
  await openPage(page, 'Channels & Model')
  let web = page.getByTestId('channel-web')
  await web.locator('summary').click()
  await web.getByLabel('web_bot_username').fill('claw')
  let telegram = page.getByTestId('channel-telegram')
  await telegram.locator('summary').first().click()
  await telegram.getByLabel('bot_token', { exact: true }).fill('123456:telegram-test-token')
  await telegram.getByLabel('bot_username', { exact: true }).fill('claw_bot')
  await telegram.getByLabel('allowed_user_ids').first().fill('11,22')
  await save(page)
  let file = readFileSync(microclaw.configPath, 'utf8')
  expect(file).toMatch(/^\s+bot_username: claw$/m)
  expect(file).toMatch(/^\s+bot_username: claw_bot$/m)
  expect(file).toContain('allowed_user_ids')

  await reloadChannels(page)
  web = page.getByTestId('channel-web')
  await web.locator('summary').click()
  await expect(web.getByLabel('web_bot_username')).toHaveValue('claw')
  await web.getByLabel('web_bot_username').fill('')
  telegram = page.getByTestId('channel-telegram')
  await telegram.locator('summary').first().click()
  await expect(telegram.getByLabel('allowed_user_ids').first()).toHaveValue('11,22')
  await telegram.getByLabel('allowed_user_ids').first().fill('')
  await telegram.getByLabel('bot_username', { exact: true }).fill('')

  const body = await save(page)
  expect(body.channel_configs.web).toEqual({ bot_username: null })
  expect(body.channel_configs.telegram.allowed_user_ids).toBeNull()
  expect(body.channel_configs.telegram.accounts.main).toEqual({ enabled: true, bot_username: null })

  file = readFileSync(microclaw.configPath, 'utf8')
  expect(file).not.toContain('bot_username')
  expect(file).not.toContain('allowed_user_ids')
  // The blank secret kept its stored value.
  expect(file).toContain('123456:telegram-test-token')
  expect(errors.pageErrors).toEqual([])
})

test('configures, edits and removes a webhook account', async ({ page, microclaw, errors }) => {
  await signIn(page)
  await openPage(page, 'Channels & Model')
  const webhook = page.getByTestId('channel-webhook')
  await webhook.locator('summary').first().click()
  await expect(webhook.getByTestId('account-webhook-0')).toHaveCount(0)
  await webhook.getByRole('button', { name: 'Add a webhook account' }).click()
  const account = webhook.getByTestId('account-webhook-0')
  await account.getByLabel('account name').fill('dingtalk')
  await expect(account.getByTestId('webhook-inbound')).toContainText('POST /api/v1/channels/webhook/dingtalk/messages')
  await expectNoHorizontalOverflow(page, 'Channels with the webhook form')

  const status = page.getByTestId('save-status')
  const saveButton = page.getByTestId('save-bar').getByRole('button', { name: 'Save' })
  // The Server would refuse each of these at start; the form says so first.
  await saveButton.click()
  await expect(status).toContainText('Save failed: webhook.dingtalk.token is required')
  await account.getByLabel('token', { exact: true }).fill('inbound-secret')
  await saveButton.click()
  await expect(status).toContainText('set outbound_url or outbound_command')
  await account.getByLabel('outbound_url').fill('https://bridge.example/reply')
  await account.getByLabel('outbound_command').fill('/usr/local/bin/send-reply')
  await saveButton.click()
  await expect(status).toContainText('set either outbound_url or outbound_command, not both')
  await account.getByLabel('outbound_command').fill('')
  await account.getByLabel('allowed_senders').fill('alice,bob')

  let body = await save(page)
  expect(body.channel_configs).toEqual({
    webhook: {
      accounts: {
        dingtalk: { token: 'inbound-secret', outbound_url: 'https://bridge.example/reply', allowed_senders: 'alice,bob' },
      },
    },
  })
  let file = readFileSync(microclaw.configPath, 'utf8')
  expect(file).toMatch(/^  webhook:\n    accounts:\n      dingtalk:\n/m)
  expect(file).toMatch(/^        token: inbound-secret$/m)
  expect(file).toMatch(/^        outbound_url: https:\/\/bridge\.example\/reply$/m)
  expect(file).toMatch(/^        allowed_senders: alice,bob$/m)

  // Switch the stored account from a URL to an argument-list command.
  await reloadChannels(page)
  const stored = page.getByTestId('channel-webhook')
  await stored.locator('summary').first().click()
  const first = stored.getByTestId('account-webhook-0')
  await expect(first.getByLabel('account name')).toHaveValue('dingtalk')
  await expect(first.getByLabel('outbound_url')).toHaveValue('https://bridge.example/reply')
  await expect(first.getByLabel('token', { exact: true })).toHaveValue('')
  await first.getByLabel('outbound_url').fill('')
  await first.getByLabel('outbound_command').fill('["/usr/local/bin/send-reply", "--to", "dingtalk"]')
  body = await save(page)
  expect(body.channel_configs.webhook.accounts.dingtalk).toEqual({
    // The emptied URL is removed; the rest of the edited account is resent.
    outbound_url: null,
    outbound_command: ['/usr/local/bin/send-reply', '--to', 'dingtalk'],
    allowed_senders: 'alice,bob',
  })
  file = readFileSync(microclaw.configPath, 'utf8')
  expect(file).not.toContain('outbound_url')
  expect(file).toContain('/usr/local/bin/send-reply')
  expect(file).toMatch(/^        token: inbound-secret$/m)

  // Remove it: the account's key leaves the file.
  await reloadChannels(page)
  const again = page.getByTestId('channel-webhook')
  await again.locator('summary').first().click()
  await expect(again.getByTestId('account-webhook-0').getByLabel('outbound_command')).toHaveValue('["/usr/local/bin/send-reply","--to","dingtalk"]')
  await again.getByRole('button', { name: 'Remove account dingtalk' }).click()
  body = await save(page)
  expect(body.channel_configs.webhook.accounts).toEqual({ dingtalk: null })
  expect(readFileSync(microclaw.configPath, 'utf8')).not.toContain('dingtalk')
  expect(errors.pageErrors).toEqual([])
})
