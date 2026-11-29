import { readFileSync } from 'node:fs'
import { test, expect } from '../fixtures/test'
import { apiPath, openPage, signIn } from '../fixtures/console'

const CONFIG = apiPath('/config')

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

  // IRC keeps its string-typed values.
  const irc = page.getByTestId('channel-irc')
  await irc.locator('summary').first().click()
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
    allowed_user_ids: [11, 22],
    default_account: 'main',
    accounts: { main: { enabled: true, bot_token: '123456:telegram-test-token', bot_username: 'claw_bot' } },
  })
  expect(body!.channel_configs.irc).toEqual({ server: 'irc.example.org', port: '6697', tls: 'true' })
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
  expect(puts).toBe(0)
})
