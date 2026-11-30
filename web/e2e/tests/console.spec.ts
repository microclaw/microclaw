import { test, expect } from '../fixtures/test'
import { COMPOSER_PLACEHOLDER, PAGES, expectNoHorizontalOverflow, openPage, signIn, skipPasswordPrompt } from '../fixtures/console'
import { DEFAULT_PASSWORD } from '../fixtures/microclaw-server'

// Sign-in, the four pages, and the two visual modes — against the real
// embedded bundle, in the phone and desktop projects.

test('signs in with the default password and can skip changing it', async ({ page, errors }) => {
  await page.goto('/')
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  await expect(page.getByText('temporary default password')).toBeVisible()

  await page.getByLabel('Password', { exact: true }).fill('not-the-password')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await expect(page.getByRole('alert')).toContainText('Password is incorrect')

  await page.getByLabel('Password', { exact: true }).fill(DEFAULT_PASSWORD)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await skipPasswordPrompt(page)

  await expect(page.getByPlaceholder(COMPOSER_PLACEHOLDER)).toBeVisible()
  await expect(page.getByRole('navigation', { name: 'Pages' }).getByRole('link')).toHaveCount(4)

  // Skipping is remembered in this browser: a reload does not ask again.
  await page.reload()
  await expect(page.getByPlaceholder(COMPOSER_PLACEHOLDER)).toBeVisible()
  await expect(page.getByRole('dialog', { name: 'Change the default password' })).toBeHidden()
  expect(errors.pageErrors).toEqual([])
})

test('the default password can be replaced from the prompt', async ({ page }) => {
  await page.goto('/')
  await page.getByLabel('Password', { exact: true }).fill(DEFAULT_PASSWORD)
  await page.getByRole('button', { name: 'Sign in' }).click()
  const prompt = page.getByRole('dialog', { name: 'Change the default password' })
  await expect(prompt).toBeVisible()

  await prompt.getByLabel('New password').fill('short')
  await prompt.getByLabel('Confirm password').fill('short')
  await prompt.getByRole('button', { name: 'Update password' }).click()
  await expect(prompt.getByRole('alert')).toContainText('at least 8 characters')

  await prompt.getByLabel('New password').fill('e2e-new-password-123')
  await prompt.getByLabel('Confirm password').fill('e2e-new-password-123')
  await prompt.getByRole('button', { name: 'Update password' }).click()
  await expect(prompt).toBeHidden()

  // Whether or not the Server keeps this session, the default is gone.
  await page.goto('/')
  await expect(page.getByRole('dialog', { name: 'Change the default password' })).toBeHidden()
  await expect(page.getByText('temporary default password')).toBeHidden()
})

test('all four pages fit the viewport with no horizontal scroll', async ({ page, errors }) => {
  await signIn(page)
  for (const target of PAGES) {
    await openPage(page, target.name)
    await expect(page).toHaveURL(new RegExp(`#/${target.id}$`))
    await expectNoHorizontalOverflow(page, target.name)
  }

  // Opened sections must fit as well: every channel form and the System
  // disclosures (API keys, pairing, warnings, read-only settings).
  for (const name of ['Channels & Model', 'System'] as const) {
    await openPage(page, name)
    const summaries = page.locator('.page-body details > summary')
    // The sections render once the config (or the status) has loaded.
    await expect(summaries.first()).toBeVisible()
    const count = await summaries.count()
    expect(count).toBeGreaterThan(3)
    for (let i = 0; i < count; i += 1) {
      const details = summaries.nth(i).locator('xpath=..')
      if ((await details.getAttribute('open')) === null) await summaries.nth(i).click()
    }
    await expectNoHorizontalOverflow(page, `${name} (all sections open)`)
  }

  await openPage(page, 'System')
  await expect(page.getByTestId('version')).toHaveText(/^v\d+\.\d+\.\d+/)
  await expect(page.getByTestId('self-check')).toContainText('Config self-check')
  expect(errors.pageErrors).toEqual([])
  expect(errors.consoleErrors).toEqual([])
})

test('navigation is a bottom bar on phones and a left rail on desktop', async ({ page }, testInfo) => {
  await signIn(page)
  const nav = page.getByRole('navigation', { name: 'Pages' })
  const box = (await nav.boundingBox())!
  const viewport = page.viewportSize()!
  if (testInfo.project.name.endsWith('phone')) {
    expect(box.width).toBe(viewport.width)
    expect(Math.round(box.y + box.height)).toBe(viewport.height)
    // 44px minimum touch targets.
    for (const control of await page.locator('.nav a, .page-head button, .composer button, .composer textarea').all()) {
      const size = (await control.boundingBox())!
      expect(Math.min(size.width, size.height), await control.evaluate((el) => el.outerHTML.slice(0, 80))).toBeGreaterThanOrEqual(44)
    }
    // Sessions live in a sheet.
    await expect(page.getByTestId('session-list')).toBeHidden()
    await page.getByRole('button', { name: 'Open sessions' }).click()
    await expect(page.getByRole('dialog', { name: 'Sessions' }).getByTestId('session-list')).toBeVisible()
  } else {
    expect(box.x).toBe(0)
    expect(box.height).toBe(viewport.height)
    expect(box.width).toBeLessThan(100)
    // The session list sits beside the thread.
    await expect(page.getByTestId('session-list')).toBeVisible()
  }
})

test('dark and light follow the system, and the toggle is remembered', async ({ page }) => {
  // Colours as the browser resolves them: a probe painted with the system
  // colour `Canvas` under a given color-scheme.
  const read = () =>
    page.evaluate(() => {
      const probe = (scheme: string) => {
        const el = document.createElement('div')
        el.style.cssText = `color-scheme: ${scheme}; background-color: Canvas; position: fixed; width: 1px; height: 1px;`
        document.body.appendChild(el)
        const color = getComputedStyle(el).backgroundColor
        el.remove()
        return color
      }
      return {
        rootScheme: getComputedStyle(document.documentElement).colorScheme,
        theme: document.documentElement.getAttribute('data-theme'),
        body: getComputedStyle(document.body).backgroundColor,
        canvasDark: probe('dark'),
        canvasLight: probe('light'),
      }
    })

  await page.emulateMedia({ colorScheme: 'dark' })
  await signIn(page)

  // System dark: no override, and the page sits on the system background.
  let state = await read()
  expect(state.theme).toBeNull()
  expect(state.rootScheme).toBe('light dark')
  expect(state.canvasDark).not.toBe(state.canvasLight)
  expect(state.body).toBe(state.canvasDark)
  // Not the tinted backgrounds the console used before 1.0.
  for (const old of ['rgb(6, 16, 13)', 'rgb(2, 6, 23)', 'rgb(8, 21, 16)', 'rgb(243, 247, 245)']) {
    expect(state.body).not.toBe(old)
  }

  // System light.
  await page.emulateMedia({ colorScheme: 'light' })
  state = await read()
  expect(state.theme).toBeNull()
  expect(state.body).toBe(state.canvasLight)

  // Manual toggle: light -> dark, while the system stays light.
  await page.getByTestId('theme-toggle').click()
  state = await read()
  expect(state.theme).toBe('dark')
  expect(state.rootScheme).toBe('dark')
  expect(state.body).toBe(state.canvasDark)

  // Remembered across a reload.
  await page.reload()
  await skipPasswordPrompt(page)
  state = await read()
  expect(state.theme).toBe('dark')
  expect(state.body).toBe(state.canvasDark)

  // And back to light, still with the system colour.
  await page.getByTestId('theme-toggle').click()
  state = await read()
  expect(state.theme).toBe('light')
  expect(state.rootScheme).toBe('light')
  expect(state.body).toBe(state.canvasLight)

  // "System" on the System page clears the override.
  await openPage(page, 'System')
  await page.getByTestId('appearance').getByLabel('Mode').selectOption('system')
  state = await read()
  expect(state.theme).toBeNull()
  expect(state.rootScheme).toBe('light dark')
})
