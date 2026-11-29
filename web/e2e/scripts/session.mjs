// Shared helpers for the manual scripts. The Server allows 5 logins a minute
// per client, so sign in once and reuse the cookies in every context.

export const COMPOSER = 'Message MicroClaw...'

export async function signInOnce(browser, baseURL, password) {
  const context = await browser.newContext()
  const page = await context.newPage()
  await page.goto(baseURL)
  await page.getByLabel('Password', { exact: true }).fill(password)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await page.getByRole('navigation', { name: 'Pages' }).waitFor()
  const state = await context.storageState()
  await context.close()
  return state
}

// Opens the console in an already signed-in context and dismisses the
// "change the default password" prompt if it shows.
export async function openConsole(page, baseURL) {
  await page.goto(baseURL)
  await page.getByRole('navigation', { name: 'Pages' }).waitFor()
  const skip = page.getByRole('button', { name: 'Skip for now' })
  await skip.waitFor({ timeout: 3_000 }).then(() => skip.click()).catch(() => {})
}

export async function openPage(page, name) {
  await page.getByRole('navigation', { name: 'Pages' }).getByRole('link', { name, exact: true }).click()
  if (name === 'Chat') await page.getByPlaceholder(COMPOSER).waitFor()
  else await page.getByRole('heading', { level: 1, name, exact: true }).waitFor()
}

export async function sendMessage(page, text) {
  const composer = page.getByPlaceholder(COMPOSER)
  await composer.fill(text)
  await composer.press('Enter')
}

// Start a fresh session so earlier runs do not interfere.
export async function freshSession(page) {
  const fresh = page.getByRole('button', { name: 'New session' }).first()
  if (await fresh.isVisible()) await fresh.click()
}

// Ask the model for a shell command and wait until the run is held on its
// approval. Returns the approval card in the thread.
export async function raiseApproval(page, command, timeout = 120_000) {
  await freshSession(page)
  await sendMessage(page, `Use the bash tool to run: ${command}\nThen tell me what it printed.`)
  const card = page.getByTestId('thread').getByTestId('approval-card')
  await card.waitFor({ timeout })
  return card
}
