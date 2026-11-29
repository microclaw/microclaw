// Shared sign-in for the manual scripts. The Server allows 5 logins a minute
// per client, so sign in once and reuse the cookies in every context.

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
