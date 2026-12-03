import { test, expect } from '../fixtures/test'
import { apiCall, openPage, send, signIn } from '../fixtures/console'

// Roles (1.4) against the real Server: the System page picker and the
// `/role` chat command switch the same per-chat setting.

test.use({ scriptedModel: true })

test('picks a role for a chat from the System page', async ({ page, errors }) => {
  await signIn(page)
  await openPage(page, 'System')
  const card = page.getByTestId('inner-life')
  await card.getByTestId('roles').locator('summary').click()
  await expect(card.getByTestId('roles')).toContainText('生活助理')
  await card.getByTestId('role-chat').fill('4242')
  await expect(card.getByTestId('role-current')).toHaveText('Current: default persona')
  await card.getByTestId('role-select').selectOption('study')
  await card.getByRole('button', { name: 'Apply' }).click()
  await expect(card).toContainText('Chat 4242 now uses 学习伙伴')
  await expect(card.getByTestId('role-current')).toHaveText('Current: 学习伙伴')
  const res = await apiCall<{ current: string | null }>(page, 'GET', '/roles?chat_id=4242')
  expect(res.current).toBe('study')
  expect(errors.pageErrors).toEqual([])
  expect(errors.consoleErrors).toEqual([])
})

test('switches roles with /role in the chat', async ({ page, errors }) => {
  await signIn(page)
  await send(page, '/role use life')
  await expect(page.getByTestId('message-assistant').last()).toContainText('Now: 生活助理')
  await send(page, '/role off')
  await expect(page.getByTestId('message-assistant').last()).toContainText('Back to the default persona')
  expect(errors.pageErrors).toEqual([])
})
