import { expect, test } from '@playwright/test'

test('authenticated user can register a target and sign out', async ({
  page,
}) => {
  const targetName = `Playwright target ${Date.now()}`

  await page.goto('/')

  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  await page.getByLabel('Email address').fill('admin@webguard.local')
  await page.getByLabel('Password').fill('webguard-local-admin-only')
  await page.getByRole('button', { name: 'Sign in' }).click()

  await expect(
    page.getByRole('heading', { name: 'Register a target' }),
  ).toBeVisible()
  await expect(page.getByRole('button', { name: 'Sign out' })).toBeVisible()

  await page.getByLabel('Display name').fill(targetName)
  await page
    .getByLabel('Target URL')
    .fill('https://demo-target:8443/profile/secure')
  await page
    .getByLabel(
      'I confirm that I own this target or have explicit permission to assess it.',
    )
    .check()
  await page.getByRole('button', { name: 'Register target' }).click()

  const targetList = page.getByRole('region', { name: 'Targets' })
  const createdTarget = targetList
    .getByRole('listitem')
    .filter({ hasText: targetName })
  await expect(
    createdTarget.getByText(targetName, { exact: true }),
  ).toBeVisible()
  await expect(
    createdTarget.getByText('https://demo-target:8443/profile/secure', {
      exact: true,
    }),
  ).toBeVisible()

  await page.getByRole('button', { name: 'Sign out' }).click()

  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible()
  await expect(
    page.getByRole('heading', { name: 'Register a target' }),
  ).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Sign out' })).toHaveCount(0)
  const protectedStatus = await page.evaluate(async () => {
    const response = await fetch('/api/v1/targets', {
      headers: { Accept: 'application/json' },
    })
    return response.status
  })
  expect(protectedStatus).toBe(401)
})
