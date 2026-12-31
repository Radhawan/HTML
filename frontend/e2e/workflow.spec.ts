import { expect, test, type Page } from '@playwright/test'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'

const samples = join(import.meta.dirname, '../../samples/fortios')
const file = (n: string) => join(samples, n)
const problems: string[] = []
async function login(page: Page) {
  await page.goto('/')
  await page.locator('input[type=email]').fill('admin@example.com')
  await page.locator('input[type=password]').fill('e2e only: brick by brick')
  await page.locator('form button').click()
  await expect(page.locator('nav#nav')).toBeVisible()
}
async function audit(page: Page, input: string | { name: string; mimeType: string; buffer: Buffer }, firewall?: string) {
  await page.goto('/audits/new')
  await page.locator('input[type=file]').setInputFiles(input)
  const form = page.locator('form')
  await expect(form).toBeVisible({ timeout: 30_000 })
  if (firewall) await form.locator('input').first().fill(firewall)
  await form.locator('button.btn-main').click()
  await page.waitForURL(/\/audits\/(?!new)[^/]+$/, { timeout: 60_000 })
  return page.url().split('/').pop()!
}
test.beforeEach(({ page }) => {
  page.on('pageerror', (e) => problems.push(e.message))
  page.on('console', (m) => { if (m.type() === 'error' && !/status of 4\d\d/.test(m.text())) problems.push(m.text()) })
})
test.afterEach(() => { expect(problems.splice(0)).toEqual([]) })

test.describe.serial('workflow', () => {
  test('refuses a wrong password with an explanation', async ({ page }) => {
    await page.goto('/')
    await expect(page.locator('html')).toHaveAttribute('dir', 'rtl')
    await page.locator('input[type=email]').fill('admin@example.com')
    await page.locator('input[type=password]').fill('not the password')
    await page.locator('form button').click()
    await expect(page.getByRole('alert')).toContainText('غير صحيحة')
  })

  test('audit, review and manage a finding, in both languages', async ({ page }) => {
    await login(page)
    const id = await audit(page, file('branch-vulnerable.conf'), 'E2E branch')
    await page.goto(`/audits/${id}/findings`)
    await page.locator('.tbl tbody a').first().click()
    const title = page.locator('h1')
    await expect(title).toContainText('القاعدة')
    await expect(page.locator('article .snippet').first()).toContainText('set srcaddr "all"')
    const url = page.url()
    await page.locator('nav#nav button[lang=en]').click()
    await expect(page.locator('html')).toHaveAttribute('dir', 'ltr')
    await expect(title).toContainText('allows any source')
    expect(page.url()).toBe(url)

    await page.getByRole('button', { name: 'Change status' }).click()
    const dlg = page.getByRole('dialog')
    await dlg.getByLabel('Status').selectOption('false_positive')
    await dlg.getByRole('button', { name: 'Save' }).click()
    await expect(dlg).toBeVisible()
    await dlg.getByLabel('Reason').fill('Checked with the owner of the rule')
    await dlg.getByRole('button', { name: 'Save' }).click()
    await expect(dlg).toBeHidden()
    await expect(page.getByText('Checked with the owner of the rule')).toBeVisible()
    await expect(page.getByText(/Status: .*Open.* to .*False positive/)).toBeVisible()
  })

  test('filters keep their state in the address and export works', async ({ page }) => {
    await login(page)
    await page.goto('/findings')
    await page.getByRole('button', { name: /^Critical/ }).click()
    await expect(page).toHaveURL(/severity=critical/)
    const rows = page.locator('.tbl tbody tr')
    await expect(rows).toHaveCount(4)
    await page.getByRole('searchbox').fill('VIP-DB01')
    await expect(rows).toHaveCount(1)
    await page.reload()
    await expect(rows).toHaveCount(1)
    await rows.first().getByRole('checkbox').check()
    const [dl] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Export CSV' }).click()])
    expect(readFileSync(await dl.path(), 'utf8')).toContain('VIP-DB01')
  })

  test('a second version shows what changed', async ({ page }) => {
    await login(page)
    const before = readFileSync(file('branch-vulnerable.conf'), 'utf8')
    const after = before.replace('set logtraffic disable', 'set logtraffic all')
    expect(after).not.toBe(before)
    const id = await audit(page, { name: 'next.conf', mimeType: 'text/plain', buffer: Buffer.from(after) })
    await page.goto('/compare')
    await page.getByLabel('After').selectOption(id)
    await expect(page.getByRole('heading', { name: 'Resolved findings' })).toBeVisible()
    await expect(page.locator('section', { hasText: 'Rules' }).last()).toContainText('Logging')
  })

  test('creates and downloads an Arabic PDF', async ({ page }) => {
    await login(page)
    await page.goto('/reports')
    await page.getByLabel('Audit').selectOption({ index: 1 })
    await page.getByLabel('Report', { exact: true }).selectOption('executive')
    await page.getByLabel('Language of the report').selectOption('ar')
    await page.getByRole('button', { name: 'Create report' }).click()
    const button = page.getByRole('button', { name: 'Download' })
    await expect(button).toBeVisible({ timeout: 60_000 })
    const [dl] = await Promise.all([page.waitForEvent('download'), button.click()])
    expect(readFileSync(await dl.path()).subarray(0, 5).toString()).toBe('%PDF-')
  })

  test('the HTML report works on its own, also on a phone', async ({ page, browser }) => {
    await login(page)
    await page.goto('/reports')
    await page.getByLabel('Audit').selectOption({ index: 1 })
    await page.getByLabel('Report', { exact: true }).selectOption('full')
    await page.getByLabel('Format', { exact: true }).selectOption('html')
    await page.getByRole('button', { name: 'Create report' }).click()
    await expect(page.locator('tbody tr').first()).toContainText('HTML')
    const [dl] = await Promise.all([page.waitForEvent('download'), page.locator('tbody tr').first().getByRole('button', { name: 'Download' }).click({ timeout: 60_000 })])
    const phone = await (await browser.newContext({ viewport: { width: 390, height: 844 }, javaScriptEnabled: true })).newPage()
    const outside: string[] = []
    phone.on('request', (r) => { if (!/^(file|data):/.test(r.url())) outside.push(r.url()) })
    await phone.setContent(readFileSync(await dl.path(), 'utf8'))
    expect(await phone.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(390)
    expect(await phone.evaluate(() => document.scripts.length)).toBe(0)
    expect(outside).toEqual([])
    await phone.context().close()
  })

  test('explains an unsupported file instead of failing silently', async ({ page }) => {
    await login(page)
    await page.goto('/audits/new')
    await page.locator('input[type=file]').setInputFiles({ name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.from('hello, this is not a configuration\n') })
    await expect(page.getByRole('alert')).toBeVisible()
  })

  test('a configuration cannot inject markup', async ({ page }) => {
    await login(page)
    const evil = readFileSync(file('branch-vulnerable.conf'), 'utf8').replaceAll('Allow-Any', '<img src=x onerror=window.pwned=1>')
    const id = await audit(page, { name: 'evil.conf', mimeType: 'text/plain', buffer: Buffer.from(evil) }, 'Evil')
    await page.goto(`/audits/${id}/rules`)
    await expect(page.getByText('<img src=x onerror=window.pwned=1>').first()).toBeVisible()
    expect(await page.evaluate(() => (window as unknown as { pwned?: number }).pwned)).toBeUndefined()
  })

  test('no page is wider than a phone', async ({ page }) => {
    await login(page)
    await page.setViewportSize({ width: 390, height: 844 })
    for (const u of ['/', '/audits', '/findings', '/firewalls', '/compare', '/reports', '/settings/policy', '/settings/users', '/account']) {
      await page.goto(u)
      await page.waitForLoadState('networkidle')
      expect(await page.evaluate(() => document.documentElement.scrollWidth), u).toBeLessThanOrEqual(390)
    }
  })
})
