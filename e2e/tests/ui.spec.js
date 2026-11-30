import { expect, test } from '@playwright/test';

test('lists agents and the seeded session tree', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('#user')).toContainText('admin');
  await expect(page.locator('#agent option')).toHaveCount(3);
  await expect(page.locator('#agent option')).toContainText([
    'general',
    'build',
    'plan',
  ]);
  // The seeded subagent is a normal session row, indented under its parent.
  await expect(page.locator('#sessions .session .agent')).toContainText([
    'general',
    'build',
  ]);
  await expect(page.locator('#sessions .session.child')).toContainText(
    'inspect workspace',
  );
});

test('opens the parent transcript and its subagent bar', async ({ page }) => {
  await page.goto('/');
  await page.locator('#sessions button', { hasText: 'delegate the inspection' }).first().click();
  await expect(page.locator('#title')).toHaveText('delegate the inspection');
  await expect(page.locator('#subagents')).toContainText('inspect workspace');
  await expect(page.locator('#messages')).toContainText('child answer 42');
  await expect(page.locator('#messages')).toContainText('parent done');
});

// The fake provider's script is a global queue. Only this test consumes it,
// so it holds a named lock while the read-only tests stay parallel.
test(
  'creates a plan session and streams a chat reply',
  { lock: 'fake-provider-script' },
  async ({ page }) => {
    await page.goto('/');
    await page.selectOption('#agent', 'plan');
    await page.click('#new');
    await expect(page.locator('#sessions .session').first().locator('.agent')).toHaveText('plan');
    await page.fill('#input', 'hello from playwright');
    await page.click('#send');
    await expect(page.locator('#messages')).toContainText(
      'hello from playwright',
      { timeout: 20_000 },
    );
    await expect(page.locator('#status')).not.toHaveText(/error/i);
  },
);
