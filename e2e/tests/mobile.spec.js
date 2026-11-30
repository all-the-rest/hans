import { expect, test } from '@playwright/test';

test.use({ viewport: { width: 390, height: 844 } });

// The server and the seeded parent/subagent conversation come from
// globalSetup.js; auth comes from httpCredentials in playwright.config.js.
test('mobile drawer keeps the transcript and the composer usable', async ({ page }) => {
  await page.goto('/');

  const menu = page.locator('#menu');
  const panel = page.locator('#sessions-panel');
  await expect(menu).toBeVisible();
  await expect(menu).toHaveAttribute('aria-expanded', 'false');
  // Off-canvas until asked for: it must not take width from the transcript.
  expect((await panel.boundingBox()).x).toBeLessThan(0);

  await menu.click();
  await expect(menu).toHaveAttribute('aria-expanded', 'true');
  await expect.poll(async () => (await panel.boundingBox()).x).toBeGreaterThanOrEqual(-1);

  const seeded = page.locator('#sessions .session', { hasText: 'delegate the inspection' });
  await expect(seeded).toBeVisible();
  await expect(page.locator('#sessions .session.child')).toContainText('inspect workspace');

  await seeded.click();
  await expect(menu).toHaveAttribute('aria-expanded', 'false');
  await expect(page.locator('#title')).toHaveText('delegate the inspection');
  await expect(page.locator('#subagents')).toContainText('inspect workspace');
  await expect(page.locator('#messages')).toContainText('child answer 42');

  // Composer, input and subagent bar remain reachable and full width.
  await expect(page.locator('#composer')).toBeVisible();
  await expect(page.locator('#input')).toBeVisible();
  await expect(page.locator('#send')).toBeVisible();
  await page.fill('#input', 'mobile composer works');
  await expect(page.locator('#input')).toHaveValue('mobile composer works');
  const mainWidth = (await page.locator('main').boundingBox()).width;
  expect(mainWidth).toBeGreaterThanOrEqual(389);

  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  expect(overflow).toBeLessThanOrEqual(1);
});
