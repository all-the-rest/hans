import { expect, test } from '@playwright/test';

// Slash commands are handled by the command endpoint, so none of these steps
// consumes the fake provider's scripted model turn. The session is created
// with a unique title through the API so the test can find it again after the
// reload while other workers create their own sessions in parallel.
test('goal bar follows commands, survives reload and clears', async ({ page, request }) => {
  test.setTimeout(60_000);
  const title = `goal-e2e-${Date.now()}`;
  const created = await request.post('/api/sessions', { data: { title } });
  expect(created.ok()).toBeTruthy();
  const { id } = await created.json();

  // Wait for the initial auto-open to settle, then open our row and wait for
  // its own response: a late response from the first open must not clear the
  // transcript while we type the command.
  const open = async () => {
    await page.goto('/', { waitUntil: 'domcontentloaded' });
    await expect(page.locator('#sessions .session').first()).toBeVisible();
    await expect(page.locator('#title')).not.toHaveText('Hans');
    const opened = page.waitForResponse(
      (response) =>
        response.url().endsWith(`/api/sessions/${id}/metadata`) &&
        response.request().method() === 'GET',
    );
    await page.locator('#sessions .session', { hasText: title }).first().click();
    await opened;
    await expect(page.locator('#title')).toHaveText(title);
  };
  await open();

  await page.fill('#input', '/goal ship v0.6.0');
  await page.press('#input', 'Enter');

  const bar = page.locator('#goal');
  await expect(bar).toBeVisible();
  await expect(page.locator('#goal-badge')).toHaveText('active');
  await expect(page.locator('#goal-text')).toHaveText('ship v0.6.0');
  await expect(page.locator('#messages')).toContainText('/goal ship v0.6.0');

  await page.click('#goal-pause');
  await expect(page.locator('#goal-badge')).toHaveText('paused');
  await page.click('#goal-resume');
  await expect(page.locator('#goal-badge')).toHaveText('active');

  await page.fill('#input', '/goal verify true');
  await page.press('#input', 'Enter');
  await expect(page.locator('#goal-check')).toContainText('verify: true');
  await expect(page.locator('#goal-verify')).toBeVisible();
  await page.click('#goal-verify');
  await expect(page.locator('#goal-badge')).toHaveText('verified');

  await open();
  await expect(bar).toBeVisible();
  await expect(page.locator('#goal-badge')).toHaveText('verified');
  await expect(page.locator('#goal-text')).toHaveText('ship v0.6.0');

  // The bar wraps instead of widening the page on a phone-sized viewport.
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(bar).toBeVisible();
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  expect(overflow).toBeLessThanOrEqual(1);

  await page.click('#goal-clear');
  await expect(bar).toBeHidden();
});
