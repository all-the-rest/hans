import { expect, test } from '@playwright/test';

test.use({ viewport: { width: 390, height: 844 } });

// The server and the seeded parent/subagent conversation come from
// globalSetup.js; auth comes from httpCredentials in playwright.config.js.
test('mobile drawer keeps the transcript and the composer usable', async ({ page }) => {
  // Hold initialization after the session list renders. Previously the later
  // automatic first-session open could close an already opened mobile drawer
  // and detach its buttons, leaving the intended click permanently off-screen.
  let releaseAgents;
  const agentsReady = new Promise((resolve) => { releaseAgents = resolve; });
  await page.route('**/api/agents', async (route) => {
    await agentsReady;
    await route.continue();
  });
  try {
    await page.goto('/');

    const menu = page.locator('#menu');
    const panel = page.locator('#sessions-panel');
    await expect(menu).toBeVisible();
    await expect(menu).toHaveAttribute('aria-expanded', 'false');
    // Off-canvas until asked for: it must not take width from the transcript.
    expect((await panel.boundingBox()).x).toBeLessThan(0);

    await menu.click();
    await expect(menu).toHaveAttribute('aria-expanded', 'true');
    // The drawer slides in with a 160ms transform transition. Waiting only for
    // boundingBox().x >= -1 can return while the ease curve is still moving, so
    // a child button is momentarily outside the viewport and the click flakes.
    // Wait for the transform itself to settle at the open position instead.
    await expect
      .poll(async () =>
        panel.evaluate((element) => {
          const transform = getComputedStyle(element).transform;
          if (transform === 'none') return true;
          const values = transform.match(/matrix\(([^)]+)\)/)?.[1].split(',');
          return values ? Math.abs(Number(values[4])) < 0.5 : false;
        }),
      )
      .toBe(true);
    expect((await panel.boundingBox()).x).toBeGreaterThanOrEqual(-1);

    const seeded = page.locator('#sessions .session', { hasText: 'delegate the inspection' });
    await expect(seeded).toBeVisible();
    await expect(page.locator('#sessions .session.child')).toContainText('inspect workspace');
    // Finish the initial automatic selection before making the real click.
    // It must neither close the user's drawer nor move focus to the composer.
    releaseAgents();
    await expect(page.locator('#sessions .session.active')).toHaveCount(1);
    await expect(menu).toHaveAttribute('aria-expanded', 'true');
    await expect(page.locator('#input')).not.toBeFocused();
    // The session list scrolls inside the drawer; bring the button into that
    // container's view before clicking (Playwright's auto-scroll targets the
    // document, which cannot move a fixed, transformed panel).
    await seeded.scrollIntoViewIfNeeded();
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
  } finally {
    releaseAgents();
  }
});
