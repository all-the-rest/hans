import { expect, test } from '@playwright/test';

// Issue #148: the owner browser pane attaches through the #89 control plane.
// Frames need a real browser engine, so this spec checks the pane lifecycle
// (attach as viewer, no control button, detach) against the seeded server.
test('browser pane attaches a viewer without taking control', async ({ page }) => {
  await page.goto('/');
  await page
    .locator('#sessions button', { hasText: 'delegate the inspection' })
    .first()
    .click();
  await expect(page.locator('#title')).toContainText('delegate the inspection');
  await expect(page.locator('#browser')).toBeVisible();

  await page.click('#browser-attach');
  await expect(page.locator('#browser-status')).toContainText('attached as viewer');
  await expect(page.locator('#browser-body')).toBeVisible();
  await expect(page.locator('#browser-detach')).toBeVisible();
  // A viewer never gets the control toggle.
  await expect(page.locator('#browser-control')).toBeHidden();

  await page.click('#browser-detach');
  await expect(page.locator('#browser-status')).toContainText('detached');
  await expect(page.locator('#browser-attach')).toBeVisible();
});
