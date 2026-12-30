import { expect, test } from '@playwright/test';

// Milestone 2: revisions of one document arrive as ordinary `ui` SSE frames.
// No widget state and no new endpoint — every decision is a normal message.
const SHA = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

test('document revisions render, a picked diff shows and decisions post normal messages', async ({ page }) => {
  const posted = [];
  await page.route('**/api/sessions/*/messages', async (route) => {
    posted.push({
      url: route.request().url(),
      body: JSON.parse(route.request().postData() || '{}'),
    });
    await route.fulfill({
      status: 200,
      contentType: 'text/event-stream',
      body: 'data: {"type":"done"}\n\n',
    });
  });

  await page.goto('/');
  await expect(page.locator('#sessions .session').first()).toBeVisible();
  await expect(page.locator('#wrap')).toBeVisible();

  await page.evaluate(() => window.hansAppEvent({
    type: 'ui',
    message: {
      blocks: [
        { kind: 'document', id: 'doc-1', title: 'Spec', revision: 1, content: 'alpha\nbeta\ngamma' },
        { kind: 'document', id: 'doc-1', title: 'Spec', revision: 2, content: 'alpha\nbeta changed\ngamma' },
        { kind: 'document', id: 'doc-1', title: 'Spec', revision: 3, content: 'alpha\nbeta changed\ngamma\ndelta' },
      ],
    },
  }));

  const card = page.locator('.doc-card[data-doc-id="doc-1"]');
  await expect(card).toBeVisible();
  await expect(card.locator('.doc-head b')).toHaveText('Spec');
  await expect(card.locator('.doc-badge')).toHaveText('r3');
  await expect(card.locator('.doc-preview')).toContainText('alpha beta changed gamma delta');
  await expect(card.locator('select[aria-label="Diff from revision"] option')).toHaveCount(3);

  await card.locator('select[aria-label="Diff from revision"]').selectOption('1');
  await card.locator('select[aria-label="Diff to revision"]').selectOption('2');
  await card.getByRole('button', { name: 'Show diff' }).click();
  const diff = card.locator('.doc-diff');
  await expect(diff).toContainText('@@');
  await expect(diff).toContainText('-beta');
  await expect(diff).toContainText('+beta changed');
  await expect(diff).toContainText(' alpha');

  await card.getByRole('button', { name: 'Accept r2' }).click();
  await expect.poll(() => posted.length).toBe(1);
  expect(posted[0].url).toMatch(/\/api\/sessions\/[^/]+\/messages$/);
  expect(posted[0].body).toEqual({ content: 'document:doc-1 accept r2' });
  await expect(page.locator('.msg.user').last()).toContainText('document:doc-1 accept r2');

  await expect(page.locator('#send')).toBeEnabled();

  // A still-running turn answers 409. The card and the transcript both show it.
  await page.unroute('**/api/sessions/*/messages');
  await page.route('**/api/sessions/*/messages', async (route) => {
    posted.push({ url: route.request().url(), body: JSON.parse(route.request().postData() || '{}') });
    await route.fulfill({
      status: 409,
      contentType: 'application/json',
      body: JSON.stringify({ message: 'session is already running' }),
    });
  });
  await card.getByRole('button', { name: 'Reject r2' }).click();
  await expect(page.locator('#messages')).toContainText('HTTP 409');
  await expect(card.locator('.doc-error')).toContainText('HTTP 409');
  expect(posted.map((entry) => entry.body.content)).toEqual([
    'document:doc-1 accept r2',
    'document:doc-1 reject r2',
  ]);

  // The revision controls wrap at 390px; the drawer remains off-canvas.
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(card).toBeVisible();
  const overflow = await page.evaluate(() =>
    document.documentElement.scrollWidth - window.innerWidth);
  expect(overflow).toBeLessThanOrEqual(0);
});

test('a vetted https bundle shows its badge while http falls back', async ({ page }) => {
  await page.route('https://app.example/**', (route) =>
    route.fulfill({ status: 200, contentType: 'text/html; charset=utf-8', body: '<!doctype html><button>ok</button>' }),
  );
  await page.goto('/');
  await expect(page.locator('#sessions .session').first()).toBeVisible();
  await expect(page.locator('#wrap')).toBeVisible();

  await page.evaluate((sha256) => window.hansAppEvent({
    type: 'ui',
    message: {
      blocks: [
        { kind: 'applet', id: 'vetted', title: 'Vetted', src: 'https://app.example/app', version: 'v1.2.3', sha256 },
        { kind: 'applet', id: 'plain-http', title: 'Insecure', src: 'http://app.example/insecure' },
      ],
    },
  }), SHA);

  const vetted = page.locator('.app-card[data-app-id="vetted"]');
  await expect(vetted.locator('.app-badge')).toHaveText('v1.2.3 · sha256:0123456789ab…');
  await expect(vetted.locator('iframe')).toHaveCount(1);

  const insecure = page.locator('.app-card[data-app-id="plain-http"]');
  await expect(insecure.locator('iframe')).toHaveCount(0);
  await expect(insecure.locator('.app-fallback')).toContainText('http://app.example/insecure');
  await expect(insecure.locator('.app-badge')).toHaveCount(0);
});
