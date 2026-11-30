//! Route/state manifest for the UI-review screenshot harness.
//! The generic spec reads this file: adding a route is a manifest edit only.
//! All states use the single seeded Hans server from e2e/globalSetup.js.

const BASE = `http://127.0.0.1:${process.env.E2E_PORT || 8902}`;

export const uiReviewConfig = {
  outputDir: 'test-results/ui-screenshots',
  primaryOrigin: BASE,
  // Must match the Playwright projects exactly; labels resolve by dimensions.
  viewportSizes: {
    desktop: { width: 1440, height: 900 },
    mobile: { width: 390, height: 844 },
  },
  scrollContainerSelector: '#messages',
};

/** The session list is an off-canvas drawer below 768px (#15). */
async function openDrawerIfNeeded(page) {
  const width = page.viewportSize().width;
  if (width < 768) {
    await page.click('#menu');
    await page.waitForFunction(
      () => document.querySelector('#menu')?.getAttribute('aria-expanded') === 'true',
    );
  }
}

/** Wait for the initial auto-open; otherwise a late openSession() can clear
 *  the messages our prepare steps are about to add. */
async function initialLoad(page) {
  await page.goto('/');
  await page.waitForFunction(() => document.querySelector('#title')?.textContent !== 'Hans');
  await page.waitForTimeout(250);
}

/** Open the seeded parent transcript with its indented subagent row. */
async function openSeeded(page) {
  await initialLoad(page);
  await openDrawerIfNeeded(page);
  await page
    .locator('#sessions button', { hasText: 'delegate the inspection' })
    .first()
    .click();
  await page.waitForFunction(
    () => document.querySelector('#title')?.textContent === 'delegate the inspection',
  );
  await page.waitForFunction(() =>
    document.querySelector('#messages')?.textContent?.includes('child answer 42'),
  );
}

/** Create a fresh session: an honest empty transcript, not a fake fixture. */
async function openEmpty(page) {
  await initialLoad(page);
  await openDrawerIfNeeded(page);
  const before = await page.locator('#sessions .session').count();
  await page.click('#new');
  await page.waitForFunction(
    (count) => document.querySelectorAll('#sessions .session').length > count,
    before,
  );
  await page.locator('#messages').waitFor({ state: 'visible' });
}

export const routes = [
  {
    name: 'home',
    state: 'filled',
    expectedTitle: 'Hans',
    note: 'Seeded parent/subagent conversation, agent picker and live status.',
    visibleSelector: '#messages .msg.user',
    prepare: openSeeded,
  },
  {
    name: 'transcript',
    state: 'empty',
    expectedTitle: 'Hans',
    note: 'Fresh session: deliberate empty state with a usable composer.',
    visibleSelector: '#composer',
    prepare: openEmpty,
  },
  {
    name: 'applet',
    state: 'filled',
    expectedTitle: 'Hans',
    note: 'Sandboxed applet card from a real SSE-shaped ui event (#21).',
    visibleSelector: '.app-card iframe',
    prepare: async (page) => {
      await page.route('https://app.example/**', (route) =>
        route.fulfill({
          contentType: 'text/html',
          body: `<!doctype html><html><head><meta charset="utf-8">
          <style>body{margin:0;font:14px system-ui;background:#0d1117;color:#e6edf3;
          display:grid;place-items:center;height:100vh}
          button{background:#238636;color:#fff;border:0;border-radius:6px;padding:10px 16px}</style>
          </head><body><button id="app-send">Send from app</button></body></html>`,
        }),
      );
      await openSeeded(page);
      await page.evaluate(() =>
        window.hansAppEvent({
          type: 'ui',
          message: {
            blocks: [
              {
                kind: 'applet',
                id: 'app-review',
                title: 'Review App',
                src: 'https://app.example/app',
                height: 240,
              },
            ],
          },
        }),
      );
      await page.locator('.app-card iframe').waitFor({ state: 'visible' });
    },
  },
];
