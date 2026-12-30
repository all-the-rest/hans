import { expect, test } from '@playwright/test';

// The app owns its own markup; it only speaks the narrow postMessage schema.
const APP_BODY = `<!doctype html><html><head><meta charset="utf-8"></head><body>
<button id="app-send" type="button">Send from app</button>
<script>
document.getElementById('app-send').addEventListener('click', function () {
  parent.postMessage({
    hansApp: 1,
    appId: 'app-e2e',
    action: 'message',
    payload: { content: 'message from the sandboxed app' }
  }, '*');
});
// A visible button is not proof the listener is attached on a slow runner.
document.body.setAttribute('data-ready', '1');
</script>
</body></html>`;

test('an applet frame posts normal messages and surfaces 409s', async ({ page, baseURL }) => {
  // The production header CSP on / now carries `frame-src https:` as well,
  // so this test exercises the real header + meta policy intersection.
  await page.route('https://app.example/**', (route) =>
    route.fulfill({
      status: 200,
      contentType: 'text/html; charset=utf-8',
      body: APP_BODY,
    }),
  );

  const posted = [];
  const capture = async (route) => {
    posted.push({
      url: route.request().url(),
      body: JSON.parse(route.request().postData() || '{}'),
    });
  };
  await page.route('**/api/sessions/*/messages', async (route) => {
    await capture(route);
    await route.fulfill({
      status: 200,
      contentType: 'text/event-stream',
      body: 'data: {"type":"done"}\n\n',
    });
  });

  await page.goto('/');
  await expect(page.locator('#sessions .session').first()).toBeVisible();
  await expect(page.locator('#title')).not.toHaveText('Hans');

  // Seed the same SSE-shaped event the server emits for a ui tool call.
  await page.evaluate(() => window.hansAppEvent({
    type: 'ui',
    message: {
      blocks: [{
        kind: 'applet',
        id: 'app-e2e',
        title: 'E2E App',
        src: 'https://app.example/app',
        height: 240,
      }],
    },
  }));

  const iframe = page.locator('.app-card iframe');
  await expect(iframe).toHaveCount(1);
  await expect(iframe).toHaveAttribute('sandbox', 'allow-scripts');
  await expect(iframe).toHaveAttribute('referrerpolicy', 'no-referrer');
  await expect(iframe).toHaveAttribute('allow', /clipboard-write/);
  await expect(iframe).toHaveAttribute('src', 'https://app.example/app');

  const appButton = page.frameLocator('.app-card iframe').locator('#app-send');
  await expect(appButton).toBeVisible();
  await expect
    .poll(async () => {
      const frame = page.frames().find((candidate) => candidate.url() === 'https://app.example/app');
      return frame ? frame.evaluate(() => document.body.getAttribute('data-ready')) : null;
    })
    .toBe('1');
  await appButton.click();

  await expect.poll(() => posted.length, { timeout: 15_000 }).toBe(1);
  expect(posted[0].url).toMatch(/\/api\/sessions\/[^/]+\/messages$/);
  expect(posted[0].body).toEqual({ content: 'message from the sandboxed app' });
  await expect(page.locator('.msg.user').last()).toContainText('message from the sandboxed app');

  // Forged messages from anywhere else are rejected, including one from a
  // different frame with a mismatched appId.
  await page.evaluate(() => {
    window.postMessage({
      hansApp: 1, appId: 'app-e2e', action: 'message',
      payload: { content: 'forged from host' },
    }, '*');
  });
  await page.evaluate(() => {
    const frame = document.querySelector('.app-card iframe');
    frame.contentWindow.postMessage({
      hansApp: 1, appId: 'some-other-app', action: 'message',
      payload: { content: 'forged app id' },
    }, '*');
  });
  await expect.poll(() => posted.length).toBe(1);

  await expect(page.locator('#send')).toBeEnabled();

  // A run that is still active answers 409; the UI shows it and retries are
  // left to the user (no automatic re-send).
  await page.unroute('**/api/sessions/*/messages');
  await page.route('**/api/sessions/*/messages', async (route) => {
    await capture(route);
    await route.fulfill({
      status: 409,
      contentType: 'application/json',
      body: JSON.stringify({ _tag: 'SessionBusy', message: 'session is already running' }),
    });
  });
  await appButton.click();
  await expect(page.locator('#messages')).toContainText('HTTP 409');
  await expect(page.locator('.app-card .app-status')).toContainText('HTTP 409');
  expect(posted).toHaveLength(2);

  // Non-https src never becomes a frame; the fallback card shows the URL.
  await page.evaluate(() => window.hansAppEvent({
    type: 'ui',
    message: {
      blocks: [{ kind: 'applet', id: 'app-http', title: 'Insecure', src: 'http://app.example/insecure' }],
    },
  }));
  await expect(page.locator('.app-card[data-app-id="app-http"] iframe')).toHaveCount(0);
  await expect(page.locator('.app-card[data-app-id="app-http"] .app-fallback')).toContainText('http://app.example/insecure');
});
