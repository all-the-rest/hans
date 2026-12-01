import { expect, test } from '@playwright/test';

const basic = (user) => 'Basic ' + Buffer.from(`${user}:test-password`).toString('base64');

// The stream is held open until the test releases it: no `done` event may
// arrive before Stop is pressed, otherwise the composer would reset on its own.
const SSE_DONE = 'data: {"type":"done"}\n\n';

test('stop interrupts a running turn, reports errors and never sticks the composer', async ({
  page,
  request,
  baseURL,
}) => {
  const messages = [];
  const interrupts = [];
  const messageGates = [];
  let interruptStatus = 200;
  let interruptBody = JSON.stringify({ interrupted: true });
  let releaseFirstInterrupt;
  const firstInterruptGate = new Promise((resolve) => { releaseFirstInterrupt = resolve; });

  await page.route('**/api/sessions/*/messages', async (route) => {
    messages.push({
      url: route.request().url(),
      body: route.request().postData(),
      authorization: route.request().headers().authorization,
    });
    let release;
    const gate = new Promise((resolve) => { release = resolve; });
    messageGates.push(release);
    await gate;
    await route.fulfill({ status: 200, contentType: 'text/event-stream', body: SSE_DONE });
  });

  await page.route('**/api/sessions/*/interrupt', async (route) => {
    interrupts.push({
      url: route.request().url(),
      body: route.request().postData(),
      authorization: route.request().headers().authorization,
    });
    if (interrupts.length === 1) {
      // Keep the first response pending so "stopping…" is observable, then
      // let the held SSE stream close with an ordinary done event.
      await firstInterruptGate;
      messageGates[0]();
    }
    await route.fulfill({ status: interruptStatus, contentType: 'application/json', body: interruptBody });
  });

  await page.goto('/');
  await expect(page.locator('#sessions .session').first()).toBeVisible();
  await expect(page.locator('#title')).not.toHaveText('Hans');
  await expect(page.locator('#send')).toBeVisible();
  await expect(page.locator('#stop')).toBeHidden();
  await expect(page.locator('#composer')).toHaveAttribute('aria-busy', 'false');

  await page.fill('#input', 'please stop this turn');
  await page.click('#send');
  await expect.poll(() => messages.length).toBe(1);
  await expect(page.locator('#stop')).toBeVisible();
  await expect(page.locator('#stop')).toBeEnabled();
  await expect(page.locator('#send')).toBeHidden();
  await expect(page.locator('#composer')).toHaveAttribute('aria-busy', 'true');
  await expect(page.locator('#status')).toContainText('working');

  await page.click('#stop');
  await expect(page.locator('#status')).toContainText('stopping…');
  await expect.poll(() => interrupts.length).toBe(1);
  expect(interrupts[0].url).toContain('/sessions/');
  expect(interrupts[0].url).toMatch(/\/api\/sessions\/[^/]+\/interrupt$/);
  expect(messages[0].url).toMatch(/\/api\/sessions\/[^/]+\/messages$/);
  expect(interrupts[0].url).toBe(messages[0].url.replace(/\/messages$/, '/interrupt'));
  expect(interrupts[0].body || '').toBe('');
  expect(interrupts[0].authorization).toBe(messages[0].authorization);

  releaseFirstInterrupt();
  await expect(page.locator('#status')).toContainText('stopped');
  await expect(page.locator('#send')).toBeVisible();
  await expect(page.locator('#send')).toBeEnabled();
  await expect(page.locator('#stop')).toBeHidden();
  await expect(page.locator('#composer')).toHaveAttribute('aria-busy', 'false');

  // A foreign (not owner-scoped) id yields 404 on the real server.
  const bobSessions = await request.get(`${baseURL}/api/sessions`, {
    headers: { authorization: basic('bob') },
  });
  expect(bobSessions.ok()).toBeTruthy();
  const bobId = (await bobSessions.json()).data[0].id;
  const foreign = await request.post(`${baseURL}/api/sessions/${bobId}/interrupt`, {
    headers: { authorization: basic('admin') },
  });
  expect(foreign.status()).toBe(404);

  // Drive the same UI code path with that 404: the failure must be visible,
  // never swallowed, and the keyboard must be able to activate Stop.
  interruptStatus = 404;
  interruptBody = JSON.stringify({ message: 'Not found' });
  await page.fill('#input', 'try an unavailable session');
  await page.click('#send');
  await expect.poll(() => messages.length).toBe(2);
  await expect(page.locator('#stop')).toBeEnabled();
  await page.locator('#stop').focus();
  await page.keyboard.press('Enter');
  await expect.poll(() => interrupts.length).toBe(2);
  await expect(page.locator('#status')).toContainText('stop failed · Not found');
  await expect(page.locator('#messages')).toContainText('Not found');

  // Even after the failed stop, ending the held stream restores the composer.
  messageGates[1]();
  await expect(page.locator('#send')).toBeVisible();
  await expect(page.locator('#send')).toBeEnabled();
  await expect(page.locator('#stop')).toBeHidden();
  await expect(page.locator('#composer')).toHaveAttribute('aria-busy', 'false');

  // Stop replaces Send during a turn; the 390px drawer still has no overflow.
  await page.setViewportSize({ width: 390, height: 844 });
  await page.fill('#input', 'check the mobile action');
  await page.click('#send');
  await expect.poll(() => messages.length).toBe(3);
  await expect(page.locator('#stop')).toBeVisible();
  await expect(page.locator('#send')).toBeHidden();
  await page.click('#menu');
  await expect(page.locator('#menu')).toHaveAttribute('aria-expanded', 'true');
  await page.keyboard.press('Escape');
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  expect(overflow).toBeLessThanOrEqual(1);
  messageGates[2]();
});
