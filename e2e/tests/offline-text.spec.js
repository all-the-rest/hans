import { expect, test } from '@playwright/test';

import { initial, text, fixture, retain, reconnectHidden, duplicateOnline, accepted } from './offline-text-fixture.js';

test('offline submit survives same-tab reload; a hidden reconnect stays manual and retries preserve the operation', async ({ page, context }) => {
  const options = { respond: async (route, body, count) => {
    if (count === 1) return route.abort('failed');
    const status = count === 2 ? 'started-or-unknown' : 'completed';
    if (count === 3) options.rows = [...initial, { id: 2, role: 'user', content: text }];
    return route.fulfill({ status: count === 2 ? 202 : 200, json: {
      delivery: 'durable', operationId: body.operationId, id: 'receipt-fixture', messageId: 2, status,
    } });
  } };
  const calls = await fixture(page, options);
  await retain(page, context);
  expect(calls).toHaveLength(0);
  await reconnectHidden(page, context);
  await expect(page.locator('#pending-text-retry')).toBeEnabled();
  expect(calls).toHaveLength(0);
  await page.reload();
  await expect(page.locator('#pending-text')).toBeVisible();
  expect(calls).toHaveLength(0);
  await page.locator('#pending-text-retry').click();
  await expect(page.locator('#pending-text-status')).toContainText('Delivery not confirmed');
  await expect(page.locator('#pending-text-retry')).toBeEnabled();
  await page.locator('#pending-text-retry').click();
  await expect(page.locator('#pending-text-status')).toContainText('Server accepted');
  await page.locator('#pending-text-retry').click();
  await expect(page.locator('#pending-text')).toBeHidden();
  await expect(page.getByText(text, { exact: true })).toHaveCount(1);
  expect(calls).toHaveLength(3);
  expect(calls[0]).toEqual({ delivery: 'durable', operationId: expect.stringMatching(/^run-\d+-[a-f0-9]{32}$/), content: text });
  expect(calls[1]).toEqual(calls[0]);
  expect(calls[2]).toEqual(calls[0]);
  await page.reload();
  await expect(page.getByText(text, { exact: true })).toHaveCount(1);
  await expect(page.locator('#pending-text')).toBeHidden();
});

test('pending text stays scoped to the current chat; explicit discard does not send', async ({ page, context }) => {
  const calls = await fixture(page);
  await retain(page, context);
  await reconnectHidden(page, context);
  await page.getByText('Other fixture', { exact: true }).click();
  await expect(page.locator('#pending-text')).toBeVisible();
  await expect(page.locator('#pending-text-status')).toContainText('another or unavailable chat');
  await expect(page.locator('#pending-text-retry')).toBeHidden();
  await expect(page.locator('#pending-text')).not.toContainText(text);
  await page.getByText('Offline fixture', { exact: true }).click();
  await expect(page.locator('#pending-text-retry')).toBeVisible();
  await page.locator('#pending-text-discard').click();
  await expect(page.locator('#pending-text')).toBeHidden();
  expect(calls).toHaveLength(0);
});

test('failed local discard keeps the pending message available across reload', async ({ page, context }) => {
  const calls = await fixture(page);
  await retain(page, context);
  await reconnectHidden(page, context);
  await page.evaluate(() => {
    Object.defineProperty(window, 'sessionStorage', {
      configurable: true,
      get() { throw new DOMException('Synthetic storage denial', 'SecurityError'); },
    });
  });
  await page.locator('#pending-text-discard').click();
  await expect(page.locator('#status')).toContainText('Could not discard the local copy');
  await expect(page.locator('#pending-text')).toBeVisible();
  await expect(page.locator('#pending-text-discard')).toBeEnabled();
  await page.reload();
  await expect(page.locator('#pending-text')).toBeVisible();
  expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem('hans-pending-text-v1')).text)).toBe(text);
  expect(calls).toHaveLength(0);
});

test('a different verified account cannot inherit the tab-local pending text', async ({ page, context }) => {
  const options = {};
  const calls = await fixture(page, options);
  await retain(page, context);
  await reconnectHidden(page, context);
  options.account = 'another-fixture';
  await page.reload();
  await expect(page.getByText('Synthetic initial answer', { exact: true })).toBeVisible();
  await expect(page.locator('#pending-text')).toBeHidden();
  expect(await page.evaluate(() => sessionStorage.getItem('hans-pending-text-v1'))).toBeNull();
  expect(calls).toHaveLength(0);
});

test('offline slash commands stay in the composer rather than entering the pending slot', async ({ page, context }) => {
  const calls = await fixture(page);
  await context.setOffline(true);
  await page.locator('#input').fill('/goal pause');
  await page.locator('#send').click();
  await expect(page.locator('#input')).toHaveValue('/goal pause');
  await expect(page.locator('#pending-text')).toBeHidden();
  expect(calls).toHaveLength(0);
});

test('current-account verification before retry clears a switched account without sending', async ({ page, context }) => {
  const options = {};
  const calls = await fixture(page, options);
  await retain(page, context);
  await reconnectHidden(page, context);
  // The already-open session's owner does not change just because the
  // authoritative account check now returns a different account. Exercise
  // that check explicitly, without rewriting concurrent metadata snapshots.
  options.verifiedAccount = 'another-fixture';
  let release;
  options.meGate = new Promise(resolve => { release = resolve; });
  try {
    await page.locator('#pending-text-retry').click();
    await expect.poll(() => options.meStarted).toBe(true);
    await expect(page.locator('#pending-text-discard')).toBeDisabled();
    expect(calls).toHaveLength(0);
  } finally { release(); }
  await expect(page.locator('#pending-text')).toBeHidden();
  expect(await page.evaluate(() => sessionStorage.getItem('hans-pending-text-v1'))).toBeNull();
  expect(calls).toHaveLength(0);
});

test('a never-sent message survives a long wait and starts its wire identity only when sent', async ({ page, context }) => {
  const calls = await fixture(page, { respond: accepted });
  await retain(page, context);
  await reconnectHidden(page, context);
  const old = await page.evaluate(() => {
    const record = JSON.parse(sessionStorage.getItem('hans-pending-text-v1'));
    record.created = Date.now() - 13 * 60 * 60 * 1000;
    record.operationId = `run-${record.created}-${record.operationId.split('-')[2]}`;
    sessionStorage.setItem('hans-pending-text-v1', JSON.stringify(record));
    return record;
  });
  await page.reload();
  await expect(page.locator('#pending-text-preview')).toHaveText(text);
  expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem('hans-pending-text-v1')).operationId)).toBe(old.operationId);
  expect(calls).toHaveLength(0);
  await page.locator('#pending-text-retry').click();
  await expect(page.locator('#pending-text-status')).toContainText('Server accepted');
  expect(calls).toHaveLength(1);
  const sent = calls[0].operationId.split('-');
  expect(Number(sent[1])).toBeGreaterThan(old.created + 12 * 60 * 60 * 1000);
  expect(sent[2]).toBe(old.operationId.split('-')[2]);
  expect(calls[0].content).toBe(text);
  const attempted = await page.evaluate(() => JSON.parse(sessionStorage.getItem('hans-pending-text-v1')));
  expect(attempted.created).toBe(old.created);
  expect(attempted.operationId).toBe(calls[0].operationId);
  await page.reload();
  await expect(page.locator('#pending-text-status')).toContainText('Server accepted');
  expect(calls).toHaveLength(1);
});

for (const tag of ['ReceiptExpired', 'ReceiptConflict']) {
  test(`an unreconciled ${tag} retains the same local text and disarms retry`, async ({ page, context }) => {
    const calls = await fixture(page, { respond: (route, body, count) => count === 1
      ? route.abort('failed') : route.fulfill({ status: 409, json: { _tag: tag, message: 'Synthetic refusal' } }) });
    await retain(page, context);
    await reconnectHidden(page, context);
    await page.locator('#pending-text-retry').click();
    await expect(page.locator('#pending-text-status')).toContainText('Delivery not confirmed');
    // Simulate elapsed wall-clock time without firing repeated poll timers.
    await page.clock.setFixedTime(new Date(Date.now() + 13 * 60 * 60 * 1000));
    await page.reload();
    await expect(page.locator('#pending-text-preview')).toHaveText(text);
    expect(calls).toHaveLength(1);
    await page.locator('#pending-text-retry').click();
    await expect(page.locator('#pending-text-status')).toContainText('The server could not reconcile');
    expect(calls).toHaveLength(2);
    expect(calls[1]).toEqual(calls[0]);
    await expect(page.locator('#pending-text-retry')).toBeDisabled();
    await context.setOffline(true);
    await context.setOffline(false);
    await page.reload();
    await expect(page.locator('#pending-text-preview')).toHaveText(text);
    await expect(page.locator('#pending-text-retry')).toBeDisabled();
    expect(calls).toHaveLength(2);
    const blocked = await page.evaluate(() => JSON.parse(sessionStorage.getItem('hans-pending-text-v1')));
    expect(blocked.stage).toBe('blocked');
    expect(blocked.operationId).toBe(calls[0].operationId);
    expect(blocked.text).toBe(text);
  });
}

test('ordinary online messages still use the existing streaming contract', async ({ page }) => {
  const calls = await fixture(page, { respond: route => route.fulfill({ contentType: 'text/event-stream',
    body: 'data: {"type":"assistant","message":{"content":"Synthetic online reply"}}\n\ndata: {"type":"done"}\n\n',
  }) });
  await page.locator('#input').fill('Synthetic online question');
  await page.locator('#send').click();
  await expect(page.getByText('Synthetic online reply', { exact: true })).toBeVisible();
  expect(calls).toEqual([{ content: 'Synthetic online question' }]);
  await expect(page.locator('#pending-text')).toBeHidden();
});


test('after reload to another chat, an unavailable original still permits safe local discard', async ({ page, context }) => {
  const options = {};
  const calls = await fixture(page, options);
  await retain(page, context);
  options.otherFirst = true;
  options.originalUnavailable = true;
  await reconnectHidden(page, context);
  await page.reload();
  await expect(page.locator('#title')).toHaveText('Other fixture');
  await expect(page.locator('#pending-text-status')).toContainText('another or unavailable chat');
  await expect(page.locator('#pending-text-retry')).toBeHidden();
  await expect(page.locator('#pending-text')).not.toContainText(text);
  await page.getByText('Offline fixture', { exact: true }).click();
  await expect(page.locator('#title')).toHaveText('Transcript unavailable');
  await expect(page.locator('#pending-text-discard')).toBeEnabled();
  await page.locator('#pending-text-discard').click();
  await expect(page.locator('#pending-text')).toBeHidden();
  expect(await page.evaluate(() => sessionStorage.getItem('hans-pending-text-v1'))).toBeNull();
  expect(calls).toHaveLength(0);
});


test('foreground reconnect makes one automatic attempt, duplicate events and later reconnects do not resend', async ({ page, context }) => {
  const options = { respond: accepted };
  const calls = await fixture(page, options);
  await page.bringToFront();
  await retain(page, context);
  let release;
  options.meGate = new Promise(resolve => { release = resolve; });
  try {
    await context.setOffline(false);
    await expect.poll(() => options.meStarted).toBe(true);
    await duplicateOnline(page);
    expect(calls).toHaveLength(0);
  } finally { release(); }
  await expect(page.locator('#pending-text-status')).toContainText('Server accepted');
  expect(calls).toEqual([{ delivery: 'durable', operationId: expect.stringMatching(/^run-\d+-[a-f0-9]{32}$/), content: text }]);
  await duplicateOnline(page);
  await context.setOffline(true);
  await context.setOffline(false);
  await expect(page.locator('#pending-text-retry')).toBeEnabled();
  expect(calls).toHaveLength(1);
});

test('an ambiguous automatic attempt leaves only a manual same-ID retry', async ({ page, context }) => {
  const calls = await fixture(page, { respond: (route, body, count) => count === 1 ? route.abort('failed') : accepted(route, body) });
  await page.bringToFront();
  await retain(page, context);
  await context.setOffline(false);
  await expect(page.locator('#pending-text-status')).toContainText('Delivery not confirmed');
  await expect(page.locator('#pending-text-retry')).toBeEnabled();
  await duplicateOnline(page);
  expect(calls).toHaveLength(1);
  await page.locator('#pending-text-retry').click();
  await expect(page.locator('#pending-text-status')).toContainText('Server accepted');
  expect(calls).toHaveLength(2);
  expect(calls[1]).toEqual(calls[0]);
});

test('navigation during automatic preflight consumes eligibility without posting to either chat', async ({ page, context }) => {
  const options = {};
  const calls = await fixture(page, options);
  await page.bringToFront();
  await retain(page, context);
  let release;
  options.meGate = new Promise(resolve => { release = resolve; });
  try {
    await context.setOffline(false);
    await expect.poll(() => options.meStarted).toBe(true);
    await page.getByText('Other fixture', { exact: true }).click();
    await expect(page.locator('#title')).toHaveText('Other fixture');
  } finally { release(); }
  await expect(page.locator('#pending-text-discard')).toBeEnabled();
  expect(calls).toHaveLength(0);
  await page.getByText('Offline fixture', { exact: true }).click();
  await expect(page.locator('#pending-text-status')).toContainText('retry manually');
  await duplicateOnline(page);
  expect(calls).toHaveLength(0);
});

test('a typed but unsubmitted draft is never sent when the foreground reconnects', async ({ page, context }) => {
  const calls = await fixture(page);
  await context.setOffline(true);
  await page.locator('#input').fill('Unsubmitted synthetic draft');
  await context.setOffline(false);
  await duplicateOnline(page);
  await expect(page.locator('#input')).toHaveValue('Unsubmitted synthetic draft');
  await expect(page.locator('#pending-text')).toBeHidden();
  expect(calls).toHaveLength(0);
});

test('startup disarms even a previously eligible tab record and waits for manual retry', async ({ page, context }) => {
  const calls = await fixture(page);
  await retain(page, context);
  await reconnectHidden(page, context);
  // Model a reload before an earlier foreground reconnect was observed.
  await page.evaluate(() => {
    const record = JSON.parse(sessionStorage.getItem('hans-pending-text-v1'));
    record.autoEligible = true;
    sessionStorage.setItem('hans-pending-text-v1', JSON.stringify(record));
  });
  await page.reload();
  await expect(page.locator('#pending-text-status')).toContainText('retry manually');
  await duplicateOnline(page);
  expect(calls).toHaveLength(0);
  expect(await page.evaluate(() => JSON.parse(sessionStorage.getItem('hans-pending-text-v1')).autoEligible)).toBe(false);
});

test('server busy refusal does not rearm the automatic attempt', async ({ page, context }) => {
  const calls = await fixture(page, { respond: (route, body, count) => count === 1
    ? route.fulfill({ status: 409, json: { _tag: 'SessionBusy', message: 'Synthetic busy refusal' } }) : accepted(route, body) });
  await page.bringToFront();
  await retain(page, context);
  await context.setOffline(false);
  await expect(page.locator('#pending-text-status')).toContainText('Delivery not confirmed');
  await expect(page.locator('#pending-text-retry')).toBeEnabled();
  await duplicateOnline(page);
  expect(calls).toHaveLength(1);
  await page.locator('#pending-text-retry').click();
  await expect(page.locator('#pending-text-status')).toContainText('Server accepted');
  expect(calls[1]).toEqual(calls[0]);
});


test('an ordinary command becoming busy during preflight prevents the automatic message', async ({ page, context }) => {
  const options = { goal: { status: 'active', text: 'Synthetic goal' } };
  const calls = await fixture(page, options);
  await page.bringToFront();
  await retain(page, context);
  let releaseMe, releaseCommand;
  options.meGate = new Promise(resolve => { releaseMe = resolve; });
  options.commandGate = new Promise(resolve => { releaseCommand = resolve; });
  try {
    await context.setOffline(false);
    await expect.poll(() => options.meStarted).toBe(true);
    await page.locator('#goal-pause').click();
    await expect(page.locator('#stop')).toBeVisible();
    releaseMe();
    await expect(page.locator('#pending-text-discard')).toBeEnabled();
    expect(calls).toHaveLength(0);
  } finally { releaseMe(); releaseCommand(); }
  await expect(page.locator('#pending-text-retry')).toBeEnabled();
  await duplicateOnline(page);
  expect(calls).toHaveLength(0);
});

test('discarding the explicitly submitted item while offline disarms reconnect', async ({ page, context }) => {
  const calls = await fixture(page);
  await retain(page, context);
  await page.locator('#pending-text-discard').click();
  await expect(page.locator('#pending-text')).toBeHidden();
  await context.setOffline(false);
  await duplicateOnline(page);
  expect(calls).toHaveLength(0);
});


test('account change during reconnect verification clears the retained item even after ordinary chat navigation', async ({ page, context }) => {
  const options = {};
  const calls = await fixture(page, options);
  await page.bringToFront();
  await retain(page, context);
  let release;
  options.meGate = new Promise(resolve => { release = resolve; });
  try {
    await context.setOffline(false);
    await expect.poll(() => options.meStarted).toBe(true);
    options.account = 'another-fixture';
    await page.getByText('Other fixture', { exact: true }).click();
    await expect(page.locator('#title')).toHaveText('Other fixture');
  } finally { release(); }
  await expect(page.locator('#pending-text')).toBeHidden();
  expect(await page.evaluate(() => sessionStorage.getItem('hans-pending-text-v1'))).toBeNull();
  expect(calls).toHaveLength(0);
});
