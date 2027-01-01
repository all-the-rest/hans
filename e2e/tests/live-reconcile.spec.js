import { expect, test } from '@playwright/test';

const chat = { id: 'reconnect-fixture', username: 'admin', title: 'Reconnect fixture', agent: 'general' };
const other = { id: 'second-fixture', username: 'admin', title: 'Second fixture', agent: 'general' };
const row = (id, role, content) => ({ id, role, content });
const initial = [row(11, 'user', 'Initial question'), row(12, 'assistant', 'Initial answer')];
const older = [row(1, 'user', 'Older question'), row(2, 'assistant', 'Older answer')];
const completed = [...initial, row(13, 'assistant', 'Completion in another tab')];
const deferred = () => {
  let release;
  const wait = new Promise(resolve => { release = resolve; });
  return { wait, release };
};
const terminal = { type: 'run.finished', data: { sessionId: chat.id, messageId: 13 } };
const gap = { type: 'resync_required', data: {} };
const frame = value => 'data: ' + JSON.stringify(value) + '\n\n';

async function safeFulfill(route, options) {
  try {
    await route.fulfill(options);
  } catch (error) {
    // Navigation/offline interrupts in-flight mock reads.
    if (!/abort|closed|intercept/i.test(String(error))) throw error;
  }
}

const fresh = { id: 'new-fixture', username: 'admin', title: 'New fixture', agent: 'general' };

async function reconnectFixture(page, update, gate, opts = {}) {
  const calls = { events: 0, pages: 0, metadata: 0, pageLog: [], browser: 0, posts: 0, delayedPageSettled: 0 };
  await page.route('**/api/sessions', route => {
    if (route.request().method() === 'POST' && opts.newSession) {
      return route.fulfill({ json: fresh });
    }
    return route.fulfill({ json: { data: [chat, other] } });
  });
  await page.route('**/api/sessions/*/metadata', async route => {
    calls.metadata += 1;
    if (opts.openGate && route.request().url().includes(other.id)) await opts.openGate.wait;
    const id = route.request().url().includes(other.id) ? other.id
      : route.request().url().includes(fresh.id) ? fresh.id : chat.id;
    return route.fulfill({ json: id === other.id ? other : id === fresh.id ? fresh : chat });
  });
  await page.route(url => /^\/api\/sessions\/[^/]+\/messages$/.test(url.pathname) && url.searchParams.has('limit'),
    async route => {
      const url = new URL(route.request().url());
      const id = url.pathname.split('/')[3];
      const before = url.searchParams.has('before');
      calls.pageLog.push({ id, before });
      if (id === other.id) {
        const messages = [row(31, 'user', 'Second session answer')];
        if (opts.otherCompletion && calls.pageLog.filter(p => p.id === other.id).length > 1) {
          messages.push(row(32, 'assistant', 'Second session completion'));
        }
        return route.fulfill({ json: { messages, nextBefore: null } });
      }
      if (id === fresh.id) {
        return route.fulfill({ json: { messages: opts.newRows || [], nextBefore: null } });
      }
      calls.pages += 1;
      const rows = before ? older : update.rows;
      if (opts.failSecondOlder && url.searchParams.get('before') === '1') {
        return route.fulfill({ status: 500, json: { message: 'Synthetic older read failed' } });
      }
      if (!before && opts.pageGate && calls.pages > 1) {
        await opts.pageGate.wait;
        await safeFulfill(route, { json: { messages: rows, nextBefore: '11' } });
        calls.delayedPageSettled += 1;
        return;
      }
      if (!before && opts.refreshGate && calls.pages > 1) await opts.refreshGate.wait;
      return safeFulfill(route, { json: { messages: rows, nextBefore: before ? (opts.failSecondOlder ? '1' : null) : '11' } });
    });
  await page.route('**/api/sessions/*/children', route => route.fulfill({ json: { data: [] } }));
  await page.route('**/api/sessions/*/shares', route => route.fulfill({ json: { users: [], public: false } }));
  await page.route('**/api/sessions/*/browser/control', route => {
    calls.browser += 1;
    return route.fulfill({ json: { control: 'agent' } });
  });
  await page.route(/\/api\/sessions\/[^/]+\/messages$/, async route => {
    calls.posts += 1;
    if (!opts.turnGate) throw new Error('Unexpected message POST');
    await opts.turnGate.wait;
    return safeFulfill(route, { contentType: 'text/event-stream',
      body: frame({ type: 'assistant', message: { content: 'Local turn reply' } }) + frame({ type: 'done' }) });
  });
  await page.route('**/api/events', async route => {
    calls.events += 1;
    const eventNo = calls.events;
    const event = opts.eventFor ? opts.eventFor(eventNo) : terminal;
    if (event && event.status) {
      return safeFulfill(route, { status: event.status, body: 'Synthetic event stream failure' });
    }
    await gate.wait;
    return safeFulfill(route, { contentType: 'text/event-stream', body: event ? frame(event) : ': connected\n\n' });
  });
  await page.goto('/');
  await expect(page.getByText('Initial answer', { exact: true })).toBeVisible();
  return calls;
}

test('a terminal event refreshes recent idle transcripts in two tabs without duplication', async ({ page, context }) => {
  const update = { rows: initial };
  const gate = deferred();
  const second = await context.newPage();
  try {
    await Promise.all([reconnectFixture(page, update, gate), reconnectFixture(second, update, gate)]);
    update.rows = completed;
    gate.release();
    for (const tab of [page, second]) {
      await expect(tab.getByText('Completion in another tab', { exact: true })).toHaveCount(1);
      await expect(tab.getByText('Initial answer', { exact: true })).toHaveCount(1);
    }
  } finally { gate.release(); await second.close(); }
});

test('older readers retain the view; explicit refresh updates recent rows without reopening the session', async ({ page }) => {
  const update = { rows: initial };
  const gate = deferred();
  try {
    const calls = await reconnectFixture(page, update, gate);
    await expect.poll(() => calls.browser).toBe(1);
    await page.locator('#history-load').click();
    await expect(page.getByText('Older answer', { exact: true })).toBeVisible();
    await page.locator('#input').fill('Unsent draft stays here');
    update.rows = completed;
    gate.release();
    await expect(page.locator('#history-refresh')).toBeVisible();
    await expect(page.getByText('Older answer', { exact: true })).toBeVisible();
    await expect(page.getByText('Completion in another tab', { exact: true })).toHaveCount(0);
    await page.locator('#history-refresh').click();
    await expect(page.getByText('Completion in another tab', { exact: true })).toHaveCount(1);
    await expect(page.locator('#input')).toHaveValue('Unsent draft stays here');
    await expect(page.locator('#messages')).toBeFocused();
    expect(calls.browser).toBe(1);
    expect(calls.posts).toBe(0);
  } finally { gate.release(); }
});

test('a stale snapshot response does not repaint a newly selected chat', async ({ page }) => {
  const update = { rows: initial };
  const gate = deferred();
  const pageGate = deferred();
  try {
    const calls = await reconnectFixture(page, update, gate, { pageGate });
    update.rows = completed;
    gate.release();
    await expect.poll(() => calls.pages).toBeGreaterThan(1);
    await page.locator('#sessions button', { hasText: other.title }).click();
    await expect(page.getByText('Second session answer', { exact: true })).toBeVisible();
    pageGate.release();
    await expect.poll(() => calls.delayedPageSettled).toBeGreaterThan(0);
    await expect(page.locator('#title')).toHaveText(other.title);
    await expect(page.getByText('Completion in another tab', { exact: true })).toHaveCount(0);
    await expect(page.getByText('Second session answer', { exact: true })).toHaveCount(1);
  } finally { gate.release(); pageGate.release(); }
});

test('reconnect gap defers refresh while a local turn is active and preserves an unsent draft', async ({ page }) => {
  const update = { rows: initial };
  const gate = deferred();
  const turnGate = deferred();
  try {
    const calls = await reconnectFixture(page, update, gate, { turnGate, eventFor: () => gap });
    await page.locator('#input').fill('Submitted local question');
    await page.locator('#send').click();
    await expect.poll(() => calls.posts).toBe(1);
    await expect(page.locator('#stop')).toBeVisible();
    await page.locator('#input').fill('Next unsent draft');
    update.rows = [...completed, row(14, 'user', 'Submitted local question'), row(15, 'assistant', 'Local turn reply')];
    gate.release();
    await expect(page.locator('#history-refresh')).toBeVisible();
    await expect(page.locator('#history-refresh')).toBeDisabled();
    expect(calls.pages).toBe(1);
    turnGate.release();
    await expect(page.getByText('Completion in another tab', { exact: true })).toHaveCount(1);
    await expect(page.getByText('Local turn reply', { exact: true })).toHaveCount(1);
    await expect(page.locator('#input')).toHaveValue('Next unsent draft');
    expect(calls.posts).toBe(1);
  } finally { gate.release(); turnGate.release(); }
});

test('online recovery refreshes a missed event snapshot without resubmitting text', async ({ page, context }) => {
  const update = { rows: initial };
  const gate = deferred();
  try {
    const calls = await reconnectFixture(page, update, gate, { eventFor: n => n === 1 ? terminal : null });
    await expect.poll(() => calls.events).toBe(1);
    update.rows = [...initial, row(13, 'assistant', 'Connection established')];
    gate.release();
    // The first event's visible result proves the handshake was processed.
    await expect(page.getByText('Connection established', { exact: true })).toBeVisible();
    await context.setOffline(true);
    await expect.poll(() => page.evaluate(() => navigator.onLine)).toBe(false);
    update.rows = completed;
    await context.setOffline(false);
    await expect.poll(() => page.evaluate(() => navigator.onLine)).toBe(true);
    await expect.poll(() => calls.events).toBeGreaterThan(1);
    await expect(page.getByText('Completion in another tab', { exact: true })).toHaveCount(1);
    expect(calls.posts).toBe(0);
  } finally { gate.release(); await context.setOffline(false); }
});

test('mounted widgets are not replaced implicitly when a terminal event arrives', async ({ page }) => {
  const widget = { id: 12, role: 'ui', content: '', blocks: [
    { kind: 'applet', id: 'reconnect-widget', title: 'Fixture widget', src: 'https://fixture-widget.example/view', height: 240 },
  ] };
  const update = { rows: [...initial, { ...widget, id: 13 }] };
  const gate = deferred();
  let requests = 0;
  try {
    await page.route('https://fixture-widget.example/**', route => {
      requests += 1;
      return route.fulfill({ contentType: 'text/html', body: '<!doctype html><button>Widget ready</button>' });
    });
    const calls = await reconnectFixture(page, update, gate);
    const card = page.locator('.app-card[data-app-id="reconnect-widget"]');
    await card.scrollIntoViewIfNeeded();
    await expect(page.frameLocator('.app-card[data-app-id="reconnect-widget"] iframe').getByText('Widget ready')).toBeVisible();
    await expect.poll(() => requests).toBe(1);
    await card.evaluate(element => { element.dataset.fixtureMarker = 'retained'; });
    update.rows = [...update.rows, row(14, 'assistant', 'New widget-adjacent answer')];
    gate.release();
    await expect(page.locator('#history-refresh')).toBeVisible();
    await expect(card).toHaveAttribute('data-fixture-marker', 'retained');
    expect(requests).toBe(1);
    expect(calls.posts).toBe(0);
  } finally { gate.release(); }
});


test('successful explicit recent refresh clears a previous older-page error', async ({ page }) => {
  const update = { rows: initial };
  const gate = deferred();
  try {
    await reconnectFixture(page, update, gate, { failSecondOlder: true });
    await page.locator('#history-load').click();
    await expect(page.getByText('Older answer', { exact: true })).toBeVisible();
    await page.locator('#history-load').click();
    await expect(page.locator('#history-status')).toContainText('Could not load transcript');
    await expect(page.locator('#history-load')).toHaveText('Retry older messages');
    update.rows = completed;
    gate.release();
    await expect(page.locator('#history-refresh')).toBeVisible();
    await page.locator('#history-refresh').click();
    await expect(page.getByText('Completion in another tab', { exact: true })).toHaveCount(1);
    await expect(page.locator('#history-status')).not.toContainText('Could not load transcript');
    await expect(page.locator('#history-load')).toHaveText('Load older messages');
  } finally { gate.release(); }
});

test('a healthy initial event-stream handshake does not redundantly refetch the transcript', async ({ page }) => {
  const gate = deferred();
  try {
    const calls = await reconnectFixture(page, { rows: initial }, gate, { eventFor: () => null });
    const handshake = page.waitForResponse('**/api/events');
    gate.release();
    await (await handshake).finished();
    // Let any erroneous 80 ms coalesced refresh reach the page route.
    await page.evaluate(() => new Promise(resolve => setTimeout(resolve, 200)));
    expect(calls.events).toBe(1);
    await expect(page.locator('#history-refresh')).toBeHidden();
    expect(calls.pages).toBe(1);
    expect(calls.metadata).toBe(1);
  } finally { gate.release(); }
});

test('a first failed event handshake reconciles once on the successful retry', async ({ page }) => {
  const update = { rows: initial };
  const gate = deferred();
  try {
    const calls = await reconnectFixture(page, update, gate, { eventFor: n => n === 1 ? { status: 503 } : null });
    await expect.poll(() => calls.events).toBe(1);
    update.rows = completed;
    // Only the failed handshake can arm recovery on this natural 5 s retry.
    await expect.poll(() => calls.events, { timeout: 10000 }).toBe(2);
    gate.release();
    await expect(page.getByText('Completion in another tab', { exact: true })).toHaveCount(1);
    await expect.poll(() => calls.pages).toBe(2);
    await expect(page.locator('#history-refresh')).toBeHidden();
  } finally { gate.release(); }
});

test('invalidation while opening refreshes the newly selected transcript exactly once', async ({ page }) => {
  const update = { rows: initial };
  const gate = deferred();
  const openGate = deferred();
  try {
    const calls = await reconnectFixture(page, update, gate, { openGate, eventFor: n => n === 1 ? gap : null });
    await expect.poll(() => calls.events).toBe(1);
    await page.locator('#sessions button', { hasText: other.title }).click();
    gate.release();
    // `resync_required` lands while the new session's metadata request is held.
    await expect.poll(() => calls.metadata).toBeGreaterThan(1);
    await expect(page.locator('#history-refresh')).toBeDisabled();
    openGate.release();
    await expect(page.getByText('Second session answer', { exact: true })).toBeVisible();
    await expect.poll(() => calls.pageLog.filter(p => p.id === other.id && !p.before).length).toBe(2);
    await expect(page.locator('#history-refresh')).toBeHidden();
    await expect(page.getByText('Completion in another tab', { exact: true })).toHaveCount(0);
  } finally { gate.release(); openGate.release(); }
});

test('a terminal event for the opening session reconciles once after metadata arrives', async ({ page }) => {
  const gate = deferred();
  const openGate = deferred();
  try {
    const calls = await reconnectFixture(page, { rows: initial }, gate, {
      openGate, otherCompletion: true,
      eventFor: n => n === 1 ? { type: 'run.finished', data: { sessionId: other.id, messageId: 32 } } : { status: 503 },
    });
    await page.locator('#sessions button', { hasText: other.title }).click();
    await expect.poll(() => calls.metadata).toBe(2);
    await expect.poll(() => calls.pageLog.some(p => p.id === other.id)).toBe(true);
    gate.release();
    // EOF has been consumed; failed reconnects cannot trigger handshake recovery.
    await expect.poll(() => calls.events, { timeout: 10000 }).toBeGreaterThan(1);
    openGate.release();
    await expect(page.getByText('Second session completion', { exact: true })).toHaveCount(1);
    expect(calls.pageLog.filter(p => p.id === other.id && !p.before)).toHaveLength(2);
  } finally { gate.release(); openGate.release(); }
});

test('a newly created session supports reconnect reconciliation without reopening', async ({ page }) => {
  const gate = deferred();
  try {
    const calls = await reconnectFixture(page, { rows: initial }, gate, {
      newSession: true, newRows: [row(41, 'assistant', 'Fresh chat recovered answer')], eventFor: n => n === 1 ? gap : null,
    });
    await expect.poll(() => calls.events).toBe(1);
    await page.locator('#new').click();
    await expect(page.locator('#title')).toHaveText(fresh.title);
    gate.release();
    await expect(page.getByText('Fresh chat recovered answer', { exact: true })).toHaveCount(1);
    await expect.poll(() => calls.pageLog.filter(p => p.id === fresh.id).length).toBe(1);
    await expect(page.locator('#history-refresh')).toBeHidden();
  } finally { gate.release(); }
});

test('automatic refresh follows focus between session buttons and announces status in a persistent polite region', async ({ page }) => {
  const update = { rows: initial };
  const gate = deferred();
  const refreshGate = deferred();
  try {
    const calls = await reconnectFixture(page, update, gate, { refreshGate });
    const first = page.locator('#sessions button.session', { hasText: chat.title });
    const second = page.locator('#sessions button.session', { hasText: other.title });
    await first.focus();
    await expect(first).toBeFocused();
    update.rows = completed;
    gate.release();
    await expect(page.locator('#announcer')).toHaveAttribute('aria-live', 'polite');
    await expect(page.locator('#announcer')).toHaveText('Refreshing recent transcript…');
    await expect.poll(() => calls.pages).toBeGreaterThan(1);
    await second.focus();
    await expect(second).toBeFocused();
    refreshGate.release();
    await expect(page.getByText('Completion in another tab', { exact: true })).toHaveCount(1);
    await expect(second).toBeFocused();
  } finally { gate.release(); refreshGate.release(); }
});

test('refresh preserves moved focus and announces history alongside another chat’s pending message', async ({ page }) => {
  const gate = deferred();
  const refreshGate = deferred();
  const update = { rows: initial };
  try {
    await page.addInitScript(session => {
      const created = Date.now();
      sessionStorage.setItem('hans-pending-text-v1', JSON.stringify({
        owner: 'admin', session, created, text: 'Pending draft', operationId: `run-${created}-fixture`,
        stage: 'pending', autoEligible: false,
      }));
    }, other.id);
    const calls = await reconnectFixture(page, update, gate, { refreshGate });
    const session = page.locator('#sessions button.session', { hasText: other.title });
    await session.focus();
    await expect(session).toBeFocused();
    update.rows = completed;
    gate.release();
    await expect.poll(() => calls.pages).toBeGreaterThan(1);
    await expect(page.locator('#announcer')).toContainText('pending message for another or unavailable chat');
    await expect(page.locator('#announcer')).toContainText('Refreshing recent transcript…');
    await page.locator('#input').focus();
    refreshGate.release();
    await expect(page.getByText('Completion in another tab', { exact: true })).toHaveCount(1);
    await expect(page.locator('#input')).toBeFocused();
  } finally { gate.release(); refreshGate.release(); }
});
