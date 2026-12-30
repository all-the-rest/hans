import { expect, test } from '@playwright/test';

const owner = { id: 'lazy-owner', username: 'admin', title: 'Lazy owner', agent: 'general' };
const shared = { id: 'lazy-shared', username: 'bob', title: 'Lazy shared', agent: 'general' };
const other = { id: 'lazy-other', username: 'admin', title: 'Lazy other', agent: 'general' };
const third = { id: 'lazy-third', username: 'admin', title: 'Lazy third', agent: 'general' };
const message = (id, role, content, extra = {}) => ({ id, role, content, ...extra });
const turns = (first, last) => {
  const rows = [];
  for (let n = first; n <= last; n += 1) {
    rows.push(message(n * 10, 'user', 'Long turn ' + n + ' question'));
    if (n === 25) {
      rows.push(message(n * 10 + 1, 'assistant', '', { tool_calls: [{ id: 'older-tool', name: 'inspect', arguments: {} }] }));
      rows.push(message(n * 10 + 2, 'tool', 'older result', { tool_call_id: 'older-tool' }));
    }
    rows.push(message(n * 10 + 3, 'assistant', ('Long turn ' + n + ' response ').repeat(7)));
  }
  return rows;
};
const gate = () => {
  let release;
  const wait = new Promise((resolve) => { release = resolve; });
  return { wait, release };
};

async function fixture(page, readPage, opts = {}) {
  const calls = { full: 0, metadata: 0, pages: [] };
  await page.route('**/api/sessions', (route) =>
    route.request().method() === 'GET'
      ? route.fulfill({ json: { data: [owner, shared] } }) : route.continue());
  await page.route('**/api/sessions/*/metadata', (route) => {
    calls.metadata += 1;
    const id = new URL(route.request().url()).pathname.split('/')[3];
    return route.fulfill({ json: id === shared.id ? shared : owner });
  });
  await page.route((url) => /^\/api\/sessions\/[^/]+$/.test(url.pathname), (route) => {
    calls.full += 1;
    return opts.legacy
      ? route.fulfill({ json: { ...owner, messages: Array.from({ length: 1000 }, (_, i) => message(i + 1, 'user', 'legacy ' + i)) } })
      : route.fulfill({ status: 500, body: 'Full transcript must not be fetched' });
  });
  await page.route((url) => /^\/api\/sessions\/[^/]+\/messages$/.test(url.pathname) && url.searchParams.has('limit'),
    async (route) => {
      const url = new URL(route.request().url());
      const id = url.pathname.split('/')[3];
      const before = url.searchParams.get('before');
      expect(url.searchParams.get('limit')).toBe('20');
      calls.pages.push({ id, before });
      const result = await readPage(id, before);
      try {
        await route.fulfill(result && result.status
          ? { status: result.status, json: { message: 'Fixture page failed' } } : { json: result });
      } catch (error) {
        // The application aborts a pending request when switching sessions.
        if (!/abort|closed|intercept/i.test(String(error))) throw error;
      }
    });
  await page.route('**/api/sessions/*/children', (route) => route.fulfill({ json: { data: [] } }));
  await page.route('**/api/sessions/*/shares', (route) => route.fulfill({ json: { users: [], public: false } }));
  await page.route('**/api/sessions/*/browser/control', (route) => route.fulfill({ json: { control: 'agent' } }));
  return calls;
}

test('recent transcript pages prepend without losing live turns or the scroll anchor', async ({ page }) => {
  const older = gate();
  const stream = gate();
  let failed = false;
  const calls = await fixture(page, async (_id, before) => {
    if (before === null) return { messages: turns(41, 60), nextBefore: '410' };
    if (before === '410') {
      await older.wait;
      return { messages: turns(21, 40), nextBefore: '210' };
    }
    if (before === '210') return { messages: turns(20, 20), nextBefore: '200' };
    if (!failed) { failed = true; return { status: 413 }; }
    return { messages: turns(1, 19), nextBefore: null };
  });
  await page.route('**/api/sessions/*/messages', async (route) => {
    expect(route.request().method()).toBe('POST');
    await stream.wait;
    await route.fulfill({ contentType: 'text/event-stream',
      body: 'data: {"type":"assistant","message":{"content":"streamed live response"}}\n\ndata: {"type":"done"}\n\n' });
  });
  try {
    await page.goto('/');
    await expect(page.locator('#title')).toHaveText(owner.title);
    await expect(page.locator('#messages')).toContainText('Long turn 60 question');
    await expect(page.locator('#messages')).not.toContainText('Long turn 20 question');
    expect(calls.pages).toEqual([{ id: owner.id, before: null }]);
    expect(calls.full).toBe(0);
    await page.fill('#input', 'live input');
    await page.click('#send');
    await expect(page.locator('#messages')).toContainText('live input');

    const anchor = page.locator('.msg.user .bubble', { hasText: 'Long turn 50 question' });
    await anchor.scrollIntoViewIfNeeded();
    await expect(anchor).toBeInViewport();
    await page.getByRole('button', { name: 'Load older messages' }).click();
    await expect.poll(() => calls.pages.length).toBe(2);
    const top = (await anchor.boundingBox()).y;

    stream.release();
    await expect(page.locator('#messages')).toContainText('streamed live response');
    await expect.poll(() => calls.metadata).toBeGreaterThan(1);
    expect(calls.full).toBe(0);
    older.release();
    await expect(page.locator('#messages')).toContainText('Long turn 21 question');
    await expect.poll(async () => Math.abs((await anchor.boundingBox()).y - top)).toBeLessThanOrEqual(3);
    await expect(page.locator('.tool summary')).toContainText('inspect · done');
    await expect(page.locator('.msg.user .bubble', { hasText: 'live input' })).toHaveCount(1);
    await expect(page.locator('.msg.assistant .bubble', { hasText: 'streamed live response' })).toHaveCount(1);
    expect(await page.locator('.msg.user .bubble', { hasText: /^Long turn / }).allTextContents()).toEqual(
      Array.from({ length: 40 }, (_, i) => 'Long turn ' + (i + 21) + ' question'));

    await page.getByRole('button', { name: 'Load older messages' }).click();
    await expect(page.locator('#messages')).toContainText('Long turn 20 question');
    // A non-null cursor on a short page is not exhaustion.
    await page.getByRole('button', { name: 'Load older messages' }).click();
    await expect(page.locator('#history-status')).toContainText('exceeds');
    await expect(page.locator('#history-status')).toContainText('no messages were silently skipped');
    await page.getByRole('button', { name: 'Retry older messages' }).click();
    await expect(page.locator('#messages')).toContainText('Long turn 1 question');
    await expect(page.locator('#history-load')).toBeHidden();
    expect(calls.pages.map((call) => call.before)).toEqual([null, '410', '210', '200', '200']);
    expect(calls.full).toBe(0);
  } finally { older.release(); stream.release(); }
});

test('late older page cannot repaint a switched or revoked shared transcript', async ({ page }) => {
  const delayed = gate();
  const calls = await fixture(page, async (id, before) => {
    if (id === shared.id) return before === null
      ? { messages: [message(10, 'user', 'shared marker')], nextBefore: '10' } : { status: 404 };
    if (before === null) return { messages: turns(41, 60), nextBefore: '410' };
    await delayed.wait;
    return { messages: turns(21, 40), nextBefore: null };
  });
  try {
    await page.goto('/');
    await expect(page.locator('#title')).toHaveText(owner.title);
    await page.getByRole('button', { name: 'Load older messages' }).click();
    await expect.poll(() => calls.pages.length).toBe(2);
    await page.locator('#sessions .session', { hasText: shared.title }).click();
    await expect(page.locator('#messages')).toContainText('shared marker');
    await expect(page.locator('#composer')).toBeHidden();
    delayed.release();
    await expect(page.locator('#messages')).not.toContainText('Long turn');
    await page.getByRole('button', { name: 'Load older messages' }).click();
    await expect(page.locator('#history-status')).toContainText('Could not load transcript');
    await expect(page.locator('#messages')).not.toContainText('shared marker');
    await expect(page.locator('#composer')).toBeHidden();
    expect(calls.full).toBe(0);
  } finally { delayed.release(); }
});

test('explicit legacy capability fallback is bounded visibly', async ({ page }) => {
  await page.route('**/api/health', (route) => route.fulfill({ json: { ok: true } }));
  const calls = await fixture(page, () => { throw new Error('Legacy must not request pages'); }, { legacy: true });
  await page.goto('/');
  await expect(page.locator('#title')).toHaveText(owner.title);
  await expect(page.locator('#history-status')).toContainText('at most 1,000 messages');
  expect(calls.full).toBe(1);
  expect(calls.metadata).toBe(0);
  expect(calls.pages).toHaveLength(0);
});

test('largest newest turn reports the limit and retries without legacy fetch', async ({ page }) => {
  let retry = false;
  const calls = await fixture(page, () => retry
    ? { messages: [message(10, 'user', 'retry success')], nextBefore: null } : { status: 413 });
  await page.goto('/');
  await expect(page.locator('#history-status')).toContainText('exceeds');
  await expect(page.locator('#composer')).toBeHidden();
  retry = true;
  await page.getByRole('button', { name: 'Retry transcript' }).click();
  await expect(page.locator('#messages')).toContainText('retry success');
  await expect(page.locator('#composer')).toBeVisible();
  expect(calls.full).toBe(0);
});

test('offscreen applet waits for activation and counts timeout only after src', async ({ page }) => {
  await page.clock.install();
  const slow = gate();
  const requests = [];
  const applet = (id, url) => message(id, 'ui', '', {
    blocks: [{ kind: 'applet', id: 'lazy-app', title: 'Lazy app', src: url, height: 240 }],
  });
  await page.route('https://lazy-app.example/**', async (route) => {
    requests.push(route.request().url());
    if (route.request().url().endsWith('/slow')) await slow.wait;
    try { await route.fulfill({ contentType: 'text/html', body: '<!doctype html><button>app ready</button>' }); }
    catch (error) { if (!/abort|closed|intercept/i.test(String(error))) throw error; }
  });
  await fixture(page, (id) => id === owner.id
    ? { messages: [applet(1, 'https://lazy-app.example/slow'), ...turns(1, 19)], nextBefore: null }
    : { messages: [applet(1, 'https://lazy-app.example/fast')], nextBefore: null });
  try {
    await page.goto('/');
    await expect(page.locator('#title')).toHaveText(owner.title);
    const card = page.locator('.app-card[data-app-id="lazy-app"]');
    await expect(card).toHaveCount(1);
    await expect(card.locator('iframe')).toHaveCount(0);
    await page.clock.fastForward(11000);
    await expect(card.locator('.app-fallback')).toHaveCount(0);
    expect(requests).toHaveLength(0);
    await card.scrollIntoViewIfNeeded();
    const frame = card.locator('iframe');
    await expect(frame).toHaveAttribute('sandbox', 'allow-scripts');
    await expect(frame).toHaveAttribute('referrerpolicy', 'no-referrer');
    await expect(frame).toHaveAttribute('allow', /clipboard-write/);
    await expect.poll(() => requests).toEqual(['https://lazy-app.example/slow']);
    await page.clock.fastForward(11000);
    await expect(card.locator('.app-fallback')).toContainText('app did not load');
    await expect(card.locator('iframe')).toHaveCount(0);
    await page.locator('#sessions .session', { hasText: shared.title }).click();
    await expect(page.locator('#title')).toHaveText(shared.title);
    await expect(card.locator('iframe')).toHaveAttribute('src', 'https://lazy-app.example/fast');
    await expect(page.frameLocator('.app-card iframe').getByText('app ready')).toBeVisible();
    slow.release();
    await page.clock.fastForward(11000);
    await expect(card.locator('.app-fallback')).toHaveCount(0);
    expect(requests).toEqual(['https://lazy-app.example/slow', 'https://lazy-app.example/fast']);
  } finally { slow.release(); }
});

test('a completed stream cannot unlock or write into the next turn in the same session', async ({ page }) => {
  await page.addInitScript(() => {
    const original = window.fetch;
    window.testStreams = [];
    window.fetch = function (url, options) {
      if (typeof url === 'string' && url.endsWith('/messages') && options?.method === 'POST') {
        const entry = { cancelled: false };
        const stream = new ReadableStream({
          start(controller) { entry.controller = controller; },
          cancel() { entry.cancelled = true; },
        });
        window.testStreams.push(entry);
        return Promise.resolve(new Response(stream, { headers: { 'Content-Type': 'text/event-stream' } }));
      }
      return original.call(window, url, options);
    };
  });
  await fixture(page, () => ({ messages: turns(1, 1), nextBefore: null }));
  await page.goto('/');
  await expect(page.locator('#title')).toHaveText(owner.title);
  const submit = async (text, count) => {
    await page.fill('#input', text);
    await page.click('#send');
    await expect.poll(() => page.evaluate(() => window.testStreams.length)).toBe(count);
    await expect(page.locator('#stop')).toBeVisible();
  };
  const emit = (index, event) => page.evaluate(({ index, event }) => {
    const bytes = new TextEncoder().encode('data: ' + JSON.stringify(event) + '\n\n');
    window.testStreams[index].controller.enqueue(bytes);
  }, { index, event });

  await submit('turn one', 1);
  await emit(0, { type: 'done' });
  await expect(page.locator('#send')).toBeEnabled();
  await submit('turn two', 2);
  await emit(0, { type: 'assistant', message: { content: 'late old stream content' } });
  await expect.poll(() => page.evaluate(() => window.testStreams[0].cancelled)).toBe(true);
  await expect(page.locator('#messages')).not.toContainText('late old stream content');
  await expect(page.locator('#stop')).toBeVisible();

  await emit(1, { type: 'done' });
  await expect(page.locator('#send')).toBeEnabled();
  await submit('turn three', 3);
  await page.evaluate(async () => {
    window.testStreams[1].controller.close();
    // Allow the older reader's EOF callback to run before checking our newer turn.
    await new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  });
  await expect(page.locator('#stop')).toBeVisible();
  await emit(2, { type: 'assistant', message: { content: 'turn three response' } });
  await emit(2, { type: 'done' });
  await page.evaluate(() => window.testStreams[2].controller.close());
  await expect(page.locator('#send')).toBeEnabled();
  await expect(page.locator('#messages')).toContainText('turn three response');
});


test('confirmed active deletion releases busy and fences late turn and stop callbacks', async ({ page }) => {
  const oldPost = gate(); const oldStop = gate(); const nextPost = gate();
  let sessions = [owner, other, third];
  const started = [];
  await fixture(page, () => ({ messages: [], nextBefore: null }));
  await page.route('**/api/sessions', route => route.fulfill({ json: { data: sessions } }));
  await page.route('**/api/sessions/*/metadata', route => route.fulfill({ json:
    sessions.find(s => route.request().url().includes('/' + s.id + '/')) }));
  await page.route((url) => /^\/api\/sessions\/[^/]+$/.test(url.pathname), route => {
    expect(route.request().method()).toBe('DELETE');
    const id = new URL(route.request().url()).pathname.split('/').pop();
    sessions = sessions.filter(s => s.id !== id);
    return route.fulfill({ json: {} });
  });
  let oldPostFinished = false; let oldStopFinished = false;
  await page.route('**/api/sessions/*/interrupt', async route => {
    started.push('stop'); await oldStop.wait;
    await route.fulfill({ json: { interrupted: true } }); oldStopFinished = true;
  });
  await page.route('**/api/sessions/*/messages', async route => {
    if (route.request().method() !== 'POST') return route.fallback();
    const old = route.request().url().includes('/' + owner.id + '/');
    started.push(old ? 'old' : 'next');
    await (old ? oldPost : nextPost).wait;
    if (old) { await route.fulfill({ status: 404, json: { message: 'Not found' } }); oldPostFinished = true; }
    else await route.fulfill({ contentType: 'text/event-stream',
      body: 'data: {"type":"assistant","message":{"content":"next response"}}\n\ndata: {"type":"done"}\n\n' });
  });
  const del = async s => {
    const button = page.locator('#sessions .session', { hasText: s.title });
    await button.hover(); page.once('dialog', d => d.accept());
    await button.locator('.del').click(); await expect(button).toHaveCount(0);
  };
  try {
    await page.goto('/'); await expect(page.locator('#title')).toHaveText(owner.title);
    await page.fill('#input', 'old input'); await page.click('#send');
    await expect.poll(() => started).toEqual(['old']);
    await del(third); await expect(page.locator('#composer')).toHaveAttribute('aria-busy', 'true');
    await page.click('#stop'); await expect.poll(() => started).toEqual(['old', 'stop']);
    await del(owner); await expect(page.locator('#title')).toHaveText('Hans');
    await expect(page.locator('#composer')).toHaveAttribute('aria-busy', 'false');
    await expect(page.locator('#send')).toBeEnabled(); await expect(page.locator('#stop')).toBeHidden();
    await page.locator('#sessions .session', { hasText: other.title }).click();
    await expect(page.locator('#title')).toHaveText(other.title);
    await page.fill('#input', 'next input'); await page.click('#send');
    await expect.poll(() => started).toEqual(['old', 'stop', 'next']);
    oldPost.release(); oldStop.release();
    await expect.poll(() => oldPostFinished && oldStopFinished).toBe(true);
    await expect(page.locator('#composer')).toHaveAttribute('aria-busy', 'true');
    await expect(page.locator('#stop')).toBeEnabled();
    await expect(page.locator('#messages')).not.toContainText('old input');
    nextPost.release(); await expect(page.locator('#messages')).toContainText('next response');
    await expect(page.locator('#composer')).toHaveAttribute('aria-busy', 'false');
  } finally { oldPost.release(); oldStop.release(); nextPost.release(); }
});
