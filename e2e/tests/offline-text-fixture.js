import { expect } from '@playwright/test';

// Only synthetic chats, receipts and messages. The actual GUI is exercised;
// the fake transport never invokes a real model or writes server data.
export const initial = [{ id: 1, role: 'assistant', content: 'Synthetic initial answer' }];
const chat = { id: 'offline-fixture', username: 'admin', title: 'Offline fixture', agent: 'general' };
const other = { id: 'other-fixture', username: 'admin', title: 'Other fixture', agent: 'general' };
export const text = 'Synthetic retained text';

export async function fixture(page, options = {}) {
  const calls = [];
  const account = () => options.account || 'admin';
  const owner = session => ({ ...session, username: account(), ...(options.goal ? { goal: options.goal } : {}) });
  await page.route('**/api/me', async route => {
    if (options.meGate) { options.meStarted = true; await options.meGate; }
    return route.fulfill({ json: {
      username: options.verifiedAccount || account(), role: 'admin', version: 'fixture', sandbox: 'local', sandboxNetwork: false,
    } });
  });
  await page.route('**/api/health', route => route.fulfill({ json: {
    ok: true, transcriptPagination: true, sessionMetadata: true, durableTextSubmission: true,
  } }));
  await page.route('**/api/agents', route => route.fulfill({ json: { data: [], default: 'general' } }));
  await page.route('**/api/sessions', route => route.fulfill({ json: { data: options.otherFirst ? [owner(other), owner(chat)] : [owner(chat), owner(other)] } }));
  await page.route('**/api/sessions/*/metadata', route => {
    const isOther = route.request().url().includes(other.id);
    if (!isOther && options.originalUnavailable) return route.fulfill({ status: 404, json: { message: 'Synthetic unavailable chat' } });
    return route.fulfill({ json: owner(isOther ? other : chat) });
  });
  await page.route(url => /^\/api\/sessions\/[^/]+\/messages$/.test(url.pathname) && url.searchParams.has('limit'), route => route.fulfill({
    json: { messages: options.rows || initial, nextBefore: null },
  }));
  await page.route('**/api/sessions/*/children', route => route.fulfill({ json: { data: [] } }));
  await page.route('**/api/sessions/*/shares', route => route.fulfill({ json: { users: [], public: false } }));
  await page.route('**/api/sessions/*/browser/control', route => route.fulfill({ json: { control: 'agent' } }));
  await page.route('**/api/sessions/*/command', async route => {
    if (!options.commandGate) throw new Error('Unexpected command POST');
    await options.commandGate;
    return route.fulfill({ contentType: 'text/event-stream', body: 'data: {\"type\":\"done\"}\n\n' });
  });
  await page.route('**/api/events', route => route.fulfill({ contentType: 'text/event-stream', body: ': connected\n\n' }));
  await page.route(/\/api\/sessions\/[^/]+\/messages$/, async route => {
    const body = route.request().postDataJSON();
    calls.push(body);
    if (options.respond) return options.respond(route, body, calls.length);
    throw new Error('Unexpected message POST');
  });
  await page.goto('/');
  await expect(page.getByText('Synthetic initial answer', { exact: true })).toBeVisible();
  return calls;
}

export async function retain(page, context) {
  await context.setOffline(true);
  await page.locator('#input').fill(text);
  await page.locator('#send').click();
  await expect(page.locator('#pending-text')).toBeVisible();
  await expect(page.locator('#input')).toHaveValue('');
  await expect(page.locator('#pending-text-retry')).toBeDisabled();
}

// A hidden reconnect deliberately consumes the automatic attempt without
// sending. Existing manual-recovery acceptance remains unchanged.
export async function reconnectHidden(page, context) {
  await page.evaluate(() => Object.defineProperty(document, 'visibilityState', { configurable: true, value: 'hidden' }));
  await context.setOffline(false);
  await expect.poll(() => page.evaluate(() => JSON.parse(sessionStorage.getItem('hans-pending-text-v1'))?.autoEligible)).toBe(false);
  await page.evaluate(() => delete document.visibilityState);
}

export const duplicateOnline = page => page.evaluate(() => {
  window.dispatchEvent(new Event('online'));
  window.dispatchEvent(new Event('online'));
});
export const accepted = (route, body) => route.fulfill({ status: 202, json: {
  delivery: 'durable', operationId: body.operationId, id: 'receipt-fixture', messageId: 2, status: 'started-or-unknown',
} });
