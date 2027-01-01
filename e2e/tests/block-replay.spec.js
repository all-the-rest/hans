import { expect, test } from '@playwright/test';
import { readFile } from 'node:fs/promises';

// Issue #26: the DOM fallback used to render only applet/document blocks from
// an SSE `ui` event; stored blocks were dropped. One renderer now serves both
// paths, and a block id appears at most once even if both carry it.
const BLOCKS = [
  {
    kind: 'text',
    id: 'blk-text',
    text: 'Replay probe text with [docs](https://example.test/docs)',
    sources: [{ label: 'docs', url: 'https://example.test/docs', quote: 'a quote' }],
    language: null,
  },
  {
    kind: 'tool', id: 'blk-tool', name: 'probe', arguments: { cmd: 'ls' },
    status: 'done', output: 'probe output',
  },
  {
    kind: 'subagent', session_id: 'ses_probe_child', agent: 'build',
    description: 'probe child', status: 'done', depth: 1,
  },
  {
    kind: 'progress', id: 'blk-progress', label: 'Probe steps',
    steps: [{ label: 'read', status: 'done' }], current: 1, total: 1,
  },
  {
    kind: 'actions', id: 'blk-actions', prompt: 'Pick an action',
    options: [{ id: 'go', label: 'Go now', value: 'go-now', style: 'primary' }],
  },
  {
    kind: 'question', id: 'blk-question', header: 'Probe', prompt: 'Choose one',
    multiple: false, allowFreeform: true,
    options: [{ id: 'alpha', label: 'Alpha', value: 'alpha' }],
  },
  {
    kind: 'applet', id: 'blk-applet', title: 'Probe App',
    src: 'https://app.example/probe', height: 200,
  },
  {
    kind: 'document', id: 'blk-document', title: 'Probe Notes',
    revision: 1, content: 'hello document',
  },
];

const COUNTS = {
  '.block-text': 1,
  '.subagent-card[data-session-id="ses_probe_child"]': 1,
  '.progress-card': 1,
  '.actions-card': 1,
  '.question-card': 1,
  '.app-card[data-app-id="blk-applet"]': 1,
  '.doc-card[data-doc-id="blk-document"]': 1,
};

test('stored and streamed UI blocks share one renderer, render once and stay usable', async ({ page }) => {
  const posted = [];
  let messageStatus = 200;

  await page.route('https://app.example/**', (route) =>
    route.fulfill({ contentType: 'text/html', body: '<!doctype html><title>probe</title>' }));
  await page.route('**/api/sessions/*/messages', async (route) => {
    posted.push(JSON.parse(route.request().postData() || '{}'));
    await route.fulfill(messageStatus === 200
      ? { status: 200, contentType: 'text/event-stream', body: 'data: {"type":"done"}\n\n' }
      : {
          status: 409,
          contentType: 'application/json',
          body: JSON.stringify({ _tag: 'SessionBusy', message: 'session is already running' }),
        });
  });

  await page.goto('/');
  await expect(page.locator('#sessions .session').first()).toBeVisible();
  await expect(page.locator('#title')).not.toHaveText('Hans');

  // Live SSE path.
  await page.evaluate((blocks) => window.hansAppEvent({ type: 'ui', message: { blocks } }), BLOCKS);
  for (const [selector, count] of Object.entries(COUNTS)) {
    await expect(page.locator(selector)).toHaveCount(count);
  }
  await expect(page.locator('.tool').filter({ hasText: 'probe output' })).toHaveCount(1);
  await expect(page.locator('.block-text .block-text-body')).toContainText('Replay probe text');
  await expect(page.locator('.block-text .source-chip')).toHaveCount(1);
  await expect(page.locator('.question-card .block-choice')).toContainText('Alpha');

  // Stored-detail replay through the same renderer: every id must stay single.
  await page.evaluate((blocks) => window.hansRenderBlocks(blocks), BLOCKS);
  for (const [selector, count] of Object.entries(COUNTS)) {
    await expect(page.locator(selector)).toHaveCount(count);
  }
  await expect(page.locator('.block-text .source-chip')).toHaveCount(1);
  await expect(page.locator('.tool').filter({ hasText: 'probe output' })).toHaveCount(1);

  // Question answer goes through the normal user-message path.
  await page.locator('.question-card input[value="alpha"]').check();
  await page.locator('.question-card .block-send').click();
  await expect.poll(() => posted.length).toBe(1);
  expect(posted[0]).toEqual({ content: 'question:blk-question → ["alpha"]' });
  await expect(page.locator('#messages')).toContainText('question:blk-question');

  await expect(page.locator('#send')).toBeEnabled();

  // Action buttons use that same path, and a 409 stays visible.
  await page.locator('.actions-card button', { hasText: 'Go now' }).click();
  await expect.poll(() => posted.length).toBe(2);
  expect(posted[1]).toEqual({ content: 'go-now' });

  await expect(page.locator('#send')).toBeEnabled();
  messageStatus = 409;
  await page.locator('.actions-card button', { hasText: 'Go now' }).click();
  await expect(page.locator('#messages')).toContainText('HTTP 409');
  await expect(page.locator('#send')).toBeEnabled();

  // Blocks must not push the 390px drawer into horizontal scrolling.
  await page.setViewportSize({ width: 390, height: 844 });
  const overflow = await page.evaluate(
    () => document.documentElement.scrollWidth - window.innerWidth,
  );
  expect(overflow).toBeLessThanOrEqual(1);
});

// Regression for the review finding: a finished `task` is promoted to a
// subagent block, but the paired assistant tool call must still be closed.
// Without that, a stored transcript shows "running…" forever beside the card.
test('a stored task result closes its tool card and shows one subagent card', async ({ page }) => {
  await page.goto('/');
  await page.locator('#sessions button', { hasText: 'delegate the inspection' }).first().click();
  await expect(page.locator('#title')).toHaveText('delegate the inspection');
  await expect(page.locator('.tool')).toHaveCount(1);
  await expect(page.locator('.tool summary')).toContainText('tool · task · done');
  await expect(page.locator('#messages')).not.toContainText('running…');
  await expect(page.locator('.subagent-card[data-session-id]')).toHaveCount(1);
  await expect(page.locator('.subagent-card')).toContainText('child answer 42');
});

// F-5 regression: unkeyed blocks get a per-message/event scope. Two distinct
// `ui` messages with the same block index must both survive, live and replayed.
test('distinct unkeyed UI blocks survive both event and stored replay', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('#sessions .session').first()).toBeVisible();
  await expect(page.locator('#title')).not.toHaveText('Hans');
  await expect(page.locator('#wrap')).toBeVisible();

  await page.evaluate(() => {
    for (const text of ['ALPHA widget', 'BETA widget']) {
      window.hansAppEvent({
        type: 'ui',
        message: { blocks: [{ kind: 'text', text, language: null }] },
      });
    }
  });
  await expect(page.locator('.block-text .block-text-body')).toContainText([
    'ALPHA widget',
    'BETA widget',
  ]);

  await page.evaluate(() => {
    window.hansRenderStored(
      ['STORED ALPHA', 'STORED BETA'].map((text, index) => ({
        id: `stored-${index}`,
        role: 'ui',
        content: JSON.stringify([{ kind: 'text', text, language: null }]),
      })),
    );
  });
  await expect(page.locator('.block-text .block-text-body')).toContainText([
    'STORED ALPHA',
    'STORED BETA',
  ]);
  await expect(page.locator('.block-text .block-text-body')).toHaveCount(2);
});

// Selecting a revision exports the full text already present in the transcript.
test('document revision downloads the selected UTF-8 content', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('#sessions .session').first()).toBeVisible();
  await expect(page.locator('#title')).not.toHaveText('Hans');
  await expect(page.locator('#wrap')).toBeVisible();
  const first = 'Grüße — first revision\n' + 'Long text '.repeat(100);
  const second = 'Second revision';
  await page.evaluate(({ first, second }) => window.hansRenderBlocks([
    { kind: 'document', id: 'download-proof', title: 'Notes', revision: 1, content: first },
    { kind: 'document', id: 'download-proof', title: 'Notes', revision: 2, content: second },
  ]), { first, second });
  const card = page.locator('.doc-card[data-doc-id="download-proof"]');
  await expect(card).toBeVisible();
  await expect(card.getByLabel('Diff to revision').locator('option')).toHaveCount(2);
  await card.getByLabel('Diff to revision').selectOption('1');
  const event = page.waitForEvent('download');
  await card.getByRole('button', { name: 'Download r1 (.txt)' }).click();
  const download = await event;
  expect(download.suggestedFilename()).toBe('document-r1.txt');
  expect(await readFile(await download.path(), 'utf8')).toBe(first);
});

// A deliberately published tool result is replayable without assistant prose.
test('generated text output downloads exact bytes in a responsive card', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('#sessions .session').first()).toBeVisible();
  await expect(page.locator('#title')).not.toHaveText('Hans');
  await expect(page.locator('#wrap')).toBeVisible();
  const content = Buffer.from('Grüße — synthetic published text\n');
  const id = 'a'.repeat(32);
  const message = {
    id: 'tool-generated-fixture', role: 'tool', name: 'document', ok: true,
    content: 'Document stored', tool_call_id: 'generated-fixture',
    blocks: [{ kind: 'tool', id: 'generated-fixture', name: 'document', status: 'done' }],
    metadata: { generatedOutput: {
      id, displayName: 'document-r1.txt', mime: 'text/plain',
      byteLength: content.length, sha256: 'fd12463194c84447e9e5afeb29c0849de631f7a189ca5067ecc3effe9a13a9a9',
    } },
  };
  await page.route(`**/api/sessions/*/assets/${id}/content`, route => route.fulfill({
    status: 200, contentType: 'application/octet-stream',
    headers: { 'content-length': String(content.length), 'content-disposition': 'attachment' },
    body: content,
  }));
  await page.evaluate(message => window.hansRenderStored([message]), message);
  const card = page.locator('.generated-output');
  await expect(card).toHaveCount(1);
  await expect(card).toContainText('document-r1.txt');
  await expect(card).toContainText(`${content.length} bytes`);
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(card).toBeVisible();
  expect(await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth)).toBeLessThanOrEqual(1);
  const event = page.waitForEvent('download');
  await card.getByRole('button', { name: 'Download file' }).click();
  const download = await event;
  expect(download.suggestedFilename()).toBe('document-r1.txt');
  expect(await readFile(await download.path())).toEqual(content);
  await page.evaluate(message => window.hansRenderStored([message]), message);
  await expect(card).toHaveCount(1);
});

// A server-declared raster gets only its normalized owner-scoped preview;
// other generated formats are offered as inert downloads, never embedded.
test('generated binary card previews only verified raster metadata', async ({ page }) => {
  await page.goto('/');
  await expect(page.locator('#sessions .session').first()).toBeVisible();
  await expect(page.locator('#title')).not.toHaveText('Hans');
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==', 'base64');
  const imageId = 'b'.repeat(32), pdfId = 'c'.repeat(32);
  const message = (id, name, mime) => ({
    id: 'tool-' + id, role: 'tool', name: 'code', ok: true,
    content: 'Published file', tool_call_id: id,
    blocks: [{kind:'tool', id, name:'code', status:'done'}],
    metadata: { generatedOutput: { id, displayName: name, mime, byteLength: png.length, sha256: 'd'.repeat(64) } },
  });
  let previewAttempts = 0;
  await page.route(`**/api/sessions/*/assets/${imageId}/preview`, route => {
    previewAttempts++;
    return previewAttempts === 1 ? route.fulfill({ status: 429, body: 'Temporarily busy' }) : route.fulfill({ status: 200, contentType: 'image/png', body: png });
  });
  await page.evaluate(messages => window.hansRenderStored(messages), [message(imageId, 'photo.png', 'image/png'), message(pdfId, 'report.pdf', 'application/pdf')]);
  const image = page.locator('.generated-output').filter({ hasText: 'photo.png' });
  const pdf = page.locator('.generated-output').filter({ hasText: 'report.pdf' });
  await expect(image.locator('img')).toHaveCount(1);
  await expect(image.getByRole('button', { name: 'Retry image preview' })).toBeVisible();
  await image.getByRole('button', { name: 'Retry image preview' }).click();
  await expect(image.locator('img')).toHaveAttribute('src', new RegExp(`/assets/${imageId}/preview$`));
  await expect.poll(() => image.locator('img').evaluate(img => img.naturalWidth)).toBe(1);
  await expect(image.getByRole('button', { name: 'Retry image preview' })).toBeHidden();
  await expect(pdf.locator('img,iframe,object,embed')).toHaveCount(0);
  await expect(pdf.getByRole('button', { name: 'Download file' })).toBeVisible();
});
