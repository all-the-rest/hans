import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { expect, test } from '@playwright/test';

// Issue #30: per-session sharing is owner-controlled and read-only.
// This spec runs against its OWN server instance: the shared seeded server is
// used by other specs that assert bob has exactly one session and that admin
// cannot write to it. A grant here must never perturb those fixtures.
const PORT = Number(
  process.env.E2E_SHARING_PORT || Number(process.env.E2E_PORT || 8902) + 1,
);
const BASE = `http://127.0.0.1:${PORT}`;
const HASH =
  'scrypt$16384$n0ou1fEhuJRD9roAm9YOVw$DRaL_QrNfuDzGWZwfGXgK7dThcsy0Ut7xoBsjPIQ_0w';
const TITLE = 'sharing demo';
const MARKER = 'sharing-marker-e2e-30';

let child;
let adminContext;
let bobContext;
let sessionId;

test.beforeAll(async ({ browser }) => {
  const dir = mkdtempSync(path.join(tmpdir(), 'hans-sharing-e2e-'));
  const configPath = path.join(dir, 'hans.json');
  writeFileSync(
    configPath,
    JSON.stringify({
      secret: '0123456789abcdef0123456789abcdef',
      host: '127.0.0.1',
      port: PORT,
      db: path.join(dir, 'hans.db'),
      users: [
        { username: 'admin', passwordHash: HASH, role: 'admin' },
        { username: 'bob', passwordHash: HASH, role: 'user' },
      ],
      sandbox: {
        runtime: 'local',
        dataDir: path.join(dir, 'sandboxes'),
        uidBase: 21100,
        commandTimeoutMs: 10000,
        maxOutputBytes: 65536,
        codeTimeoutMs: 5000,
        codeMaxOutputBytes: 65536,
        codeMaxHeapBytes: 33554432,
      },
      provider: { type: 'fake' },
      limits: {
        loginPerMinute: 10000,
        messagesPerMinute: 10000,
        toolCallsPerMinute: 10000,
      },
      sharing: {
        enabled: true,
        allowPublic: true,
        allowedUsers: ['bob'],
      },
    }),
    // load_config requires a private config file (issue #39).
    { mode: 0o600 },
  );

  const binary = process.env.HANS_BIN || path.resolve('../target/debug/hans');
  child = spawn(binary, ['serve'], {
    env: { ...process.env, HANS_CONFIG: configPath },
    stdio: 'ignore',
  });

  let healthy = false;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try {
      const response = await fetch(`${BASE}/api/health`);
      if (response.ok) {
        healthy = true;
        break;
      }
    } catch {
      // Server not listening yet.
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  if (!healthy) throw new Error(`sharing server did not start on ${BASE}`);

  const credentials = {
    admin: { username: 'admin', password: 'test-password' },
    bob: { username: 'bob', password: 'test-password' },
  };
  adminContext = await browser.newContext({
    baseURL: BASE,
    httpCredentials: credentials.admin,
  });
  bobContext = await browser.newContext({
    baseURL: BASE,
    httpCredentials: credentials.bob,
  });

  const created = await adminContext.request.post(`${BASE}/api/sessions`, {
    data: { title: TITLE },
  });
  expect(created.ok()).toBeTruthy();
  sessionId = (await created.json()).id;
  const message = await adminContext.request.post(
    `${BASE}/api/sessions/${sessionId}/messages`,
    { data: { content: MARKER } },
  );
  expect(message.ok()).toBeTruthy();
  await message.text();
});

test.afterAll(async () => {
  if (adminContext) await adminContext.close();
  if (bobContext) await bobContext.close();
  if (child) child.kill();
});

test('an owner grants a read-only session from the UI and bob can only read it', async () => {
  const adminPage = await adminContext.newPage();
  await adminPage.goto('/');
  await expect(adminPage.locator('#title')).toContainText(TITLE);

  // Hidden by default; the header button opens it for the session owner.
  await expect(adminPage.locator('#sharing')).toBeHidden();
  await adminPage.click('#share-button');
  await expect(adminPage.locator('#sharing')).toBeVisible();
  await expect(adminPage.locator('#share-controls')).toBeVisible();
  await adminPage.fill('#share-user', 'bob');
  await adminPage.click('#share-grant');
  await expect(adminPage.locator('#share-list')).toContainText('bob');
  await expect(adminPage.locator('#share-status')).toContainText('bob');

  const bobPage = await bobContext.newPage();
  await bobPage.goto('/');
  await expect(bobPage.locator('#sessions')).toContainText(TITLE);
  await bobPage.locator('#sessions button', { hasText: TITLE }).first().click();
  await expect(bobPage.locator('#title')).toContainText(TITLE);
  await expect(bobPage.locator('#messages')).toContainText(MARKER);
  await expect(bobPage.locator('#composer')).toBeHidden();
  await bobPage.click('#share-button');
  await expect(bobPage.locator('#share-role')).toContainText('read-only');
  await expect(bobPage.locator('#share-controls')).toBeHidden();

  // Read-only is enforced on the server, not just hidden in the UI.
  const write = await bobContext.request.post(
    `${BASE}/api/sessions/${sessionId}/messages`,
    { data: { content: 'bob tries to write' } },
  );
  expect(write.status()).toBe(403);
  const rename = await bobContext.request.patch(
    `${BASE}/api/sessions/${sessionId}`,
    { data: { title: 'stolen' } },
  );
  expect(rename.status()).toBe(403);
  const foreignGrant = await bobContext.request.post(
    `${BASE}/api/sessions/${sessionId}/shares`,
    { data: { username: 'admin' } },
  );
  expect(foreignGrant.status()).toBe(404);

  // Revoking from the owner's panel removes the grant on both sides.
  await adminPage.locator('.share-chip button').first().click();
  await expect(adminPage.locator('#share-list')).not.toContainText('bob');
  const gone = await bobContext.request.get(`${BASE}/api/sessions`);
  expect((await gone.json()).data).toHaveLength(0);
});
