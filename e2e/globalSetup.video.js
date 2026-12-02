//! Start one Hans server for the promo clip. Unlike globalSetup.js this seeds
//! NO transcript: the spec starts on an empty chat and drives the agent flow
//! live. The fake provider script is queued in the exact order the flow needs
//! (tool call, child answer, parent answer) and is untouched until the spec
//! sends a message.

import { spawn } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

const PORT = Number(process.env.E2E_PORT || 8924);
const BASE = `http://127.0.0.1:${PORT}`;
// Fixture hash for "test-password" (scrypt, 16384 iterations).
const HASH =
  'scrypt$16384$n0ou1fEhuJRD9roAm9YOVw$DRaL_QrNfuDzGWZwfGXgK7dThcsy0Ut7xoBsjPIQ_0w';
const AUTH =
  'Basic ' + Buffer.from('admin:test-password').toString('base64');

export default async function globalSetup() {
  const dir = mkdtempSync(path.join(tmpdir(), 'hans-e2e-video-'));
  const config = {
    secret: '0123456789abcdef0123456789abcdef',
    host: '127.0.0.1',
    port: PORT,
    db: path.join(dir, 'hans.db'),
    users: [{ username: 'admin', passwordHash: HASH, role: 'admin' }],
    sandbox: {
      runtime: 'local',
      dataDir: path.join(dir, 'sandboxes'),
      uidBase: 21000,
      commandTimeoutMs: 10000,
      maxOutputBytes: 65536,
      codeTimeoutMs: 5000,
      codeMaxOutputBytes: 65536,
      codeMaxHeapBytes: 33554432,
    },
    provider: {
      type: 'fake',
      script: [
        {
          tool: 'task',
          args: {
            description: 'Inspect workspace',
            prompt: 'Report what you see',
            agent: 'build',
          },
        },
        { content: '42 files checked — all clear.' },
        {
          content:
            'I inspected the workspace with a subagent: 42 files checked, all clear.',
        },
      ],
    },
    agent: { maxSteps: 4, historyMessages: 20, maxSubagentDepth: 2 },
    // Sharing is out of scope for the clip; the defaults keep it disabled.
    limits: {
      loginPerMinute: 10000,
      messagesPerMinute: 10000,
      toolCallsPerMinute: 10000,
    },
  };
  const configPath = path.join(dir, 'hans.json');
  // load_config requires a private config file (issue #39).
  writeFileSync(configPath, JSON.stringify(config), { mode: 0o600 });

  const binary = process.env.HANS_BIN || path.resolve('../target/debug/hans');
  const child = spawn(binary, ['serve'], {
    env: { ...process.env, HANS_CONFIG: configPath },
    stdio: 'ignore',
  });
  mkdirSync('.tmp', { recursive: true });
  writeFileSync('.tmp/server.json', JSON.stringify({ pid: child.pid, dir }));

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
  if (!healthy) {
    throw new Error(`hans serve did not become healthy on ${BASE}`);
  }

  // Exactly one empty session so the browser auto-opens it and the user chip
  // is visible from the first recorded frame. NO message is sent here: the
  // scripted tool call, child answer and parent answer belong to the spec.
  const created = await fetch(`${BASE}/api/sessions`, {
    method: 'POST',
    headers: { authorization: AUTH, 'content-type': 'application/json' },
    body: JSON.stringify({ title: 'Ask Hans' }),
  });
  if (!created.ok) {
    throw new Error(`creating the demo session failed: HTTP ${created.status}`);
  }
}
