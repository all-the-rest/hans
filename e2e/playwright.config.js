import os from 'node:os';
import { defineConfig, devices } from '@playwright/test';

const PORT = Number(process.env.E2E_PORT || 8902);

// Playwright parallel policy (see @playwright-parallel): fullyParallel is on,
// workers are derived from the 4-core runner (2 here) rather than serial mode.
// Tests that consume the shared fake-provider script declare a named lock;
// all other tests use their own sessions and need no lock.
export default defineConfig({
  testDir: './tests',
  // The UI-review screenshots and the promo-clip storyboard live in their own
  // directories with their own configs; neither may join (or perturb) the
  // functional E2E suite.
  testIgnore: ['**/screenshots/**', '**/video/**'],
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0,
  workers: Number(
    process.env.PLAYWRIGHT_WORKERS || Math.max(1, Math.floor(os.cpus().length / 2)),
  ),
  reporter: process.env.CI ? 'github' : 'list',
  globalSetup: './globalSetup.js',
  globalTeardown: './globalTeardown.js',
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    httpCredentials: { username: 'admin', password: 'test-password' },
    trace: 'on-first-retry',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
