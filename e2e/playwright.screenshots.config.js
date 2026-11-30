// UI-review screenshot set — deliberately SEPARATE from playwright.config.js.
// Functional E2E never runs this config; it only captures pixels for visual QA.
// Viewports are applied per describe block in the spec, so one project is enough.
// Usage: E2E_PORT=8912 HANS_BIN=../target/debug/hans pnpm run test:screenshots
import { defineConfig, devices } from '@playwright/test';

const PORT = Number(process.env.E2E_PORT || 8902);

export default defineConfig({
  testDir: './tests/screenshots',
  testMatch: '**/*.spec.js',
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0,
  // One seeded server, deterministic fixture state: keep captures serial.
  workers: 1,
  timeout: 120_000,
  reporter: 'list',
  globalSetup: './globalSetup.js',
  globalTeardown: './globalTeardown.js',
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    httpCredentials: { username: 'admin', password: 'test-password' },
    trace: 'off',
    video: 'off',
  },
  outputDir: 'test-results/ui-screenshots',
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
