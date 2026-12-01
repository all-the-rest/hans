// Repeatable promo clips (issue #28, part B). This category is deliberately
// separate from the functional and screenshot suites: no video by default, one
// worker, and its own output directory. Only the recording context in the
// harness opts into recordVideo.
import { defineConfig, devices } from '@playwright/test';

// globalSetup.js starts the server and reads E2E_PORT from the environment.
// Pin it here so the config, the server and the browser always agree.
const PORT = Number(process.env.E2E_PORT || 8924);
process.env.E2E_PORT = String(PORT);

export default defineConfig({
  testDir: './tests/video',
  outputDir: 'test-results/demo-video',
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: 0,
  workers: 1,
  timeout: 180_000,
  reporter: 'list',
  globalSetup: './globalSetup.video.js',
  globalTeardown: './globalTeardown.js',
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    httpCredentials: { username: 'admin', password: 'test-password' },
    viewport: { width: 1280, height: 720 },
    // Off for the whole project: the harness context records explicitly.
    video: 'off',
    trace: 'off',
  },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
});
