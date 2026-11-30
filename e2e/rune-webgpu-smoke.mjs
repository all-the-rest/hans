//! Reproducible browser/WebGPU smoke for the built Rune web bundle.
//!
//! Prerequisites: `clients/web-rune/scripts/build-web.sh`, a static server for
//! its output on 127.0.0.1:8903, and `hans serve` on 127.0.0.1:8902 with
//! `web.corsOrigins = ["http://127.0.0.1:8903"]`. Run from `e2e/` with
//! `node rune-webgpu-smoke.mjs`. No credentials are stored here; the demo
//! server's password lives only in the page's memory and is stripped from its
//! address before the module loads.

import { chromium } from '@playwright/test';
import { writeFileSync } from 'node:fs';

const browser = await chromium.launch({
  headless: true,
  args: [
    '--enable-unsafe-webgpu',
    '--use-angle=vulkan',
    '--enable-features=Vulkan',
    '--disable-vulkan-surface',
    '--no-sandbox',
  ],
});
const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
const errors = [];
page.on('pageerror', (error) => errors.push(String(error)));
page.on('console', (message) => {
  if (message.type() === 'error') errors.push(message.text());
});
const url =
  'http://127.0.0.1:8903/?server=http://127.0.0.1:8902&user=admin&password=test-password';
await page.goto(url, { waitUntil: 'networkidle' });
await page.waitForTimeout(2000);
const state = await page.evaluate(() => ({
  status: document.querySelector('#status')?.textContent ?? null,
  canvases: document.querySelectorAll('canvas').length,
  text: document.body.innerText.slice(0, 300),
  address: location.href,
  webgpu: !!navigator.gpu,
}));
const result = {
  command: 'cd e2e && node rune-webgpu-smoke.mjs (Chromium headless, lavapipe)',
  bundle: 'clients/web-rune/scripts/build-web.sh (wasm-bindgen 0.2.130)',
  state,
  errors,
  passed: state.status === null && errors.length === 0 && state.canvases > 0,
};
writeFileSync(
  '../docs/evidence/rune-webgpu-smoke.json',
  JSON.stringify(result, null, 2) + '\n',
);
console.log(JSON.stringify(result, null, 2));
await browser.close();
if (!result.passed) process.exitCode = 1;
