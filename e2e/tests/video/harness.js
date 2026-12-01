//! Shared mechanics for promo-clip specs: auth outside the recording, boot
//! trimming, ffmpeg resolution and publish-on-success. No story lives here.

import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync } from 'node:fs';
import { mkdir, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { expect } from '@playwright/test';

// harness.js lives at <repo>/e2e/tests/video/ — derive the repo root from the
// module itself so the published path never depends on the caller's cwd.
const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

export const VIEWPORT = { width: 1280, height: 720 };
export const BEAT = 1200;

const BASE_URL = `http://127.0.0.1:${process.env.E2E_PORT || 8924}`;
const CREDENTIALS = { username: 'admin', password: 'test-password' };

/** Default pause between storyboard beats. */
export function beat(page, ms = BEAT) {
  return page.waitForTimeout(ms);
}

/** Wait for the app, not just for HTML: the transcript landmark is visible
 *  and a session has been auto-opened (title no longer the static "Hans").
 *  #wrap is empty (and therefore zero-height) for a legitimately empty chat,
 *  so the section itself is the readiness landmark. */
export async function waitUntilReady(page) {
  await expect(page.locator('#messages')).toBeVisible({ timeout: 30_000 });
  await expect(page.locator('#sessions .session').first()).toBeVisible({ timeout: 30_000 });
  await expect(page.locator('#title')).not.toHaveText('Hans', { timeout: 30_000 });
}

/** The raw Playwright WebM is VP8 and the published clip is VP9, so a single
 *  binary must both decode VP8 and encode libvpx-vp9. Playwright's bundled
 *  builds are often split across versions (1011 decodes VP8, 1013 encodes
 *  VP9); check capabilities instead of publishing an untrimmed clip. */
function canTrim(binary) {
  try {
    const encoders = execFileSync(binary, ['-hide_banner', '-encoders'], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    });
    const decoders = execFileSync(binary, ['-hide_banner', '-decoders'], {
      encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
    });
    return /libvpx-vp9/.test(encoders) && /\bvp8\b/i.test(decoders);
  } catch {
    return false;
  }
}

/** Resolve ffmpeg in this order: $FFMPEG_PATH, PATH, bundled Playwright binary.
 *  Never publish an untrimmed clip: fail loudly when no capable one is found. */
function ffmpegBinary() {
  const candidates = [];
  if (process.env.FFMPEG_PATH) {
    if (!existsSync(process.env.FFMPEG_PATH)) {
      throw new Error(`FFMPEG_PATH does not exist: ${process.env.FFMPEG_PATH}`);
    }
    candidates.push(process.env.FFMPEG_PATH);
  } else {
    try {
      execFileSync('ffmpeg', ['-version'], { stdio: 'ignore' });
      candidates.push('ffmpeg');
    } catch {
      // Not on PATH; fall through to the Playwright installation.
    }

    const roots = [
      process.env.PLAYWRIGHT_BROWSERS_PATH,
      path.join(os.homedir(), '.cache', 'ms-playwright'),
    ];
    const binaries = ['ffmpeg-linux', 'ffmpeg-mac', 'ffmpeg-win64.exe'];
    for (const root of roots) {
      if (!root || !existsSync(root)) continue;
      const builds = readdirSync(root, { withFileTypes: true })
        .filter((entry) => entry.isDirectory() && /^ffmpeg-\d+$/.test(entry.name))
        .sort((a, b) => Number(b.name.slice(7)) - Number(a.name.slice(7)));
      for (const build of builds) {
        for (const binary of binaries) {
          const candidate = path.join(root, build.name, binary);
          if (existsSync(candidate)) candidates.push(candidate);
        }
      }
    }
  }

  for (const candidate of candidates) {
    if (canTrim(candidate)) return candidate;
  }

  throw new Error(
    'No ffmpeg can decode VP8 and encode VP9 (checked: ' +
      (candidates.join(', ') || 'none') +
      '). Set FFMPEG_PATH to a full ffmpeg build.',
  );
}

async function rmIfExists(target) {
  try {
    await rm(target, { recursive: true });
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
}

/**
 * @returns {{page: import('@playwright/test').Page,
 *            target: string,
 *            finish: (published: boolean) => Promise<void>}}
 */
export async function record(browser, testInfo) {
  const rawDir = path.join(testInfo.outputDir, 'raw');
  // One spec = one clip; the name comes from the spec file, never from flags.
  const target = path.resolve(
    REPO_ROOT,
    'docs/evidence/demo-videos',
    `${path.basename(testInfo.file, '.spec.js')}.webm`,
  );
  await mkdir(rawDir, { recursive: true });
  let context;

  const discard = async () => {
    await context?.close().catch(() => undefined);
    await rmIfExists(rawDir);
    await rmIfExists(target);
  };

  try {
    // 1. Authenticate in an unrecorded context. Hans uses HTTP Basic auth and
    //    issues a browser cookie; with no login form there is nothing else to
    //    do here. Capture the cookie for the recording context.
    const login = await browser.newContext({
      baseURL: BASE_URL,
      httpCredentials: CREDENTIALS,
    });
    let cookies;
    try {
      const loginPage = await login.newPage();
      await loginPage.goto('/');
      await waitUntilReady(loginPage);
      cookies = await login.cookies();
    } finally {
      await login.close();
    }

    // 2. Recording starts with the page, so measure the boot interval for a
    //    frame-accurate trim. Credentials stay only as a fallback for setups
    //    where the server does not hand out a cookie.
    const startedAt = Date.now();
    context = await browser.newContext({
      baseURL: BASE_URL,
      httpCredentials: CREDENTIALS,
      storageState: { cookies, origins: [] },
      viewport: VIEWPORT,
      recordVideo: { dir: rawDir, size: VIEWPORT },
    });
    const page = await context.newPage();
    const video = page.video();
    if (!video) throw new Error('Video recording could not be started');

    await page.goto('/');
    await waitUntilReady(page);
    const bootSeconds = (Date.now() - startedAt) / 1000 + 0.3;
    const activeContext = context;

    return {
      page,
      target,
      finish: async (published) => {
        await activeContext.close().catch(() => undefined);
        if (!published) return discard();

        await mkdir(path.dirname(target), { recursive: true });
        const raw = await video.path();
        execFileSync(ffmpegBinary(), [
          '-hide_banner', '-loglevel', 'error', '-y',
          '-ss', bootSeconds.toFixed(3), '-i', raw,
          '-c:v', 'libvpx-vp9', '-b:v', '0', '-crf', '32', '-an', target,
        ], { stdio: 'inherit' });
      },
    };
  } catch (error) {
    await discard();
    throw error;
  }
}
