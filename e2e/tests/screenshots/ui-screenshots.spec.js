//! Generic manifest-driven screenshot spec for the ui-review skill.
//!
//! Captures readable viewport-height SECTIONS (80 % step, 20 % overlap),
//! sampling the first 4 and last 2 positions on long pages, plus a full-page
//! overview only for short window-scrolling pages. Every route/state/viewport
//! also writes a .json coverage record so the review budget stays checkable.
//! The required expectedTitle guard prevents screenshotting a foreign server.

import { expect, test } from '@playwright/test';
import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import process from 'node:process';
import { routes, uiReviewConfig } from './ui-review.config.js';

const OUT = uiReviewConfig.outputDir;
const file = (state, viewport, name) =>
  path.resolve(process.cwd(), OUT, state, viewport, name);
const LEADING = 4;
const TRAILING = 2;
const FULL_PAGE_MAX_SECTIONS = 8;

async function findScroller(page) {
  return page.evaluate((selector) => {
    const element = document.querySelector(selector);
    if (!element) throw new Error(`scroll container "${selector}" not found`);
    const viewportHeight = element.clientHeight;
    return {
      kind: 'inner',
      selector,
      viewportHeight,
      step: Math.max(1, Math.round(viewportHeight * 0.8)),
      max: Math.max(0, element.scrollHeight - viewportHeight),
    };
  }, uiReviewConfig.scrollContainerSelector);
}

async function setScroll(page, info, offset) {
  await page.evaluate(
    ({ selector, offset: y }) => {
      const element = document.querySelector(selector);
      element.scrollTop = y;
    },
    { selector: info.selector, offset },
  );
  await page.waitForTimeout(150);
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(resolve)));
  const actual = await page.evaluate(
    (selector) => document.querySelector(selector).scrollTop,
    info.selector,
  );
  if (Math.abs(actual - offset) > 2) {
    throw new Error(`scroll offset ${offset} not reached (got ${actual})`);
  }
  return actual;
}

async function capture(page, route, viewport) {
  const dir = path.dirname(file(route.state, viewport, 'x.json'));
  await mkdir(dir, { recursive: true });
  const info = await findScroller(page);
  const positions = [];
  for (let offset = 0; ; offset += info.step) {
    positions.push(Math.min(offset, info.max));
    if (offset >= info.max) break;
  }
  const shortPage = positions.length <= FULL_PAGE_MAX_SECTIONS;
  const indexes = shortPage
    ? positions.map((_offset, index) => index)
    : [
        ...positions.slice(0, LEADING).map((_offset, index) => index),
        ...positions.slice(-TRAILING).map((_offset, index) => positions.length - TRAILING + index),
      ];
  const uniqueIndexes = [...new Set(indexes)].sort((a, b) => a - b);
  const capturedSections = [];
  for (const index of uniqueIndexes) {
    const offset = await setScroll(page, info, positions[index]);
    const name = `${route.name}-sec${index}.png`;
    await page.screenshot({ path: file(route.state, viewport, name) });
    capturedSections.push({ index, scrollTop: offset, file: name });
  }
  let fullPageOverview = false;
  if (shortPage && info.max === 0) {
    await page.screenshot({ path: file(route.state, viewport, `${route.name}.png`) });
    fullPageOverview = true;
  }
  const coverage = {
    name: route.name,
    state: route.state,
    viewport,
    note: route.note,
    dimensions: page.viewportSize(),
    scrollContainer: { kind: info.kind, selector: info.selector },
    sections: positions.length,
    capturedSectionIndexes: uniqueIndexes,
    capturedSections,
    // No readiness hook is configured: the end candidate is not claimed as a
    // settled footer, so footerSectionIndex stays null.
    footerReady: false,
    footerSectionIndex: null,
    fullPageOverview,
  };
  await writeFile(
    file(route.state, viewport, `${route.name}.json`),
    JSON.stringify(coverage, null, 2) + '\n',
  );
  return coverage;
}

for (const [viewport, size] of Object.entries(uiReviewConfig.viewportSizes)) {
  test.describe(`${viewport} viewport`, () => {
    test.use({
      viewport: size,
      isMobile: viewport === 'mobile',
      hasTouch: viewport === 'mobile',
    });
    for (const route of routes) {
      test(`${route.name} · ${route.state} · ${viewport}`, { tag: '@screenshot' }, async ({ page }) => {
        expect(page.viewportSize()).toEqual(size);
        await route.prepare(page);
        await expect(page).toHaveTitle(route.expectedTitle);
        // Guard the intended state: a late auto-open must not make us capture
        // the wrong screen and claim coverage we did not actually look at.
        await expect(page.locator(route.visibleSelector)).toBeVisible();
        await page.waitForLoadState('networkidle');
        await expect(page.locator(route.visibleSelector)).toBeVisible();
        const coverage = await capture(page, route, viewport);
        expect(coverage.capturedSections.length).toBeGreaterThan(0);
      });
    }
  });
}
