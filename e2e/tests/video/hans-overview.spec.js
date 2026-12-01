//! One spec = one clip = one flow. The storyboard is here; the recording
//! mechanics live in harness.js. Produces docs/evidence/demo-videos/hans-overview.webm.

import { expect, test } from '@playwright/test';
import { beat, record } from './harness.js';

const QUESTION = 'What can you inspect in my workspace?';

test(
  'Demo-Video: seeded transcript, subagents and a live answer',
  { tag: ['@demo-video', '@feature:overview'] },
  async ({ browser }, testInfo) => {
    let recording;
    let published = false;
    try {
      recording = await record(browser, testInfo);
      const page = recording.page;

      // 1. The app is already booted and the seeded transcript is filled in.
      //    Boot frames were trimmed by the harness, so this is the first frame.
      await expect(page.locator('#title')).toHaveText('delegate the inspection');
      await expect(page.locator('#messages .msg.user')).toContainText('delegate the inspection');
      await beat(page, 2000);

      await beat(page);
      // 2. Open the seeded session: a finished `task` tool card and its child.
      await page.locator('#sessions button', { hasText: 'delegate the inspection' }).first().click();
      await expect(page.locator('#title')).toHaveText('delegate the inspection');
      await expect(page.locator('.tool summary')).toContainText('tool · task · done');
      await expect(page.locator('.subagent-card')).toContainText('child answer 42');
      await expect(page.locator('#messages')).toContainText('parent done');
      await beat(page, 3000);

      await beat(page);
      // 3. A fresh `plan` session and a slowly typed question.
      await page.selectOption('#agent', 'plan');
      await page.click('#new');
      await expect(page.locator('#title')).toContainText('plan');
      await page.locator('#input').pressSequentially(QUESTION, { delay: 160 });
      await expect(page.locator('#input')).toHaveValue(QUESTION);
      await beat(page);

      // 4. The empty fake-provider script answers with a real streamed echo.
      await page.click('#send');
      await expect(page.locator('#messages .msg.assistant')).toContainText(`Echo: ${QUESTION}`, {
        timeout: 30_000,
      });
      await beat(page, 3000);

      await recording.finish(true);
      published = true;
    } finally {
      if (recording && !published) await recording.finish(false);
    }
  },
);
