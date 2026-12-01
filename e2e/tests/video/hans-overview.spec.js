//! One spec = one clip = one flow. The storyboard is here; the recording
//! mechanics live in harness.js. Produces docs/evidence/demo-videos/hans-overview.webm.

import { expect, test } from '@playwright/test';
import { beat, record } from './harness.js';

const TITLE = 'Ask Hans';
const QUESTION = 'What can you inspect in my workspace?';
const CHILD_ANSWER = '42 files checked — all clear.';
const FINAL_ANSWER =
  'I inspected the workspace with a subagent: 42 files checked, all clear.';

test(
  'Demo-Video: empty chat, live agent flow and the final answer',
  { tag: ['@demo-video', '@feature:overview'] },
  async ({ browser }, testInfo) => {
    let recording;
    let published = false;
    try {
      recording = await record(browser, testInfo);
      const page = recording.page;

      // 1. First recorded frame: an empty chat. The setup created one titled
      //    session but sent no message, so the app boots straight into it with
      //    the signed-in user visible in the header tile and the footer.
      await expect(page.locator('#title')).toHaveText(TITLE);
      await expect(page.locator('#messages .msg')).toHaveCount(0);
      await expect(page.locator('#user-tile-name')).toHaveText('admin');
      await expect(page.locator('#user-tile-role')).toHaveText('admin');
      await expect(page.locator('#user-avatar')).toHaveText('A');
      await expect(page.locator('#user')).toHaveText('admin');

      // Brief identity beat on the real user tile — no app changes, no overlay.
      await page.locator('#user-tile').hover();
      await beat(page, 900);

      // 2. Type the question slowly enough to read, with no dead air.
      await page.locator('#input').pressSequentially(QUESTION, { delay: 90 });
      await expect(page.locator('#input')).toHaveValue(QUESTION);
      await beat(page, 300);

      // 3. Send it and follow the real stream: the task tool card runs, the
      //    subagent reports back, and the parent writes the final answer.
      //    Hover the live child session while the agent works so the clip
      //    shows activity instead of a frozen frame during processing.
      await page.locator('#send').click();
      await expect(page.locator('.tool summary')).toContainText(
        'tool · task · done',
        { timeout: 30_000 },
      );
      await beat(page, 500);
      await expect(page.locator('#sessions .session.child').first()).toBeVisible();
      await page.locator('#sessions .session.child').first().hover();
      await expect(page.locator('#messages')).toContainText('subagent build finished');
      await page.mouse.move(640, 360);
      await expect(page.locator('#messages .msg.assistant')).toContainText(
        FINAL_ANSWER,
        { timeout: 30_000 },
      );

      // 4. The turn is over. Reopening this same (now filled) session replays
      //    the produced transcript through the app's own renderer, which lifts
      //    the finished task result into the subagent card. Nothing is seeded
      //    and no scene switch happens: it is the flow we just generated.
      await expect(page.locator('#send')).toBeVisible();
      await page.locator('#sessions button', { hasText: TITLE }).first().click();
      await expect(page.locator('.subagent-card')).toContainText(CHILD_ANSWER);
      await expect(page.locator('.tool summary')).toContainText('tool · task · done');
      await expect(page.locator('#messages .msg.assistant')).toContainText(FINAL_ANSWER);
      await expect(page.locator('#user')).toContainText('admin');

      // 5. Hold the finished answer — with the user tile still visible — just
      //    long enough to read it, then publish.
      await beat(page, 1800);

      await recording.finish(true);
      published = true;
    } finally {
      if (recording && !published) await recording.finish(false);
    }
  },
);
