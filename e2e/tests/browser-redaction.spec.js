import { test, expect } from '@playwright/test';
import { readFileSync } from 'node:fs';

const prepare = readFileSync(new URL('../../src/browser/redaction_prepare.js', import.meta.url), 'utf8');
const verify = readFileSync(new URL('../../src/browser/redaction_verify.js', import.meta.url), 'utf8');

test('each still scrubs dynamic controls and rejects a changing DOM', async ({ page }) => {
  await page.setContent(`<meta http-equiv="Content-Security-Policy" content="style-src 'self'">
    <p id="public">ordinary visible text</p>
    <input id="first" value="synthetic alpha">
    <div id="shadow"></div>`);
  await page.evaluate(() => {
    document.getElementById('shadow').attachShadow({ mode: 'open' }).innerHTML = '<textarea>synthetic shadow</textarea>';
  });
  const cdp = await page.context().newCDPSession(page);
  const { frameTree } = await cdp.send('Page.getFrameTree');
  let executionContextId;
  const world = async () => {
    ({ executionContextId } = await cdp.send('Page.createIsolatedWorld', {
      frameId: frameTree.frame.id, worldName: 'hans-preview-redaction',
      grantUniveralAccess: false,
    }));
  };
  const run = async expression => {
    const response = await cdp.send('Runtime.evaluate', {
      contextId: executionContextId, expression, returnByValue: true,
    });
    expect(response.exceptionDetails).toBeUndefined();
    return response.result.value;
  };
  const still = async () => {
    await world();
    expect(await run(prepare)).toBe(true);
    const { data } = await cdp.send('Page.captureScreenshot', {
      format: 'jpeg', quality: 70, fromSurface: false, captureBeyondViewport: false,
      clip: { x: 0, y: 0, width: 1280, height: 1280, scale: 1 },
    });
    expect(await run(verify)).toBe(true);
    expect(data.length).toBeGreaterThan(100);
    return data;
  };
  await still();
  await page.evaluate(() => {
    const second = document.createElement('input');
    second.id = 'second';
    second.value = 'synthetic new';
    document.body.append(second);
  });
  const before = await still();
  await page.evaluate(() => {
    document.getElementById('first').value = 'synthetic beta';
    document.getElementById('second').value = 'synthetic changed';
    document.getElementById('shadow').shadowRoot.querySelector('textarea').value = 'synthetic changed shadow';
  });
  const after = await still();
  expect(after).toEqual(before);
  expect(await page.evaluate(() => {
    const hidden = element => getComputedStyle(element).visibility === 'hidden' && getComputedStyle(element).opacity === '0';
    return [...document.querySelectorAll('input'), document.getElementById('shadow').shadowRoot.querySelector('textarea')].every(hidden)
      && getComputedStyle(document.getElementById('public')).visibility === 'visible';
  })).toBe(true);
  await page.evaluate(() => { document.getElementById('public').textContent = 'different public text'; });
  expect(await still()).not.toEqual(after);
  expect(await run(prepare)).toBe(true);
  await page.evaluate(() => document.body.append(document.createElement('input')));
  expect(await run(verify)).toBe(false);
  await still();
  expect(await page.evaluate(() => document.adoptedStyleSheets.length)).toBe(1);
  expect(await run(prepare)).toBe(true);
  await page.evaluate(() => { document.adoptedStyleSheets = []; });
  expect(await run(verify)).toBe(false);
  await still();
  await cdp.detach();
});
