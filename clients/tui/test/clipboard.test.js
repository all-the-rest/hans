import assert from "node:assert/strict";
import test from "node:test";
import { copyDocumentText } from "../src/blocks.js";

test("clipboard copy reports success only if the renderer requests it", () => {
  const text = "Exact document revision\n€ résumé";
  let received;
  const renderer = { copyToClipboardOSC52(value) { received = value; return true; } };
  assert.equal(copyDocumentText(renderer, text), "Copy requested; paste the text in a clipboard-enabled app.");
  assert.equal(received, text);
  assert.equal(copyDocumentText({ copyToClipboardOSC52: () => false }, text), "Could not request clipboard copy.");
  assert.equal(copyDocumentText({ copyToClipboardOSC52() { throw new Error("clipboard unavailable"); } }, text), "Could not request clipboard copy.");
});
