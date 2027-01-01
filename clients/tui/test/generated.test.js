import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { generatedFromMessage, savePublishedText } from "../src/generated.js";
import { applyEvent, blocksFromMessages, planTranscript } from "../src/blocks.js";

const content = Buffer.from("Grüße — synthetic file\n");
const metadata = { id: "a".repeat(32), displayName: "document-r1.txt", mime: "text/plain",
  byteLength: content.length, sha256: createHash("sha256").update(content).digest("hex") };
const message = { role: "tool", ok: true, name: "document", content: "Document stored",
  metadata: { generatedOutput: metadata } };

test("server tool metadata alone creates a generated file card on live and stored replay", () => {
  const live = applyEvent([], { type: "tool_result", name: "document", ok: true, message });
  assert.equal(planTranscript(live).filter((item) => item.widget === "generated-output").length, 1);
  const reopened = blocksFromMessages([message]);
  const card = planTranscript(reopened).find((item) => item.widget === "generated-output");
  assert.equal(card.title, metadata.displayName);
  assert.match(card.lines.join(" "), /text\/plain/);
  assert.equal(generatedFromMessage({ ...message, role: "assistant" }), null);
  assert.equal(generatedFromMessage({ ...message, ok: false }), null);
});

test("explicit local save checks inert bytes and does not overwrite", async () => {
  const dir = await mkdtemp(join(tmpdir(), "hans-generated-save-"));
  const file = join(dir, "chosen.txt");
  try {
    const client = {
      baseUrl: "https://example.test", authorization: "Basic synthetic",
      fetchImpl: async (url, options) => {
        assert.equal(url, `https://example.test/api/sessions/ses_fixture/assets/${metadata.id}/content`);
        assert.equal(options.redirect, "error");
        return new Response(content, { headers: { "content-length": String(content.length) } });
      },
    };
    await savePublishedText(client, "ses_fixture", metadata, file);
    assert.deepEqual(await readFile(file), content);
    await assert.rejects(savePublishedText(client, "ses_fixture", metadata, file), { code: "EEXIST" });
    assert.deepEqual(await readFile(file), content);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("explicitly published binary and raster metadata remains downloadable", () => {
  for (const [displayName, mime] of [["report.pdf", "application/pdf"], ["photo.png", "image/png"], ["result.bin", "application/octet-stream"]]) {
    const output = generatedFromMessage({ ...message, name: "code", metadata: { generatedOutput: { ...metadata, displayName, mime } } });
    assert.equal(output.displayName, displayName);
    assert.equal(output.mime, mime);
  }
});
