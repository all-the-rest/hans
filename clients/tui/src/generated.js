//! Owner-scoped inert generated output metadata and explicit local Save.
import { createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { buildUrl } from "./api.js";

export function generatedFromMessage(message) {
  const output = message?.role === "tool" && message.ok === true && message.metadata?.generatedOutput;
  if (!output || typeof output.id !== "string" || !/^[0-9a-f]{32}$/.test(output.id) ||
      typeof output.displayName !== "string" || !output.displayName.trim() || output.displayName.length > 200 || /[\x00-\x1f\x7f\/\\]/.test(output.displayName) ||
      !["text/plain", "application/pdf", "application/octet-stream", "image/png", "image/jpeg"].includes(output.mime) || !Number.isSafeInteger(output.byteLength) ||
      output.byteLength < 0 || output.byteLength > 16 * 1024 * 1024 ||
      typeof output.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(output.sha256)) return null;
  return { kind: "generated-output", id: output.id, displayName: output.displayName,
    mime: output.mime, byteLength: output.byteLength, sha256: output.sha256 };
}

/** Destination is chosen by the local user, never a server or model path. */
export async function savePublishedText(client, sessionId, output, destination) {
  const validated = generatedFromMessage({ role: "tool", ok: true, metadata: { generatedOutput: output } });
  if (!validated || typeof sessionId !== "string" || !sessionId ||
      typeof destination !== "string" || !destination.trim() || destination.includes("\0")) {
    throw new Error("Select a local destination");
  }
  const route = `/api/sessions/${encodeURIComponent(sessionId)}/assets/${validated.id}/content`;
  const response = await client.fetchImpl(buildUrl(client.baseUrl, route), {
    headers: { authorization: client.authorization },
    redirect: "error", cache: "no-store",
  });
  if (!response.ok || response.headers.get("content-length") !== String(validated.byteLength)) {
    throw new Error("File unavailable");
  }
  let length = 0;
  const chunks = [];
  if (response.body) {
    const reader = response.body.getReader();
    try {
      for (;;) {
        const next = await reader.read();
        if (next.done) break;
        length += next.value.byteLength;
        if (length > validated.byteLength) throw new Error("File size differs");
        chunks.push(Buffer.from(next.value));
      }
    } finally { await reader.cancel().catch(() => {}); }
  }
  const bytes = Buffer.concat(chunks, length);
  if (length !== validated.byteLength || createHash("sha256").update(bytes).digest("hex") !== validated.sha256) {
    throw new Error("File integrity differs");
  }
  // Existing files and symlink destinations are not overwritten.
  await writeFile(destination, bytes, { flag: "wx", mode: 0o600 });
}
