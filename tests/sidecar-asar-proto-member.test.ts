import { describe, expect, it } from "vitest";
import { packAsarBuffer } from "../src/shields/formats/asar.js";
import {
  ASAR_SIDECAR_ARCHIVE_NOTE_PATH,
  computeSidecarBindingDigest,
  generateSidecarAsarArchiveNote,
  verifyAsarSidecarArchiveNote,
} from "../src/shields/runtime/sidecar-entangle.js";

describe("ASAR sidecar archive verification member map", () => {
  it("verifies a sidecar named __proto__ without prototype pollution", () => {
    const payload = Buffer.from("payload\n");
    const digest = computeSidecarBindingDigest(
      { pathLabel: "app.asar", bytes: Buffer.from("entry") },
      [{ pathLabel: "__proto__", bytes: payload }],
      "proto-member-v1",
    );
    const note = generateSidecarAsarArchiveNote({
      entryPath: "app.asar",
      sidecarPaths: ["__proto__"],
      seedTag: "proto-member-v1",
      expectedHex: digest.hex,
    });
    const packed = packAsarBuffer([
      { relativePath: "main.js", content: Buffer.from("console.log(1)\n") },
      { relativePath: "__proto__", content: payload },
      { relativePath: ASAR_SIDECAR_ARCHIVE_NOTE_PATH, content: Buffer.from(note.noteJson, "utf8") },
    ]);

    const verified = verifyAsarSidecarArchiveNote({ asarBytes: packed });
    expect(verified.ok).toBe(true);
    expect(verified.measuredHex).toBe(digest.hex);
    expect(({} as Record<string, unknown>).digest).toBeUndefined();
  });
});
