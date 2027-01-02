import { describe, expect, it } from "vitest";
import { lintWasmSealXorKnownPlaintextBuffer } from "../src/engine/wasm-seal-xor-known-plaintext-lint.js";

describe("wasm seal-XOR lint unreadable seal.json honesty", () => {
  it("marks an unreadable seal path as truncated instead of skipping silently", () => {
    // A stat/read error that is not ENOENT means a seal was requested but
    // could not be inspected; the report must not look like a clean skip.
    const wasm = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    const report = lintWasmSealXorKnownPlaintextBuffer(wasm, {
      path: "core.wasm",
      sealPath: "bad\0seal.json",
    });
    expect(report.truncated).toBe(true);
    expect(report.oneLineAdvice).toMatch(/could not be read|did not run/i);
  });
});
