import { describe, expect, it } from "vitest";
import { lintJsWasmHydrateDumpSource } from "../src/engine/js-wasm-hydrate-dump-lint.js";

// SF-18 (hydrate part): computed memory access (`memory["buffer"]`) beside a
// layout decode is the same dump; the same words in a comment are not.
describe("js-wasm hydrate computed access", () => {
  it("flags computed memory buffer reads with layout decode", () => {
    const src = [
      "const view = new Uint8Array(instance.exports.memory[\"buffer\"]);",
      "const salt = view.readInt32LE(0); const rounds = view[4]; const clen = view.readUInt16LE(24);",
      "instantiate(wasmBytes);",
      "",
    ].join("\n");
    const report = lintJsWasmHydrateDumpSource(src, { path: "computed.js" });
    expect(report.hasMemoryBufferRead).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("does not flag memory words that only appear in a comment", () => {
    const src = "// never read memory.buffer or hydrate() here\nconst x = 1;\n";
    const report = lintJsWasmHydrateDumpSource(src, { path: "comment.js" });
    expect(report.hasMemoryBufferRead).toBe(false);
    expect(report.shouldRefuseBankrupt).toBe(false);
  });
});
