import { describe, expect, it } from "vitest";
import { lintJsAesUnwrapSource, MAX_SCAN_CHARS as AES_MAX } from "../src/engine/js-aes-unwrap-lint.js";
import { lintJsWasmHydrateDumpSource } from "../src/engine/js-wasm-hydrate-dump-lint.js";

// SF-18 (JS lints): padding past the scan window must refuse, not pass clean.
describe("JS lint truncation fail-closed", () => {
  it("js-aes refuses a truncated source", () => {
    const report = lintJsAesUnwrapSource("x".repeat(AES_MAX + 16), { path: "big.js" });
    expect(report.truncated).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("hydrate refuses a truncated source", () => {
    const report = lintJsWasmHydrateDumpSource("x".repeat(800_016), { path: "big.js" });
    expect(report.truncated).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(true);
  });
});
