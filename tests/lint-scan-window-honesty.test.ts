import { describe, expect, it } from "vitest";
import { lintJsAesUnwrapSource } from "../src/engine/js-aes-unwrap-lint.js";
import { lintJsWasmHydrateDumpSource } from "../src/engine/js-wasm-hydrate-dump-lint.js";
import { lintPanelDeriveAbiSource } from "../src/engine/panel-derive-abi-lint.js";
import { lintWasmParamCarrierBuffer } from "../src/engine/wasm-param-carrier-lint.js";

describe("lint scan-window honesty", () => {
  it("reports the window when the JS AES lint truncates", () => {
    const report = lintJsAesUnwrapSource(" ".repeat(800_001));
    expect(report.truncated).toBe(true);
    expect(report.oneLineAdvice).toMatch(/window|truncat/i);
  });

  it("reports the window when the JS←WASM hydrate lint truncates", () => {
    const report = lintJsWasmHydrateDumpSource(" ".repeat(800_001));
    expect(report.truncated).toBe(true);
    expect(report.oneLineAdvice).toMatch(/window|truncat/i);
  });

  it("reports the window when the panel-derive lint truncates", () => {
    const report = lintPanelDeriveAbiSource(" ".repeat(500_001));
    expect(report.truncated).toBe(true);
    expect(report.oneLineAdvice).toMatch(/window|truncat/i);
  });

  it("reports the window when the WASM carrier lint truncates", () => {
    const report = lintWasmParamCarrierBuffer(Buffer.alloc(32 * 1024 * 1024 + 1));
    expect(report.truncated).toBe(true);
    expect(report.oneLineAdvice).toMatch(/window|truncat/i);
  });
});