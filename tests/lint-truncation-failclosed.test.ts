import { describe, expect, it } from "vitest";
import { lintWasmParamCarrierBuffer } from "../src/engine/wasm-param-carrier-lint.js";

// SF-18 (truncation part): padding a file past the scan window must not turn
// an unexamined tail into a clean bankrupt pass. A truncated scan refuses.
describe("lint truncation fail-closed", () => {
  it("wasm-param-carrier refuses when the scan was truncated", () => {
    const report = lintWasmParamCarrierBuffer(Buffer.alloc(16), {
      path: "tail.wasm",
      truncated: true,
    });
    expect(report.truncated).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(true);
    expect(report.findings.some((f) => f.id === "clear-wasm-walk-truncated")).toBe(true);
  });

  it("wasm-param-carrier still passes a clean untruncated buffer", () => {
    const report = lintWasmParamCarrierBuffer(Buffer.from([0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0, 1, 2, 3, 4]), {
      path: "clean.wasm",
    });
    expect(report.shouldRefuseBankrupt).toBe(false);
  });
});
