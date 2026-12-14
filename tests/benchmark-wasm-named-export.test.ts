import { describe, expect, it } from "vitest";
import { resolveBenchmarkWasmExport } from "../src/engine/benchmark.js";

/**
 * The WASM showcase case fell back to "any function export" when
 * `computeDigest` was absent after bankrupt rename. A shield regression
 * that dropped/renamed the real ABI while leaving any decoy alias on the
 * same func index stayed green; consumers resolving `computeDigest` would
 * break undetected. The benchmark must require the named export (the case
 * now preserves it explicitly, the way real ABI consumers do).
 */

describe("benchmark WASM export resolution requires the named ABI export", () => {
  it("resolves the named function export", () => {
    const fn = (a: number, b: number) => a + b;
    expect(resolveBenchmarkWasmExport({ computeDigest: fn })).toBe(fn);
  });

  it("refuses a table that only carries some other function (decoy alias)", () => {
    const decoy = () => 0;
    expect(resolveBenchmarkWasmExport({ enclave_export_ab12: decoy })).toBeUndefined();
    expect(resolveBenchmarkWasmExport({ computeDigest: 42 })).toBeUndefined();
    expect(resolveBenchmarkWasmExport({})).toBeUndefined();
  });
});
