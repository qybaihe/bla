import { describe, expect, it } from "vitest";
import { lintJsWasmHydrateDumpSource } from "../src/engine/js-wasm-hydrate-dump-lint.js";

function aliasedHost(aliasLine: string, viewExpr: string): string {
  return `
const bytes = require("fs").readFileSync("core.wasm");
async function unwrap() {
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const memory = instance.exports.memory;
  ${aliasLine}
  const view = ${viewExpr};
  const out = hydrate(view);
  const salt = view.getUint32(0, true);
  const rounds = view.getUint32(4, true);
  const cipherHex = view.getUint32(8, true);
  return { out, salt, rounds, cipherHex };
}
module.exports = { unwrap };
`;
}

describe("js-wasm-hydrate-dump lint: aliased memory.buffer", () => {
  it("flags a view over a local alias of memory.buffer", () => {
    const report = lintJsWasmHydrateDumpSource(
      aliasedHost("const ab = memory.buffer;", "new Uint8Array(ab, 4096, n)"),
      { path: "license.cjs" },
    );
    expect(report.hasMemoryBufferRead).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(true);
    expect(report.findings.some((f) => f.id === "js-wasm-hydrate-param-dump")).toBe(true);
  });

  it("flags a view over instance.exports.memory.buffer assigned to an alias", () => {
    const report = lintJsWasmHydrateDumpSource(
      aliasedHost("const buf = instance.exports.memory.buffer;", "new DataView(buf)"),
      { path: "license.cjs" },
    );
    expect(report.hasMemoryBufferRead).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("flags a destructured buffer alias", () => {
    const report = lintJsWasmHydrateDumpSource(
      aliasedHost("const { buffer: ab } = memory;", "new Uint8Array(ab)"),
      { path: "license.cjs" },
    );
    expect(report.hasMemoryBufferRead).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("does not flag an unrelated buffer alias without a WASM memory source", () => {
    const report = lintJsWasmHydrateDumpSource(
      aliasedHost("const ab = packet.payload.buffer;", "new DataView(ab)"),
      { path: "license.cjs" },
    );
    expect(report.hasMemoryBufferRead).toBe(false);
    expect(report.shouldRefuseBankrupt).toBe(false);
  });
});
