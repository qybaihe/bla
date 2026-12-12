import { describe, expect, it } from "vitest";
import { lintJsWasmHydrateDumpSource } from "../src/engine/js-wasm-hydrate-dump-lint.js";

/**
 * The footgun is "host reads WASM linear memory into a JS view". A `DataView` or
 * any non-`Uint8Array` typed array does that just as well, so the memory-read
 * signal must not require the `Uint8Array` / `instanceof WebAssembly.Memory`
 * shapes specifically — otherwise the refuse gate is bypassed by a one-word
 * change in the host.
 */
function buildTypedArrayHydrateDumpHost(): string {
  return `
const bytes = require("fs").readFileSync("core.wasm");
async function unwrap(k) {
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const memory = instance.exports.memory;
  const view = new DataView(memory.buffer);
  const f64 = new Float64Array(memory.buffer);
  const out = hydrate(f64);
  const salt = view.getUint32(0, true);
  const rounds = view.getUint32(4, true);
  const cipherHex = view.getUint32(8, true);
  return { out, salt, rounds, cipherHex };
}
module.exports = { unwrap };
`;
}

describe("js-wasm-hydrate-dump lint: non-Uint8Array memory views", () => {
  it("flags a DataView / typed-array read of memory.buffer", () => {
    const report = lintJsWasmHydrateDumpSource(buildTypedArrayHydrateDumpHost(), {
      path: "license.cjs",
    });
    expect(report.hasMemoryBufferRead).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(true);
    expect(report.findings.some((f) => f.id === "js-wasm-hydrate-param-dump")).toBe(true);
  });

  it("flags a DataView / typed-array read of instance.exports.memory.buffer without an alias", () => {
    const src = `
const bytes = require("fs").readFileSync("core.wasm");
async function unwrap() {
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const view = new DataView(instance.exports.memory.buffer);
  const f64 = new Float64Array(instance.exports.memory.buffer);
  const out = hydrate(f64);
  const salt = view.getUint32(0, true);
  const rounds = view.getUint32(4, true);
  const cipherHex = view.getUint32(8, true);
  return { out, salt, rounds, cipherHex };
}
module.exports = { unwrap };
`;
    const report = lintJsWasmHydrateDumpSource(src, { path: "license.cjs" });
    expect(report.hasMemoryBufferRead).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(true);
    expect(report.findings.some((f) => f.id === "js-wasm-hydrate-param-dump")).toBe(true);
  });

  it("does not refuse an ordinary non-WASM DataView parse without hydrate or layout signals", () => {
    const report = lintJsWasmHydrateDumpSource(
      "module.exports = (packet) => new DataView(packet.payload.buffer).getUint32(0, true);\n",
      { path: "packet.js" },
    );
    expect(report.shouldRefuseBankrupt).toBe(false);
  });

  it("still does not refuse clean code that never touches a WASM memory view", () => {
    const report = lintJsWasmHydrateDumpSource(
      'const crypto = require("crypto");\nmodule.exports = (s) => crypto.createHash("sha256").update(s).digest("hex");\n',
      { path: "util.js" },
    );
    expect(report.hasMemoryBufferRead).toBe(false);
    expect(report.shouldRefuseBankrupt).toBe(false);
  });
});
