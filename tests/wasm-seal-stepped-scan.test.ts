import { describe, expect, it } from "vitest";
import {
  lintWasmSealXorKnownPlaintextBuffer,
  buildTestWasmWithSealXorKnownPlaintext,
} from "../src/engine/wasm-seal-xor-known-plaintext-lint.js";
import { extractWasmDataPayloads } from "../src/engine/wasm-xor-mask-sidecar-lint.js";

// RF-02 (seal layouts): the same known-plaintext pack at an arbitrary prefix
// offset must be found. The old base list [0,64,128,256] misses offset 96.
function shiftedWasm(): { wasm: Buffer; seal: Record<string, unknown> } {
  const built = buildTestWasmWithSealXorKnownPlaintext({ rounds: 40 });
  const payloads = extractWasmDataPayloads(built.wasm);
  expect(payloads.length).toBeGreaterThan(0);
  const pack = payloads[0]!.payload;
  const padded = Buffer.concat([Buffer.alloc(96, 0x42), pack]);
  // Rebuild a minimal module around the padded payload as an active segment.
  const uleb = (n: number): number[] => {
    const out: number[] = []; let v = n >>> 0;
    do { let b = v & 0x7f; v >>>= 7; if (v) b |= 0x80; out.push(b); } while (v);
    return out;
  };
  const section = (id: number, body: number[]): number[] => [id, ...uleb(body.length), ...body];
  const dataSec = section(11, [1, 0x00, 0x41, 0x00, 0x0b, ...uleb(padded.length), ...padded]);
  const wasm = Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    ...section(1, [1, 0x60, 0, 0]),
    ...section(3, [1, 0]),
    ...section(5, [1, 0, 1]),
    ...section(10, [1, 2, 0, 0x0b]),
    ...dataSec,
  ]);
  expect(WebAssembly.validate(wasm)).toBe(true);
  return { wasm, seal: built.seal };
}

describe("wasm seal stepped scan", () => {
  it("detects the pack at offset 96", () => {
    const { wasm, seal } = shiftedWasm();
    const report = lintWasmSealXorKnownPlaintextBuffer(wasm, {
      path: "shifted.wasm",
      sealRaw: JSON.stringify(seal),
    });
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("still detects the canonical offset-0 pack", () => {
    const built = buildTestWasmWithSealXorKnownPlaintext({ rounds: 40 });
    const report = lintWasmSealXorKnownPlaintextBuffer(built.wasm, {
      path: "plain.wasm",
      sealRaw: JSON.stringify(built.seal),
    });
    expect(report.shouldRefuseBankrupt).toBe(true);
  });
});
