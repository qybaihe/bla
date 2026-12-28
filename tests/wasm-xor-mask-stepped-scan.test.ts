import { describe, expect, it } from "vitest";
import {
  buildTestWasmWithXorMaskSidecar,
  extractWasmDataPayloads,
  lintWasmXorMaskSidecarBuffer,
  looksLikeXorMaskedEntitlementPack,
} from "../src/engine/wasm-xor-mask-sidecar-lint.js";

// RF: the XOR-mask lint only probed bases [0, 64, 128, 256], so a masked
// pack shifted to any other 16-byte-aligned offset was invisible to the
// bankrupt refusal gate. The sibling seal-XOR lint already steps every 16
// bytes (tests/wasm-seal-stepped-scan.test.ts) — this lint must match its
// coverage without reintroducing the recognizer cost that got the first
// stepped-scan attempt (PR #733) closed.

function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v) b |= 0x80;
    out.push(b);
  } while (v);
  return out;
}

function section(id: number, body: number[]): number[] {
  return [id, ...uleb(body.length), ...body];
}

function wasmWithDataPayload(payload: Buffer): Buffer {
  const dataSec = section(11, [1, 0x00, 0x41, 0x00, 0x0b, ...uleb(payload.length), ...payload]);
  const wasm = Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    ...section(1, [1, 0x60, 0, 0]),
    ...section(3, [1, 0]),
    ...section(5, [1, 0, 1]),
    ...section(10, [1, 2, 0, 0x0b]),
    ...dataSec,
  ]);
  expect(WebAssembly.validate(wasm)).toBe(true);
  return wasm;
}

function maskPack(): Buffer {
  const built = buildTestWasmWithXorMaskSidecar({
    salt: -1378167267,
    rounds: 40,
    words: [1041213620, -2107783877, -126968763, -156377045],
  });
  const payloads = extractWasmDataPayloads(built);
  expect(payloads.length).toBeGreaterThan(0);
  return payloads[0]!.payload;
}

describe("wasm xor-mask stepped scan", () => {
  it("detects the pack at an offset outside the old base list", () => {
    const pack = maskPack();
    const shifted = Buffer.concat([Buffer.alloc(96, 0x42), pack]);
    expect(looksLikeXorMaskedEntitlementPack(shifted, 96).ok).toBe(true);
    const report = lintWasmXorMaskSidecarBuffer(wasmWithDataPayload(shifted), {
      path: "shifted.wasm",
    });
    expect(report.shouldRefuseBankrupt).toBe(true);
    expect(report.findings.some((f) => f.id === "wasm-xor-mask-entitlement-pack")).toBe(true);
  });

  it("still detects the canonical offset-0 pack", () => {
    const built = buildTestWasmWithXorMaskSidecar({ rounds: 40 });
    const report = lintWasmXorMaskSidecarBuffer(built, { path: "plain.wasm" });
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("keeps the stepped scan cheap on high-entropy data payloads", () => {
    // The recognizer allocates and XORs candidate blobs for many N values.
    // Stepping every base without a byte-level pre-filter made an 8 MiB random
    // module take minutes (PR #733). A 512 KiB high-entropy payload must stay
    // well under a second-scale bound.
    const payload = Buffer.alloc(512 * 1024);
    let state = 0x9e3779b9;
    for (let i = 0; i < payload.length; i += 1) {
      state ^= state << 13;
      state ^= state >>> 17;
      state ^= state << 5;
      payload[i] = (state >>> 8) & 0xff;
    }
    const wasm = wasmWithDataPayload(payload);
    const started = Date.now();
    const report = lintWasmXorMaskSidecarBuffer(wasm, { path: "random.wasm" });
    expect(Date.now() - started).toBeLessThan(2000);
    expect(report.shouldRefuseBankrupt).toBe(false);
  });
});
