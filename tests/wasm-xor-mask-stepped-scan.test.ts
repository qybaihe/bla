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

function wasmWithLargeDataPayload(payload: Buffer): Buffer {
  const dataBody = Buffer.concat([
    Buffer.from([1, 0x00, 0x41, 0x00, 0x0b, ...uleb(payload.length)]),
    payload,
  ]);
  const wasm = Buffer.concat([
    Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
      ...section(1, [1, 0x60, 0, 0]),
      ...section(3, [1, 0]),
      ...section(5, [1, 0, 1]),
      ...section(10, [1, 2, 0, 0x0b]),
      11,
      ...uleb(dataBody.length),
    ]),
    dataBody,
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

  it("detects a pack placed after a zero-filled prefix", () => {
    // The leading-zero base skip must only skip bases whose own first 16 bytes
    // are zero; the pack starting at base 16 must still be found.
    const pack = maskPack();
    const shifted = Buffer.concat([Buffer.alloc(16, 0x00), pack]);
    expect(looksLikeXorMaskedEntitlementPack(shifted, 0).ok).toBe(false);
    expect(looksLikeXorMaskedEntitlementPack(shifted, 16).ok).toBe(true);
    const report = lintWasmXorMaskSidecarBuffer(wasmWithDataPayload(shifted), {
      path: "zero-prefix.wasm",
    });
    expect(report.shouldRefuseBankrupt).toBe(true);
    expect(report.findings[0]?.offset).toBe(16);
  });

  it("stays fast on zero-filled, constant-filled and repeated-text data payloads", () => {
    // The 3-byte header pre-filter only rejects high-entropy data: on zero
    // padding, constant fill or repeated strings nearly every candidate passes
    // it, and allocating a subarray + Set per (base, N) turned a 4 MiB module
    // into seconds of blocking work on the single-threaded MCP server.
    const jsonChunk = Buffer.from('{"key":"value","id":12345,"name":"widget"}\n');
    const repeatedJson = Buffer.alloc(4 * 1024 * 1024);
    for (let off = 0; off < repeatedJson.length; off += jsonChunk.length) {
      jsonChunk.copy(repeatedJson, off, 0, Math.min(jsonChunk.length, repeatedJson.length - off));
    }
    const cases: ReadonlyArray<readonly [string, Buffer]> = [
      ["zeros.wasm", Buffer.alloc(4 * 1024 * 1024, 0x00)],
      ["constant.wasm", Buffer.alloc(4 * 1024 * 1024, 0x41)],
      ["repeated-json.wasm", repeatedJson],
    ];
    for (const [path, payload] of cases) {
      const wasm = wasmWithLargeDataPayload(payload);
      // Measure this synchronous call's CPU time rather than wall-clock: a full
      // `--coverage` suite runs hundreds of workers concurrently, so wall-clock
      // includes OS scheduling stalls unrelated to the scanner's own work. The
      // 5s CPU budget leaves >3x headroom over v8-covered x86_64 CI runners
      // (~1.2-1.6s) while still failing on the unfixed per-candidate subarray +
      // Set scan, which burns 6.8-11.3s CPU even uninstrumented on fast hosts
      // (and >30s on covered CI runners).
      const cpuStart = process.cpuUsage();
      const wallStart = Date.now();
      const report = lintWasmXorMaskSidecarBuffer(wasm, { path });
      const cpu = process.cpuUsage(cpuStart);
      const cpuMs = (cpu.user + cpu.system) / 1000;
      expect(cpuMs, path).toBeLessThan(5_000);
      expect(Date.now() - wallStart, path).toBeLessThan(15_000);
      expect(report.shouldRefuseBankrupt, path).toBe(false);
    }
  });
});
