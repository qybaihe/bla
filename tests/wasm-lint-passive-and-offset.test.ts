import { describe, expect, it } from "vitest";
import {
  extractWasmDataPayloads,
  lintWasmXorMaskSidecarBuffer,
  looksLikeXorMaskedEntitlementPack,
} from "../src/engine/wasm-xor-mask-sidecar-lint.js";

// RF-02 (wasm layouts): packs hide in passive data segments just as easily
// as active ones, and at offsets the old base list never tried.
const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do { let b = v & 0x7f; v >>>= 7; if (v) b |= 0x80; out.push(b); } while (v);
  return out;
}
function section(id: number, body: number[]): Buffer {
  return Buffer.from([id, ...uleb(body.length), ...body]);
}
function wasmWithDataSegment(flags: number, payload: Buffer): Buffer {
  const body = [...uleb(1), flags, ...uleb(payload.length), ...payload];
  return Buffer.concat([WASM_MAGIC, section(11, body)]);
}

describe("wasm lint passive segments and offsets", () => {
  it("extracts passive data segment payloads", () => {
    const payload = Buffer.from("passive-pack-bytes");
    const wasm = wasmWithDataSegment(1, payload);
    const extracted = extractWasmDataPayloads(wasm);
    expect(extracted.some((e) => e.payload.equals(payload))).toBe(true);
  });

  it("detects a pack at an arbitrary stepped offset", () => {
    // Build a known pack with the lint's own test builder shape via a manual
    // construction: salt||rounds||pad3||words||clen||cipher XOR mask.
    const mask = Buffer.alloc(32);
    for (let i = 0; i < 32; i++) mask[i] = (i * 37 + 11) & 0xff;
    const cipherLen = 16;
    const plain = Buffer.alloc(26 + cipherLen);
    plain.writeInt32LE(0x11223344, 0);
    plain[4] = 24;
    plain.writeInt32LE(111, 8); plain.writeInt32LE(222, 12);
    plain.writeInt32LE(333, 16); plain.writeInt32LE(444, 20);
    plain.writeUInt16LE(cipherLen, 24);
    for (let i = 26; i < plain.length; i++) plain[i] = (i * 13 + 7) & 0xff;
    const masked = Buffer.alloc(plain.length);
    for (let i = 0; i < plain.length; i++) masked[i] = plain[i]! ^ mask[i % 32]!;
    const padded = Buffer.concat([Buffer.alloc(96, 0x41), masked, mask]);
    expect(looksLikeXorMaskedEntitlementPack(padded, 96).ok).toBe(true);

    const wasm = wasmWithDataSegment(0, padded);
    // active segment needs the i32.const offset expr; rebuild properly:
    const activeBody = [
      ...uleb(1), 0, 0x41, 0, 0x0b,
      ...uleb(padded.length), ...padded,
    ];
    const activeWasm = Buffer.concat([WASM_MAGIC, section(11, activeBody)]);
    const report = lintWasmXorMaskSidecarBuffer(activeWasm);
    expect(report.shouldRefuseBankrupt).toBe(true);
  });
});
