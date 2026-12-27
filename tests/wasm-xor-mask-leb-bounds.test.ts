import { describe, expect, it } from "vitest";
import {
  extractWasmDataPayloads,
  lintWasmXorMaskSidecarBuffer,
} from "../src/engine/wasm-xor-mask-sidecar-lint.js";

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

const WASM_HEADER = [0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0];

describe("wasm xor-mask lint LEB bounds", () => {
  it("rejects an overlong (6-byte) uleb128 segment count instead of reading past the cap", () => {
    // count = six-byte overlong uleb (0x80 x5 + 0x01). The old reader had no
    // byte cap, folded the value mod 32 and parsed a phantom segment.
    const body = [
      0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
      0x00, 0x41, 0x00, 0x0b, 0x04, 0x41, 0x42, 0x43, 0x44,
    ];
    const wasm = Buffer.from([...WASM_HEADER, ...section(11, body)]);
    expect(extractWasmDataPayloads(wasm)).toEqual([]);
  });

  it("keeps extracting a well-formed active data segment", () => {
    const body = [1, 0x00, 0x41, 0x00, 0x0b, 4, 0x41, 0x42, 0x43, 0x44];
    const wasm = Buffer.from([...WASM_HEADER, ...section(11, body)]);
    const payloads = extractWasmDataPayloads(wasm);
    expect(payloads).toHaveLength(1);
    expect(payloads[0]!.payload.toString("ascii")).toBe("ABCD");
  });

  it("does not throw on a malformed module whose data segment is cut off", () => {
    const body = [1, 0x00, 0x41, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
    const wasm = Buffer.from([...WASM_HEADER, ...section(11, body)]);
    expect(() => lintWasmXorMaskSidecarBuffer(wasm)).not.toThrow();
    expect(extractWasmDataPayloads(wasm)).toEqual([]);
  });
});
