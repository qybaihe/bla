import { describe, expect, it } from "vitest";
import {
  buildSafetensorsBuffer,
  inspectModelBuffer,
  protectSafetensorsBuffer,
  validateSafetensorsBuffer,
} from "../src/shields/formats/model.js";
import {
  parseGgufLayout,
  rebuildGguf,
} from "../src/shields/formats/gguf-layout.js";
import { protectGgufBuffer } from "../src/shields/formats/model.js";

/**
 * FP8 is a first-class safetensors/GGUF dtype family (1 byte/element):
 * F8_E4M3, F8_E5M2, F8_E4M3FN in safetensors; GGML types 43 (F8_E4M3) and
 * 44 (F8_E5M2), block [1 element, 1 byte]. Before this change every FP8
 * checkpoint failed closed ("unsupported tensor dtype" / unparseable GGUF)
 * and could not be hardened at all.
 */

const fp8Bytes = Buffer.alloc(12, 0x3c);

describe("safetensors FP8 dtypes are supported", () => {
  it.each(["F8_E4M3", "F8_E5M2", "F8_E4M3FN"])(
    "validates, inspects, and protects %s tensors",
    (dtype) => {
      const model = buildSafetensorsBuffer(
        { x: { dtype, shape: [12], data_offsets: [0, 12] } },
        fp8Bytes,
      );
      expect(validateSafetensorsBuffer(model).tensorData).toEqual(fp8Bytes);
      expect(inspectModelBuffer(model)).toMatchObject({ validModel: true, tensorCount: 1 });
      const result = protectSafetensorsBuffer(model, { intensity: "balanced", seed: "fp8" });
      expect(() => validateSafetensorsBuffer(result.buffer)).not.toThrow();
      expect(result.buffer.subarray(result.buffer.length - 12)).toEqual(fp8Bytes);
    },
  );

  it("still rejects a genuinely unknown dtype", () => {
    const model = buildSafetensorsBuffer(
      { x: { dtype: "F8_E3M4_BOGUS", shape: [12], data_offsets: [0, 12] } },
      fp8Bytes,
    );
    expect(() => validateSafetensorsBuffer(model)).toThrow(/unsupported tensor dtype/);
  });

  it("enforces FP8 tensor byte sizes (1 byte/element)", () => {
    const model = buildSafetensorsBuffer(
      { x: { dtype: "F8_E5M2", shape: [12], data_offsets: [0, 24] } },
      Buffer.alloc(24, 0x3c),
    );
    expect(() => validateSafetensorsBuffer(model)).toThrow(/tensor byte size mismatch/);
  });
});

function makeGguf(tensorType: number, dataBytes = 16): Buffer {
  const u32 = (n: number): Buffer => {
    const b = Buffer.alloc(4);
    b.writeUInt32LE(n >>> 0, 0);
    return b;
  };
  const u64 = (n: bigint | number): Buffer => {
    const b = Buffer.alloc(8);
    b.writeBigUInt64LE(BigInt(n), 0);
    return b;
  };
  const str = (text: string): Buffer => {
    const encoded = Buffer.from(text, "utf8");
    return Buffer.concat([u64(encoded.length), encoded]);
  };
  const headerAndInfos = Buffer.concat([
    Buffer.from("GGUF", "ascii"),
    u32(3),
    u64(1), // tensorCount
    u64(1), // kvCount
    str("general.alignment"),
    u32(4), // UINT32
    u32(32),
    str("w"),
    u32(1), // nDims
    u64(16), // dim
    u32(tensorType),
    u64(0), // offset
  ]);
  const padSize = (32 - (headerAndInfos.length % 32)) % 32;
  return Buffer.concat([headerAndInfos, Buffer.alloc(padSize), Buffer.alloc(dataBytes, 7)]);
}

describe("GGUF FP8_E5M2 (type 44) tensors parse and protect", () => {
  it("parses a type-44 tensor and preserves tensor bytes on rebuild", () => {
    const bytes = makeGguf(44);
    const layout = parseGgufLayout(bytes);
    expect(layout).not.toBeNull();
    const rebuilt = rebuildGguf(bytes, layout!, []);
    expect(rebuilt.subarray(rebuilt.length - 16)).toEqual(Buffer.alloc(16, 7));
  });

  it("protects a type-44 GGUF instead of calling it unparseable", () => {
    const bytes = makeGguf(44);
    const result = protectGgufBuffer(bytes, { intensity: "balanced", seed: "fp8-gguf" });
    expect(result.buffer.subarray(result.buffer.length - 16)).toEqual(Buffer.alloc(16, 7));
    expect(inspectModelBuffer(result.buffer).validModel).toBe(true);
  });
});
