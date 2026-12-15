import { describe, expect, it } from "vitest";
import { lintWasmParamCarrierBuffer } from "../src/engine/wasm-param-carrier-lint.js";

// RF-02 (carrier part): the same carrier magic in lowercase, or with a
// separator byte between magic and blob, is the same footgun.
function blobWith(magic: string, separator: number): Buffer {
  const head = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  const body = Buffer.concat([
    Buffer.from(magic, "latin1"),
    Buffer.from([separator]),
    Buffer.from([0x9f, 0x03, 0x77, 0x41, 0x02, 0x88, 0x10, 0x5a, 0x33, 0x6b, 0x04, 0x99]),
  ]);
  return Buffer.concat([head, body]);
}

describe("wasm param carrier variants", () => {
  it("flags the uppercase canonical shape", () => {
    const report = lintWasmParamCarrierBuffer(blobWith("R3PARM", 0));
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("flags a lowercase carrier", () => {
    const report = lintWasmParamCarrierBuffer(blobWith("r3parm", 0));
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("flags a space-separated carrier", () => {
    const report = lintWasmParamCarrierBuffer(blobWith("R3PARM", 0x20));
    expect(report.shouldRefuseBankrupt).toBe(true);
  });
});
