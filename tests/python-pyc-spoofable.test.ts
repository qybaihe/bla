import { describe, expect, it } from "vitest";
import { inspectPythonPyc } from "../src/shields/formats/python.js";

/**
 * Regression test for A-24: inspectPythonPyc must validate the CPython magic
 * number, not just bytes[2-3]. Without magic-number validation, any file with
 * bytes 0x0d 0x0a at offsets 2-3 is falsely reported as validPyc: true — a
 * .pyc spoofing bypass.
 */
describe("inspectPythonPyc magic number validation (A-24)", () => {
  function pycBuffer(
    magic: number,
    pep552Flags: number = 0,
    payload: Buffer = Buffer.alloc(0),
  ): Buffer {
    const hdr = Buffer.alloc(16, 0);
    hdr.writeUInt16LE(magic, 0); // magic number
    hdr[2] = 0x0d;
    hdr[3] = 0x0a;
    hdr.writeUInt32LE(pep552Flags, 4);
    // bytes 8-15: timestamp/hash (zeroed)
    return Buffer.concat([hdr, payload]);
  }

  it("rejects .pyc with wrong bytes[2-3]", () => {
    const buf = pycBuffer(3495, 0);
    buf[2] = 0x00;
    buf[3] = 0x00;
    const result = inspectPythonPyc(buf);
    expect(result.validPyc).toBe(false);
  });

  it("rejects .pyc with unknown magic number", () => {
    const buf = pycBuffer(9999); // not a real CPython magic
    const result = inspectPythonPyc(buf);
    expect(result.validPyc).toBe(false);
    expect(result.magicNumber).toBe(9999);
  });

  it("accepts .pyc with valid CPython magic number", () => {
    const buf = pycBuffer(3495); // valid magic (weaveable)
    const result = inspectPythonPyc(buf);
    expect(result.validPyc).toBe(true);
    expect(result.magicNumber).toBe(3495);
  });
});
