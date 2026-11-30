import { describe, expect, it } from "vitest";
import { protectEvmBytecodeBuffer } from "../src/shields/formats/evm-bytecode.js";

describe("EVM bankrupt padding", () => {
  it("pads with STOP so a fallthrough halts instead of running into metadata", () => {
    // PUSH1 0x00 — no terminating opcode; reaching the end of code means STOP.
    const input = Buffer.from([0x60, 0x00]);
    const result = protectEvmBytecodeBuffer(input, { intensity: "bankrupt", seed: "evm-stop" });

    expect(result.paddingBytes).toBeGreaterThan(0);
    const padding = result.buffer.subarray(input.length, input.length + result.paddingBytes);
    expect(padding.every((byte) => byte === 0x00)).toBe(true);
  });

  it("keeps the original base bytes and metadata trailer intact", () => {
    const input = Buffer.from([0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    const result = protectEvmBytecodeBuffer(input, { intensity: "bankrupt", seed: "evm-stop" });

    expect(result.buffer.subarray(0, input.length).equals(input)).toBe(true);
    expect(result.metadataBytes).toBeGreaterThan(0);
  });
});