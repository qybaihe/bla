import { describe, expect, it } from "vitest";
import { protectEvmBytecodeBuffer } from "../src/shields/formats/evm-bytecode.js";

/**
 * At `balanced` (the default) and `stealth`, the EVM shield appends Solidity
 * CBOR metadata directly after the original runtime with no STOP filler. A
 * contract whose runtime does not end in a terminating opcode (PUSH1 0x00)
 * falls through into the metadata (`0xaf` = LOG1) and halts exceptionally
 * instead of stopping cleanly as the original did.
 */
describe("EVM balanced metadata is separated from a fallthrough by STOP", () => {
  it("inserts a STOP between a non-terminating runtime and its metadata", () => {
    const input = Buffer.from([0x60, 0x00]); // PUSH1 0x00 — no terminator
    for (const intensity of ["balanced", "stealth"] as const) {
      const result = protectEvmBytecodeBuffer(input, { intensity, seed: "evm-stop-guard" });
      expect(result.buffer.subarray(0, input.length).equals(input)).toBe(true);
      // Byte immediately after the original runtime must be STOP, not 0xaf.
      expect(result.buffer[input.length], intensity).toBe(0x00);
      expect(result.metadataBytes).toBeGreaterThan(0);
    }
  });

  it("does not add a redundant STOP when the runtime already terminates", () => {
    const input = Buffer.from([0x00]); // STOP
    const result = protectEvmBytecodeBuffer(input, { intensity: "balanced", seed: "evm-stop-guard" });
    expect(result.buffer[0]).toBe(0x00);
    // No extra filler byte between STOP and metadata.
    expect(result.buffer.subarray(1, 4).toString("hex")).not.toBe("006473");
  });

  it("keeps the existing lean paddingBytes contract for a STOP-ending runtime", () => {
    const result = protectEvmBytecodeBuffer(Buffer.from([0x00]), {
      intensity: "balanced",
      seed: "evm-stop-lean",
    });
    expect(result.paddingBytes).toBe(0);
  });
});
