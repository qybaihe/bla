import { describe, expect, it } from "vitest";
import { protectEvmBytecodeBuffer } from "../src/shields/formats/evm-bytecode.js";

/**
 * At `balanced` (the default) and `stealth`, the EVM shield appends Solidity
 * CBOR metadata directly after the original runtime with no STOP filler. A
 * contract whose runtime does not end in a terminating opcode (PUSH1 0x00)
 * falls through into the metadata (`0xae` = undefined opcode) and halts exceptionally
 * instead of stopping cleanly as the original did.
 */
describe("EVM balanced metadata is separated from a fallthrough by STOP", () => {
  it("inserts a STOP between a non-terminating runtime and its metadata", () => {
    const input = Buffer.from([0x60, 0x00]); // PUSH1 0x00 — no terminator
    for (const intensity of ["balanced", "stealth"] as const) {
      const result = protectEvmBytecodeBuffer(input, { intensity, seed: "evm-stop-guard" });
      expect(result.buffer.subarray(0, input.length).equals(input)).toBe(true);
      // Byte immediately after the original runtime must be STOP, not 0xae.
      expect(result.buffer[input.length], intensity).toBe(0x00);
      expect(result.metadataBytes).toBeGreaterThan(0);
    }
  });

  it("does not add a redundant STOP when the runtime already terminates", () => {
    const input = Buffer.from([0x00]); // STOP
    const result = protectEvmBytecodeBuffer(input, { intensity: "balanced", seed: "evm-stop-guard" });
    expect(result.buffer[0]).toBe(0x00);
    // No guard byte between STOP and the CBOR trailer (metadata + 2-byte length).
    expect(result.buffer.length).toBe(input.length + result.metadataBytes + 2);
  });

  it("zero-pads a truncated trailing PUSH before the STOP guard", () => {
    // PUSH1 with its immediate past end-of-code: the EVM zero-pads the missing
    // immediate and halts. A lone STOP would be swallowed as that immediate and
    // execution would still fall through into the metadata.
    const push1 = Buffer.from([0x60]);
    const r1 = protectEvmBytecodeBuffer(push1, { intensity: "balanced", seed: "evm-stop-guard" });
    expect(r1.buffer.length).toBe(push1.length + 2 + r1.metadataBytes + 2);
    expect(r1.buffer[1]).toBe(0x00); // padded PUSH1 immediate
    expect(r1.buffer[2]).toBe(0x00); // STOP guard
    expect(r1.buffer[3]).not.toBe(0x00); // CBOR map head follows

    // PUSH32 carrying only 1 of 32 immediate bytes: 31 padded + 1 STOP.
    const push32 = Buffer.from([0x7f, 0x00]);
    const r32 = protectEvmBytecodeBuffer(push32, { intensity: "balanced", seed: "evm-stop-guard" });
    expect(r32.buffer.length).toBe(push32.length + 32 + r32.metadataBytes + 2);
    expect(r32.buffer.subarray(2, 34).every((b) => b === 0x00)).toBe(true);
    expect(r32.buffer[34]).not.toBe(0x00);
  });

  it("counts the STOP guard against the EIP-170 cap", () => {
    const seed = "evm-stop-eip170";
    const EIP_170 = 24_576;
    // Trailer size is independent of the runtime body for a fixed seed/intensity.
    const trailerBytes =
      protectEvmBytecodeBuffer(Buffer.from([0x00]), { intensity: "balanced", seed }).buffer.length - 1;
    const baseLength = EIP_170 - trailerBytes;

    // A STOP-ending runtime of exactly 24,576 bytes still fits.
    const terminating = Buffer.alloc(baseLength, 0x00);
    const fits = protectEvmBytecodeBuffer(terminating, {
      intensity: "balanced",
      seed,
      enforceEip170Cap: true,
    });
    expect(fits.buffer.length).toBe(EIP_170);
    expect(fits.exceedsEip170Limit).toBe(false);

    // The same size ending in PUSH1 0x60 needs 1 guard byte and must be refused.
    const fallingThrough = Buffer.alloc(baseLength, 0x00);
    fallingThrough[baseLength - 2] = 0x60;
    fallingThrough[baseLength - 1] = 0x60;
    expect(() =>
      protectEvmBytecodeBuffer(fallingThrough, {
        intensity: "balanced",
        seed,
        enforceEip170Cap: true,
      }),
    ).toThrow(/EIP-170/);
  });

  it("stays byte-identical when re-hardened", () => {
    for (const input of [Buffer.from([0x60, 0x00]), Buffer.from([0x60])]) {
      const once = protectEvmBytecodeBuffer(input, { intensity: "balanced", seed: "evm-stop-guard" });
      const twice = protectEvmBytecodeBuffer(once.buffer, { intensity: "balanced", seed: "evm-stop-guard" });
      expect(twice.buffer.equals(once.buffer), input.toString("hex")).toBe(true);
    }
  });

  it("keeps the existing lean paddingBytes contract for a STOP-ending runtime", () => {
    const result = protectEvmBytecodeBuffer(Buffer.from([0x00]), {
      intensity: "balanced",
      seed: "evm-stop-lean",
    });
    expect(result.paddingBytes).toBe(0);
  });
});
