import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";

/**
 * At `maximum` the EVM shield pads the runtime with STOP bytes and at `bankrupt`
 * it pads up to the input budget. Both are far past the 24,576-byte EIP-170
 * code-size ceiling, so the emitted runtime cannot be deployed to any chain that
 * enforces the cap — while the report says the contract was hardened, with the
 * `evm-bytecode-inspection` vector marked as countered and no hint that the
 * artifact is now undeployable.
 *
 * The shield already computes `exceedsEip170Limit`; the protector discarded it.
 */

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("protect reports a runtime that cannot be deployed", () => {
  it("warns when the emitted EVM runtime is past the EIP-170 code-size limit", () => {
    const dir = tempDir("bla-evm-eip170-");
    const input = join(dir, "vault.evm");
    const output = join(dir, "vault.hardened.evm");
    writeFileSync(input, Buffer.from([0x60, 0x00])); // PUSH1 0x00 — a valid, tiny runtime

    const res = protectTarget({
      inputPath: input,
      outputPath: output,
      intensity: "maximum",
      seed: "evm-eip170",
    });

    expect(res.detectedFormat).toBe("evm-bytecode");
    expect(res.counteredReaVectors).toContain("evm-bytecode-inspection");
    expect(res.protectionWarnings ?? []).toEqual(
      expect.arrayContaining([expect.stringMatching(/EIP-170/) as unknown as string]),
    );
  });
});
