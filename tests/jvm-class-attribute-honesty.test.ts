import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { ProtectionIntensity } from "../src/core/types.js";
import { protectTarget } from "../src/engine/protector.js";
import { inspectJvmClass, protectJvmClassBuffer } from "../src/shields/formats/jvm-bytecode.js";

describe("JVM structural protection reports only what it actually emits", () => {
  it("refuses an incomplete class body with an otherwise valid constant pool", () => {
    const cls = Buffer.from("cafebabe0000003700030100014107000100210002", "hex");
    expect(() => protectJvmClassBuffer(cls, { intensity: "balanced", seed: "jvm-honesty" }))
      .toThrow(/JVM class/);
  });

  it("refuses an unframed EOF tail on a complete class structure", () => {
    const cls = Buffer.from("cafebabe000000370003010001410700010021000200000000000000000000", "hex");
    const rawTail = Buffer.concat([cls, Buffer.from('{"schema":"bla-jvm-enclave-v1"}')]);
    expect(() => protectJvmClassBuffer(rawTail, { intensity: "balanced", seed: "jvm-honesty-tail" }))
      .toThrow(/JVM class attribute table/);
  });

  it("reports the emitted StateNode decoy count per intensity instead of a fixed literal", () => {
    const cls = Buffer.from("cafebabe000000370003010001410700010021000200000000000000000000", "hex");
    const dir = mkdtempSync(join(tmpdir(), "bla-jvm-decoy-count-"));
    try {
      const input = join(dir, "Sample.class");
      writeFileSync(input, cls);
      const expected: ReadonlyArray<readonly [ProtectionIntensity, number]> = [
        ["stealth", 6],
        ["balanced", 10],
        ["maximum", 16],
        ["bankrupt", 24],
      ];
      for (const [intensity, count] of expected) {
        const output = join(dir, `Sample.${intensity}.class`);
        const res = protectTarget({ inputPath: input, outputPath: output, intensity, seed: "jvm-count" });
        expect(res.metrics.decoyFunctionsInjected).toBe(count);
        expect(inspectJvmClass(readFileSync(output)).stateNodeCount).toBe(count);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
