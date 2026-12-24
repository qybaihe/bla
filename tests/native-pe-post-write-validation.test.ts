import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import {
  PE_DECOY_SECTION_NAMES,
  parsePeLayout,
  validatePeLayoutAfterProtection,
  type PeLayoutSummary,
} from "../src/shields/formats/native.js";
import { buildPeFixture } from "./helpers/managed-pe.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-pe-post-write-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

/** A PE whose header slack has room for the appended decoy section record. */
function injectablePe(): Buffer {
  return buildPeFixture({
    managed: false,
    sectionAlignment: 0x1000,
    fileAlignment: 0x200,
    sizeOfHeaders: 0x200,
  });
}

function protectPe(): { before: PeLayoutSummary; after: Buffer } {
  const dir = makeTempDir();
  const input = join(dir, "app.exe");
  const output = join(dir, "app.protected.exe");
  writeFileSync(input, injectablePe());
  protectTarget({ inputPath: input, outputPath: output, seed: "pe-post-write" });
  const before = parsePeLayout(readFileSync(input));
  const after = readFileSync(output);
  if (!before) throw new Error("fixture did not parse as a PE");
  return { before, after };
}

describe("the emitted PE is re-parsed instead of being assumed valid", () => {
  it("appends the decoy section and leaves the original section record intact", () => {
    const { before, after } = protectPe();
    const emitted = parsePeLayout(after);
    expect(emitted).toBeDefined();
    expect(emitted!.numberOfSections).toBe(before.sections.length + 1);
    expect(emitted!.sections[0]).toEqual(before.sections[0]);
    const appendedName = emitted!.sections[1]?.name.replace(/\0+$/, "");
    expect(appendedName).toBeDefined();
    expect(PE_DECOY_SECTION_NAMES).toContain(appendedName);
    expect(appendedName).not.toBe(".enclave");
    // The invariant the guard enforces on the writer's output.
    expect(() => validatePeLayoutAfterProtection(before, after, true)).not.toThrow();
  });

  it("rejects an emitted image whose section count no longer matches the table", () => {
    const { before, after } = protectPe();
    const tampered = Buffer.from(after);
    const lfanew = tampered.readUInt32LE(0x3c);
    tampered.writeUInt16LE(before.numberOfSections + 3, lfanew + 6);

    expect(() => validatePeLayoutAfterProtection(before, tampered, true)).toThrow(
      /section count mismatch/,
    );
  });

  it("rejects a mutated original section record", () => {
    const { before, after } = protectPe();
    const tampered = Buffer.from(after);
    const lfanew = tampered.readUInt32LE(0x3c);
    const secTableOff = lfanew + 24 + tampered.readUInt16LE(lfanew + 20);
    tampered.writeUInt32LE(tampered.readUInt32LE(secTableOff + 8) + 0x40, secTableOff + 8);

    expect(() => validatePeLayoutAfterProtection(before, tampered, true)).toThrow(
      /mutated during protection/,
    );
  });

  it("rejects a SizeOfImage that no longer covers the written sections", () => {
    const { before, after } = protectPe();
    const tampered = Buffer.from(after);
    const lfanew = tampered.readUInt32LE(0x3c);
    tampered.writeUInt32LE(0x200, lfanew + 24 + 56);

    expect(() => validatePeLayoutAfterProtection(before, tampered, true)).toThrow(
      /does not cover the written sections/,
    );
  });

  it("rejects a section whose raw range runs past the emitted file", () => {
    const { before, after } = protectPe();
    const tampered = Buffer.from(after);
    const lfanew = tampered.readUInt32LE(0x3c);
    const secTableOff = lfanew + 24 + tampered.readUInt16LE(lfanew + 20);
    tampered.writeUInt32LE(after.length * 4, secTableOff + 40 + 20);

    expect(() => validatePeLayoutAfterProtection(before, tampered, true)).toThrow(
      /raw range runs past the emitted file/,
    );
  });
});
