import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import {
  parsePeLayout,
  protectNativeBinary,
} from "../src/shields/formats/native.js";
import { buildPeFixture } from "./helpers/managed-pe.js";

/**
 * The PE decoy-section injector computed `VirtualAddress + span`,
 * `maxVirtualEnd`, and `newSizeOfImage` in JS number space with no
 * u32-overflow guard (unlike the ELF64 BigInt path). A crafted section
 * VirtualAddress near 2^32 made `alignUpU32` exceed the u32 range:
 * either a raw ERR_OUT_OF_RANGE from writeUInt32LE mid-protect, or a
 * wrapped VirtualAddress/SizeOfImage that Windows rejects
 * (STATUS_INVALID_IMAGE_FORMAT) while the post-write validator — sharing
 * the same wrapping arithmetic — passed it. Overflow must decline the
 * injection cleanly instead.
 */

const tempDirs: string[] = [];
afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

function overflowPe(): Buffer {
  const buf = buildPeFixture({
    managed: false,
    sectionAlignment: 0x1000,
    fileAlignment: 0x200,
    sizeOfHeaders: 0x200,
  });
  const lfanew = buf.readUInt32LE(0x3c);
  const secTableOff = lfanew + 24 + buf.readUInt16LE(lfanew + 20);
  // .text VirtualAddress near 2^32; VirtualSize 0x200 makes the aligned
  // virtual end exceed the u32 range.
  buf.writeUInt32LE(0xfffff000, secTableOff + 12);
  return buf;
}

describe("PE section injector overflow guard", () => {
  it("declines injection (no section added, no raw range error) on u32 overflow", () => {
    const input = overflowPe();
    const res = protectNativeBinary(input, { intensity: "balanced", seed: "pe-overflow" });
    expect(res.binarySectionsPatched).toBe(0);
    const emitted = parsePeLayout(res.buffer);
    expect(emitted).toBeDefined();
    expect(emitted!.numberOfSections).toBe(1);
    expect(emitted!.sections[0]?.name.replace(/\0+$/, "")).toBe(".text");
  });

  it("protectTarget completes on the overflow fixture without ERR_OUT_OF_RANGE", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-pe-overflow-"));
    tempDirs.push(dir);
    const inputPath = join(dir, "app.exe");
    const outputPath = join(dir, "app.protected.exe");
    writeFileSync(inputPath, overflowPe());
    const result = protectTarget({ inputPath, outputPath, seed: "pe-overflow-e2e" });
    expect(result.detectedFormat).toBe("native-pe");
    expect(result.metrics.binarySectionsPatched).toBe(0);
    const emitted = parsePeLayout(readFileSync(outputPath));
    expect(emitted!.numberOfSections).toBe(1);
  });
});
