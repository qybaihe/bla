import { describe, expect, it } from "vitest";
import { validateElfLayout } from "../src/shields/formats/native.js";

/**
 * `e_phnum` comes from the file (up to 65535), so the PT_LOAD overlap check must
 * not be quadratic in an attacker-declared count. The peers of this check (the
 * section-header scan) already compare sorted neighbours.
 */
function buildElf64(segments: ReadonlyArray<{ readonly vaddr: number; readonly memsz: number }>): Buffer {
  const phentsize = 56;
  const phoff = 64;
  const buf = Buffer.alloc(phoff + segments.length * phentsize, 0);
  buf.write("\u007fELF", 0, "binary");
  buf[4] = 2; // ELFCLASS64
  buf[5] = 1; // little endian
  buf[6] = 1;
  buf.writeUInt16LE(2, 16); // ET_EXEC
  buf.writeUInt16LE(0x3e, 18);
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(0x1000n, 24);
  buf.writeBigUInt64LE(BigInt(phoff), 32);
  buf.writeBigUInt64LE(0n, 40); // no section headers
  buf.writeUInt16LE(64, 52);
  buf.writeUInt16LE(phentsize, 54);
  buf.writeUInt16LE(segments.length, 56);
  buf.writeUInt16LE(64, 58);
  buf.writeUInt16LE(0, 60);
  buf.writeUInt16LE(0, 62);
  segments.forEach((segment, i) => {
    const p = phoff + i * phentsize;
    buf.writeUInt32LE(1, p); // PT_LOAD
    buf.writeUInt32LE(5, p + 4);
    buf.writeBigUInt64LE(0n, p + 8);
    buf.writeBigUInt64LE(BigInt(segment.vaddr), p + 16);
    buf.writeBigUInt64LE(0n, p + 24);
    buf.writeBigUInt64LE(0n, p + 32);
    buf.writeBigUInt64LE(BigInt(segment.memsz), p + 40);
    buf.writeBigUInt64LE(0x1000n, p + 48);
  });
  return buf;
}

describe("ELF64 PT_LOAD overlap validation", () => {
  it("stays linear when the file declares tens of thousands of segments", () => {
    const segments = Array.from({ length: 32000 }, (_, i) => ({ vaddr: 0x1000 + i * 0x1000, memsz: 1 }));
    const elf = buildElf64(segments);

    const started = performance.now();
    expect(() => validateElfLayout(elf)).not.toThrow();
    const elapsed = performance.now() - started;

    // Before the sorted-neighbour rewrite this case took ~18s per call.
    expect(elapsed).toBeLessThan(2000);
  }, 120000);

  it("still accepts non-overlapping segments declared in descending order", () => {
    const elf = buildElf64([
      { vaddr: 0x5000, memsz: 0x100 },
      { vaddr: 0x3000, memsz: 0x100 },
      { vaddr: 0x1000, memsz: 0x100 },
    ]);
    expect(() => validateElfLayout(elf)).not.toThrow();
  });

  it("still rejects an overlap whose segments are not adjacent in file order", () => {
    const elf = buildElf64([
      { vaddr: 0x1000, memsz: 0x5000 }, // ends at 0x6000
      { vaddr: 0x8000, memsz: 0x100 },
      { vaddr: 0x2000, memsz: 0x100 }, // inside the first range, declared third
    ]);
    expect(() => validateElfLayout(elf)).toThrow(/overlapping virtual address ranges/);
  });
});