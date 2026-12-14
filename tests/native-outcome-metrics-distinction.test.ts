import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import {
  generateBunStandaloneDecoyGraph,
} from "../src/shields/formats/bun-standalone.js";
import { SeededPrng } from "../src/core/prng.js";

/**
 * Three distinct native outcomes collapsed into one metric:
 * - byte-exact passthrough (Bun appended trailer / EOF-append hazard):
 *   the binary is untouched; only a sidecar snapshot is planted.
 * - trailer-only append (e.g. Mach-O, which has no injection branch):
 *   bytes ARE appended, but no section is patched.
 * - mapped section injection (ELF/PE enclave segment).
 * All three reported `binarySectionsPatched: 0` for the first two, and the
 * passthrough branch additionally folded the sidecar's decoy module count
 * into the binary's own `decoyFunctionsInjected` and claimed the
 * `bun-standalone-module-graph` vector as if the binary itself carried it.
 * The report must name the outcome (`nativeOutcome`) and count sidecar
 * decoys as sidecar decoys.
 */

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function tempFile(name: string, bytes: Buffer): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-native-outcome-"));
  dirs.push(dir);
  const path = join(dir, name);
  writeFileSync(path, bytes);
  return path;
}

/**
 * Minimal structurally valid ELF64 ET_DYN shared object (PT_LOAD RX+RW,
 * PT_DYNAMIC, section headers) — the fixture shape the mapped injector
 * accepts, mirroring tests/elf-so-mapped-honesty.test.ts.
 */
function buildRealisticElf64So(): Buffer {
  const buf = Buffer.alloc(1104, 0);
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
  buf.writeUInt16LE(3, 16); // ET_DYN
  buf.writeUInt16LE(0x3e, 18); // EM_X86_64
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(0x180n, 24);
  buf.writeBigUInt64LE(64n, 32); // e_phoff
  buf.writeBigUInt64LE(720n, 40); // e_shoff
  buf.writeUInt16LE(64, 52);
  buf.writeUInt16LE(56, 54);
  buf.writeUInt16LE(4, 56); // e_phnum
  buf.writeUInt16LE(64, 58);
  buf.writeUInt16LE(6, 60); // e_shnum
  buf.writeUInt16LE(5, 62); // e_shstrndx
  const ph = (off: number, type: number, flags: number, pOff: bigint, va: bigint, fsz: bigint, msz: bigint, align: bigint) => {
    buf.writeUInt32LE(type, off);
    buf.writeUInt32LE(flags, off + 4);
    buf.writeBigUInt64LE(pOff, off + 8);
    buf.writeBigUInt64LE(va, off + 16);
    buf.writeBigUInt64LE(va, off + 24);
    buf.writeBigUInt64LE(fsz, off + 32);
    buf.writeBigUInt64LE(msz, off + 40);
    buf.writeBigUInt64LE(align, off + 48);
  };
  ph(64, 6, 4, 64n, 64n, 224n, 224n, 8n); // PT_PHDR
  ph(120, 1, 5, 0n, 0n, 512n, 512n, 0x1000n); // PT_LOAD RX
  ph(176, 1, 6, 512n, 0x1200n, 128n, 384n, 0x1000n); // PT_LOAD RW + BSS
  ph(232, 2, 6, 512n, 0x1200n, 64n, 64n, 8n); // PT_DYNAMIC
  buf[288] = 0xc3;
  buf.write("\0.text\0.rodata\0.dynamic\0.bss\0.shstrtab\0", 640, "latin1");
  const sh = (off: number, name: number, type: number, flags: bigint, addr: bigint, pOff: bigint, size: bigint, align = 8n) => {
    buf.writeUInt32LE(name, off);
    buf.writeUInt32LE(type, off + 4);
    buf.writeBigUInt64LE(flags, off + 8);
    buf.writeBigUInt64LE(addr, off + 16);
    buf.writeBigUInt64LE(pOff, off + 24);
    buf.writeBigUInt64LE(size, off + 32);
    buf.writeBigUInt64LE(align, off + 48);
  };
  sh(784, 1, 1, 6n, 288n, 288n, 64n); // .text
  sh(848, 7, 1, 2n, 352n, 352n, 160n); // .rodata
  sh(912, 15, 6, 3n, 0x1200n, 512n, 64n); // .dynamic
  sh(976, 24, 8, 3n, 0x1280n, 640n, 256n); // .bss (NOBITS)
  sh(1040, 29, 3, 0n, 0n, 640n, 80n); // .shstrtab
  return buf;
}

function buildUnsignedMachO64(): Buffer {
  const buf = Buffer.alloc(256);
  buf.writeUInt32LE(0xfeedfacf, 0); // MH_MAGIC_64 (LE)
  buf.writeUInt32LE(0x0100000c, 4); // CPU_TYPE_ARM64
  buf.writeUInt32LE(2, 12); // MH_EXECUTE
  buf.writeUInt32LE(1, 16); // ncmds
  buf.writeUInt32LE(72, 20); // sizeofcmds (one LC_SEGMENT_64)
  buf.writeUInt32LE(0x19, 32);
  buf.writeUInt32LE(72, 36);
  Buffer.from("__TEXT\0", "ascii").copy(buf, 40);
  return buf;
}

describe("native outcome is distinguishable in ProtectionResult", () => {
  it("byte-exact Bun passthrough: outcome named, decoys counted as sidecar", () => {
    const elf = buildRealisticElf64So();
    const graph = generateBunStandaloneDecoyGraph(new SeededPrng("outcome-bun"), "stealth").buffer;
    const input = tempFile("app", Buffer.concat([elf, graph]));
    const output = `${input}.out`;

    const result = protectTarget({
      inputPath: input,
      outputPath: output,
      intensity: "balanced",
      seed: "outcome-bun-e2e",
    });

    expect(result.nativeOutcome).toBe("byte-exact-passthrough");
    expect(readFileSync(output).equals(readFileSync(input))).toBe(true);
    expect(existsSync(`${output}.bunfs-snapshot`)).toBe(true);
    // The binary itself gained no decoy functions; the snapshot's modules
    // are reported separately, not folded into the binary's count.
    expect(result.metrics.decoyFunctionsInjected).toBe(0);
    expect(result.metrics.sidecarDecoyFunctionsInjected).toBeGreaterThan(0);
    expect(result.counteredReaVectors).not.toContain("bun-standalone-module-graph");
  });

  it("trailer-only Mach-O: outcome named, append visible in metrics", () => {
    const input = tempFile("app-macho", buildUnsignedMachO64());
    const output = `${input}.out`;

    const result = protectTarget({
      inputPath: input,
      outputPath: output,
      intensity: "balanced",
      seed: "outcome-macho",
    });

    expect(result.nativeOutcome).toBe("trailer-only");
    expect(result.metrics.binarySectionsPatched).toBe(0);
    expect(result.metrics.nativeTrailerBytes).toBeGreaterThan(0);
    expect(readFileSync(output).length).toBeGreaterThan(256);
  });

  it("mapped ELF injection: outcome named and sections patched", () => {
    const fixture = buildRealisticElf64So();
    const input = tempFile("app.elf", fixture);
    const output = `${input}.out`;

    const result = protectTarget({
      inputPath: input,
      outputPath: output,
      intensity: "balanced",
      seed: "outcome-elf",
    });

    expect(result.nativeOutcome).toBe("mapped-injection");
    expect(result.metrics.binarySectionsPatched).toBeGreaterThan(0);
  });
});
