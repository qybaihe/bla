import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";
import {
  ELF_DECOY_SECTION_NAMES,
  ELF_X86_DECOY_SECTION_NAMES,
  NATIVE_DECOY_SECTION_NAME_BYTES,
  PE_DECOY_SECTION_NAMES,
  detectNativePacker,
  elfDecoySectionNamePool,
  inspectNativeBinary,
  isValidItaniumRttiSymbol,
  parsePeLayout,
  protectNativeBinary,
  resolveElf64SectionNames,
  validateElf64Layout,
  validateElfLayout,
  validatePeLayoutAfterProtection,
} from "../src/shields/formats/native.js";

const SEED_COUNT = 64;
const seeds = Array.from({ length: SEED_COUNT }, (_, i) => `wave4c-poly-seed-${i}`);

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-native-poly-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/** ELF64 `ET_DYN` shared library (`PT_PHDR`, `PT_LOAD` RX, `PT_LOAD` RW+BSS, `PT_DYNAMIC`). */
function buildElf64SharedObject(
  machine: 0x3e | 0xb7 = 0x3e,
  options: {
    readonly strippedSectionTable?: boolean;
    readonly extraSectionName?: string;
    readonly plantedRodata?: Buffer;
  } = {},
): Buffer {
  const roSize = 160 + (options.plantedRodata?.length ?? 0);
  const extraName = options.extraSectionName ?? "";
  const extraSecOff = 352 + roSize;
  const rxEnd = extraSecOff + (extraName.length > 0 ? 16 : 0);
  const rwOff = rxEnd;
  const rwEnd = rwOff + 128;
  const baseShstr = "\0.text\0.rodata\0.dynamic\0.bss\0.shstrtab\0";
  const extraNameOff = baseShstr.length;
  const shstr = extraName.length > 0 ? `${baseShstr}${extraName}\0` : baseShstr;
  const shstrOff = rwEnd;
  const shstrSize = Math.max(80, shstr.length + 16);
  const shoff = shstrOff + shstrSize;
  const shnum = extraName.length > 0 ? 7 : 6;
  const stripped = options.strippedSectionTable === true;
  const totalBytes = stripped ? rwEnd : shoff + shnum * 64;
  const buf = Buffer.alloc(totalBytes, 0);

  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
  buf.writeUInt16LE(3, 16); // ET_DYN
  buf.writeUInt16LE(machine, 18);
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(0x180n, 24);
  buf.writeBigUInt64LE(64n, 32); // e_phoff
  buf.writeBigUInt64LE(stripped ? 0n : BigInt(shoff), 40); // e_shoff
  buf.writeUInt16LE(64, 52);
  buf.writeUInt16LE(56, 54);
  buf.writeUInt16LE(4, 56); // e_phnum
  buf.writeUInt16LE(64, 58);
  buf.writeUInt16LE(stripped ? 0 : shnum, 60);
  buf.writeUInt16LE(stripped ? 0 : 5, 62);

  const pageAlign = machine === 0xb7 ? 0x10000n : 0x1000n;

  // PH 0: PT_PHDR
  buf.writeUInt32LE(6, 64);
  buf.writeUInt32LE(4, 68);
  buf.writeBigUInt64LE(64n, 72);
  buf.writeBigUInt64LE(64n, 80);
  buf.writeBigUInt64LE(64n, 88);
  buf.writeBigUInt64LE(224n, 96);
  buf.writeBigUInt64LE(224n, 104);
  buf.writeBigUInt64LE(8n, 112);

  // PH 1: PT_LOAD RX covering [0, rxEnd)
  const ph1 = 120;
  buf.writeUInt32LE(1, ph1);
  buf.writeUInt32LE(5, ph1 + 4); // PF_R | PF_X
  buf.writeBigUInt64LE(0n, ph1 + 8);
  buf.writeBigUInt64LE(0n, ph1 + 16);
  buf.writeBigUInt64LE(0n, ph1 + 24);
  buf.writeBigUInt64LE(BigInt(rxEnd), ph1 + 32);
  buf.writeBigUInt64LE(BigInt(rxEnd), ph1 + 40);
  buf.writeBigUInt64LE(pageAlign, ph1 + 48);

  // PH 2: PT_LOAD RW
  const rwVaddr = pageAlign + BigInt(rwOff);
  const ph2 = 176;
  buf.writeUInt32LE(1, ph2);
  buf.writeUInt32LE(6, ph2 + 4); // PF_R | PF_W
  buf.writeBigUInt64LE(BigInt(rwOff), ph2 + 8);
  buf.writeBigUInt64LE(rwVaddr, ph2 + 16);
  buf.writeBigUInt64LE(rwVaddr, ph2 + 24);
  buf.writeBigUInt64LE(128n, ph2 + 32);
  buf.writeBigUInt64LE(384n, ph2 + 40);
  buf.writeBigUInt64LE(pageAlign, ph2 + 48);

  // PH 3: PT_DYNAMIC
  const ph3 = 232;
  buf.writeUInt32LE(2, ph3);
  buf.writeUInt32LE(6, ph3 + 4);
  buf.writeBigUInt64LE(BigInt(rwOff), ph3 + 8);
  buf.writeBigUInt64LE(rwVaddr, ph3 + 16);
  buf.writeBigUInt64LE(rwVaddr, ph3 + 24);
  buf.writeBigUInt64LE(64n, ph3 + 32);
  buf.writeBigUInt64LE(64n, ph3 + 40);
  buf.writeBigUInt64LE(8n, ph3 + 48);

  buf[288] = 0xc3; // ret in .text
  buf.write("real_exported_fn\0", 352, "ascii");
  if (options.plantedRodata) {
    options.plantedRodata.copy(buf, 352 + 32);
  }

  if (stripped) return buf;

  buf.write(shstr, shstrOff, "ascii");
  const writeSh = (
    idx: number,
    nameOff: number,
    type: number,
    flags: bigint,
    addr: bigint,
    off: number,
    size: number,
  ) => {
    const p = shoff + idx * 64;
    buf.writeUInt32LE(nameOff, p);
    buf.writeUInt32LE(type, p + 4);
    buf.writeBigUInt64LE(flags, p + 8);
    buf.writeBigUInt64LE(addr, p + 16);
    buf.writeBigUInt64LE(BigInt(off), p + 24);
    buf.writeBigUInt64LE(BigInt(size), p + 32);
    buf.writeBigUInt64LE(16n, p + 48);
  };
  writeSh(1, 1, 1, 6n, 288n, 288, 64); // .text
  writeSh(2, 7, 1, 2n, 352n, 352, roSize); // .rodata
  writeSh(3, 15, 6, 3n, rwVaddr, rwOff, 64); // .dynamic
  writeSh(4, 24, 8, 3n, rwVaddr + 128n, rwEnd, 256); // .bss
  writeSh(5, 29, 3, 0n, 0n, shstrOff, shstrSize); // .shstrtab
  if (extraName.length > 0) {
    // An extra, empty-but-mapped R-X SHT_PROGBITS section carrying an attacker-chosen name.
    writeSh(6, extraNameOff, 1, 6n, BigInt(extraSecOff), extraSecOff, 16);
  }
  return buf;
}

/** ELF32 `ET_DYN` x86 shared library with `PT_LOAD` RX + `PT_DYNAMIC` + section table. */
function buildElf32SharedObject(): Buffer {
  const shstr = Buffer.from("\0.text\0.rodata\0.shstrtab\0", "ascii");
  const codeOffset = 0x200;
  const codeSize = 0x40;
  const roOffset = 0x240;
  const roSize = 0x40;
  const shstrOffset = 0x280;
  const shoff = 0x300;
  const shnum = 4;
  const buf = Buffer.alloc(shoff + shnum * 40, 0);

  buf.set([0x7f, 0x45, 0x4c, 0x46, 1, 1, 1], 0);
  buf.writeUInt16LE(3, 16); // ET_DYN
  buf.writeUInt16LE(3, 18); // EM_386
  buf.writeUInt32LE(1, 20);
  buf.writeUInt32LE(0x1200, 24);
  buf.writeUInt32LE(52, 28); // e_phoff
  buf.writeUInt32LE(shoff, 32);
  buf.writeUInt16LE(52, 40);
  buf.writeUInt16LE(32, 42);
  buf.writeUInt16LE(2, 44);
  buf.writeUInt16LE(40, 46);
  buf.writeUInt16LE(shnum, 48);
  buf.writeUInt16LE(3, 50);

  // PT_LOAD 0 (RX)
  buf.writeUInt32LE(1, 52);
  buf.writeUInt32LE(0, 56);
  buf.writeUInt32LE(0x1000, 60);
  buf.writeUInt32LE(0x1000, 64);
  buf.writeUInt32LE(roOffset + roSize, 68);
  buf.writeUInt32LE(roOffset + roSize, 72);
  buf.writeUInt32LE(5, 76); // PF_R | PF_X
  buf.writeUInt32LE(0x1000, 80);

  // PT_DYNAMIC
  buf.writeUInt32LE(2, 84);
  buf.writeUInt32LE(roOffset, 88);
  buf.writeUInt32LE(0x1240, 92);
  buf.writeUInt32LE(0x1240, 96);
  buf.writeUInt32LE(roSize, 100);
  buf.writeUInt32LE(roSize, 104);
  buf.writeUInt32LE(4, 108);
  buf.writeUInt32LE(4, 112);

  const writeSh32 = (
    idx: number,
    nameOff: number,
    type: number,
    flags: number,
    addr: number,
    off: number,
    size: number,
  ) => {
    const p = shoff + idx * 40;
    buf.writeUInt32LE(nameOff, p);
    buf.writeUInt32LE(type, p + 4);
    buf.writeUInt32LE(flags, p + 8);
    buf.writeUInt32LE(addr, p + 12);
    buf.writeUInt32LE(off, p + 16);
    buf.writeUInt32LE(size, p + 20);
    buf.writeUInt32LE(16, p + 32);
  };
  writeSh32(1, 1, 1, 6, 0x1200, codeOffset, codeSize);
  writeSh32(2, 7, 1, 2, 0x1240, roOffset, roSize);
  writeSh32(3, 15, 3, 0, 0, shstrOffset, shstr.length);

  buf[codeOffset] = 0xc3;
  buf.write("HelloELF32\0", roOffset, "ascii");
  shstr.copy(buf, shstrOffset);
  return buf;
}

/** Windows PE32 (`0x10b`) / PE32+ (`0x20b`) with `.text` + `.rdata` and header slack for one more section. */
function buildPe(opts: {
  readonly pe32Plus: boolean;
  readonly machine: number;
  readonly secondSectionName?: string;
  readonly secondSectionChars?: number;
  readonly plantedRdata?: Buffer;
}): Buffer {
  const peOffset = 0x80;
  const optHeaderSize = opts.pe32Plus ? 0xf0 : 0xe0;
  const sizeOfHeaders = 0x400;
  const fileAlignment = 0x200;
  const sectionAlignment = 0x1000;
  const textRawOffset = 0x400;
  const textRawSize = 0x200;
  const rdataRawOffset = 0x600;
  const plantedLen = opts.plantedRdata?.length ?? 0;
  const rdataRawSize = Math.max(0x200, Math.ceil((16 + plantedLen) / fileAlignment) * fileAlignment);
  const buf = Buffer.alloc(rdataRawOffset + rdataRawSize, 0);

  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(peOffset, 0x3c);
  buf.write("PE\0\0", peOffset, "ascii");
  const coff = peOffset + 4;
  buf.writeUInt16LE(opts.machine, coff);
  buf.writeUInt16LE(2, coff + 2);
  buf.writeUInt16LE(optHeaderSize, coff + 16);
  buf.writeUInt16LE(opts.pe32Plus ? 0x0022 : 0x0102, coff + 18);

  const opt = coff + 20;
  buf.writeUInt16LE(opts.pe32Plus ? 0x20b : 0x10b, opt);
  buf.writeUInt32LE(textRawSize, opt + 4);
  buf.writeUInt32LE(rdataRawSize, opt + 8);
  buf.writeUInt32LE(0x1000, opt + 16);
  buf.writeUInt32LE(0x1000, opt + 20);
  if (opts.pe32Plus) {
    buf.writeBigUInt64LE(0x140000000n, opt + 24);
  } else {
    buf.writeUInt32LE(0x2000, opt + 24);
    buf.writeUInt32LE(0x00400000, opt + 28);
  }
  buf.writeUInt32LE(sectionAlignment, opt + 32);
  buf.writeUInt32LE(fileAlignment, opt + 36);
  buf.writeUInt32LE(0x3000, opt + 56);
  buf.writeUInt32LE(sizeOfHeaders, opt + 60);

  const sec0 = opt + optHeaderSize;
  buf.write(".text", sec0, "ascii");
  buf.writeUInt32LE(0x100, sec0 + 8);
  buf.writeUInt32LE(0x1000, sec0 + 12);
  buf.writeUInt32LE(textRawSize, sec0 + 16);
  buf.writeUInt32LE(textRawOffset, sec0 + 20);
  buf.writeUInt32LE(0x60000020, sec0 + 36);

  const sec1 = sec0 + 40;
  const sec1Name = opts.secondSectionName ?? ".rdata";
  buf.write(sec1Name, sec1, 8, "ascii");
  buf.writeUInt32LE(0x100, sec1 + 8);
  buf.writeUInt32LE(0x2000, sec1 + 12);
  buf.writeUInt32LE(rdataRawSize, sec1 + 16);
  buf.writeUInt32LE(rdataRawOffset, sec1 + 20);
  buf.writeUInt32LE(opts.secondSectionChars ?? 0x40000040, sec1 + 36);

  buf[textRawOffset] = 0xc3;
  buf.write("HelloPE\0", rdataRawOffset, "ascii");
  if (opts.plantedRdata) {
    opts.plantedRdata.copy(buf, rdataRawOffset + 16);
  }
  return buf;
}

function sha256(buf: Buffer): string {
  return createHash("sha256").update(buf).digest("hex");
}

function appendedElf64SectionName(bytes: Buffer): string {
  const layout = validateElf64Layout(bytes);
  const names = resolveElf64SectionNames(bytes, layout);
  const last = layout.sectionHeaders[layout.shnum - 1]!;
  for (const [name, sh] of names) {
    if (sh.index === last.index) return name;
  }
  throw new Error("appended ELF64 section has no resolved name");
}

function appendedElf32SectionName(bytes: Buffer): string {
  const shoff = bytes.readUInt32LE(32);
  const shentsize = bytes.readUInt16LE(46);
  const shnum = bytes.readUInt16LE(48);
  const shstrndx = bytes.readUInt16LE(50);
  const strHdr = shoff + shstrndx * shentsize;
  const strOff = bytes.readUInt32LE(strHdr + 16);
  const strSize = bytes.readUInt32LE(strHdr + 20);
  const strtab = bytes.subarray(strOff, strOff + strSize);
  const lastHdr = shoff + (shnum - 1) * shentsize;
  const nameOff = bytes.readUInt32LE(lastHdr);
  let end = nameOff;
  while (end < strtab.length && strtab[end] !== 0) end++;
  return strtab.subarray(nameOff, end).toString("ascii");
}

function appendedPeSectionName(bytes: Buffer): string {
  const layout = parsePeLayout(bytes);
  if (!layout) throw new Error("PE did not parse");
  return layout.sections[layout.sections.length - 1]!.name;
}

const ITANIUM_RE = /_ZTS\d+[A-Za-z_][A-Za-z0-9_]*/g;
const MSVC_RE = /\.\?AV[A-Za-z_][A-Za-z0-9_]*(?:@[A-Za-z0-9_]+)*@@/g;

// ---------------------------------------------------------------------------
// 1. Candidate pool invariants (length-matched to `.enclave`, packer-safe)
// ---------------------------------------------------------------------------

describe("native decoy section-name pools", () => {
  it("keeps every candidate exactly 8 ASCII bytes, never `.enclave`, and packer-neutral", () => {
    const all = [
      ...ELF_DECOY_SECTION_NAMES,
      ...ELF_X86_DECOY_SECTION_NAMES,
      ...PE_DECOY_SECTION_NAMES,
    ];
    expect(ELF_DECOY_SECTION_NAMES.length).toBeGreaterThanOrEqual(8);
    expect(PE_DECOY_SECTION_NAMES.length).toBeGreaterThanOrEqual(8);
    for (const name of all) {
      expect(Buffer.byteLength(name, "ascii"), name).toBe(NATIVE_DECOY_SECTION_NAME_BYTES);
      expect(name, name).toMatch(/^\.[A-Za-z0-9_$.]+$/);
      expect(name, name).not.toBe(".enclave");
      expect(name.toLowerCase(), name).not.toContain("enclave");
      expect(name.toLowerCase(), name).not.toContain("bla");
    }
    expect(elfDecoySectionNamePool(0x3e)).toBe(ELF_X86_DECOY_SECTION_NAMES);
    expect(elfDecoySectionNamePool(0x03)).toBe(ELF_X86_DECOY_SECTION_NAMES);
    expect(elfDecoySectionNamePool(0xb7)).toBe(ELF_DECOY_SECTION_NAMES);
    expect(elfDecoySectionNamePool(0x28)).toBe(ELF_DECOY_SECTION_NAMES);
  });
});

// ---------------------------------------------------------------------------
// 2. Polymorphism across >= 50 seeds for ELF64 / ELF32 / PE32 / PE32+
// ---------------------------------------------------------------------------

interface FormatSpec {
  readonly label: string;
  readonly ext: string;
  readonly build: () => Buffer;
  readonly sectionName: (bytes: Buffer) => string;
  readonly pool: readonly string[];
  readonly rtti: "itanium" | "msvc";
  readonly expectMapped: (info: ReturnType<typeof inspectNativeBinary>) => boolean;
  readonly validate: (before: Buffer, after: Buffer) => void;
}

const FORMATS: readonly FormatSpec[] = [
  {
    label: "ELF64 x86-64",
    ext: ".so",
    build: () => buildElf64SharedObject(0x3e),
    sectionName: appendedElf64SectionName,
    pool: ELF_X86_DECOY_SECTION_NAMES,
    rtti: "itanium",
    expectMapped: (info) => info.elfMappedSectionInjected === true,
    validate: (_before, after) => {
      validateElf64Layout(after);
    },
  },
  {
    label: "ELF64 AArch64",
    ext: ".so",
    build: () => buildElf64SharedObject(0xb7),
    sectionName: appendedElf64SectionName,
    pool: ELF_DECOY_SECTION_NAMES,
    rtti: "itanium",
    expectMapped: (info) => info.elfMappedSectionInjected === true,
    validate: (_before, after) => {
      validateElf64Layout(after);
    },
  },
  {
    label: "ELF32 x86",
    ext: ".so",
    build: () => buildElf32SharedObject(),
    sectionName: appendedElf32SectionName,
    pool: ELF_X86_DECOY_SECTION_NAMES,
    rtti: "itanium",
    expectMapped: (info) => info.elfMappedSectionInjected === true,
    validate: (_before, after) => {
      expect(validateElfLayout(after).bits).toBe(32);
    },
  },
  {
    label: "PE32 i386",
    ext: ".exe",
    build: () => buildPe({ pe32Plus: false, machine: 0x014c }),
    sectionName: appendedPeSectionName,
    pool: PE_DECOY_SECTION_NAMES,
    rtti: "msvc",
    expectMapped: (info) => info.peMappedSectionInjected === true,
    validate: (before, after) => {
      const layout = parsePeLayout(before);
      expect(layout).toBeDefined();
      validatePeLayoutAfterProtection(layout!, after, true);
    },
  },
  {
    label: "PE32+ x86-64",
    ext: ".exe",
    build: () => buildPe({ pe32Plus: true, machine: 0x8664 }),
    sectionName: appendedPeSectionName,
    pool: PE_DECOY_SECTION_NAMES,
    rtti: "msvc",
    expectMapped: (info) => info.peMappedSectionInjected === true,
    validate: (before, after) => {
      const layout = parsePeLayout(before);
      expect(layout).toBeDefined();
      validatePeLayoutAfterProtection(layout!, after, true);
    },
  },
  {
    label: "PE32+ ARM64",
    ext: ".exe",
    build: () => buildPe({ pe32Plus: true, machine: 0xaa64 }),
    sectionName: appendedPeSectionName,
    pool: PE_DECOY_SECTION_NAMES,
    rtti: "msvc",
    expectMapped: (info) => info.peMappedSectionInjected === true,
    validate: (before, after) => {
      const layout = parsePeLayout(before);
      expect(layout).toBeDefined();
      validatePeLayoutAfterProtection(layout!, after, true);
    },
  },
];

describe(`native section & RTTI polymorphism across ${SEED_COUNT} seeds`, () => {
  for (const spec of FORMATS) {
    it(`${spec.label}: seed-derived 8-byte name + RTTI, no .enclave / EnclaveRing0, reproducible, divergent, recognized structurally`, () => {
      const raw = spec.build();
      const dir = makeTempDir();
      const names = new Set<string>();
      const firstRtti = new Set<string>();
      const digests = new Set<string>();
      const lengths = new Set<number>();

      for (let i = 0; i < seeds.length; i++) {
        const seed = seeds[i]!;
        const res = protectNativeBinary(raw, { intensity: "balanced", seed });
        expect(res.nativeBinaryPreserved, `${spec.label} seed ${seed}`).toBe(false);

        // Same-seed reproducibility: byte-identical output.
        const replay = protectNativeBinary(raw, { intensity: "balanced", seed });
        expect(replay.buffer.equals(res.buffer), `${spec.label} replay ${seed}`).toBe(true);

        // Post-write layout validator passes.
        spec.validate(raw, res.buffer);

        // Seed-derived 8-byte section name from the format's toolchain pool.
        const secName = spec.sectionName(res.buffer);
        expect(spec.pool, `${spec.label} name ${secName}`).toContain(secName);
        expect(Buffer.byteLength(secName, "ascii")).toBe(NATIVE_DECOY_SECTION_NAME_BYTES);
        expect(secName).not.toBe(".enclave");
        names.add(secName);
        digests.add(sha256(res.buffer));
        if (spec.rtti === "msvc") {
          // PE 512-byte FileAlignment absorbs the seed-varying supplement, so
          // PE output length is identical across seeds.
          lengths.add(res.buffer.length);
        } else if (spec.label.startsWith("ELF64")) {
          // The 8-byte name grows `.shstrtab` by exactly 9 bytes (`<name>\0`),
          // the same width as the retired `.enclave\0` — zero size drift from
          // polymorphic naming (the supplement's own deflate length varies).
          const beforeShstr = resolveElf64SectionNames(raw, validateElf64Layout(raw)).get(".shstrtab")!;
          const afterShstr = resolveElf64SectionNames(res.buffer, validateElf64Layout(res.buffer)).get(".shstrtab")!;
          expect(afterShstr.size - beforeShstr.size, `${spec.label} shstrtab growth ${seed}`).toBe(
            NATIVE_DECOY_SECTION_NAME_BYTES + 1,
          );
        } else {
          // ELF32: `.shstrtab` grows by exactly 9 bytes (`<name>\0`).
          const shstrSize = (b: Buffer) => {
            const shoff = b.readUInt32LE(32);
            const shentsize = b.readUInt16LE(46);
            const shstrndx = b.readUInt16LE(50);
            return b.readUInt32LE(shoff + shstrndx * shentsize + 20);
          };
          expect(shstrSize(res.buffer) - shstrSize(raw), `${spec.label} shstrtab growth ${seed}`).toBe(
            NATIVE_DECOY_SECTION_NAME_BYTES + 1,
          );
        }

        const latin1 = res.buffer.toString("latin1");
        // No retired fixed markers anywhere in the emitted binary.
        expect(latin1, `${spec.label} .enclave section`).not.toContain("\0.enclave\0");
        expect(latin1, `${spec.label} EnclaveRing0`).not.toContain("EnclaveRing0");
        expect(latin1, `${spec.label} legacy PDB stem`).not.toContain("enclave-ring0-runtime");

        // RTTI descriptors are present, plausible, and length-consistent.
        if (spec.rtti === "itanium") {
          const syms = latin1.match(ITANIUM_RE) ?? [];
          expect(syms.length).toBeGreaterThanOrEqual(8);
          for (const sym of syms) {
            expect(isValidItaniumRttiSymbol(sym), sym).toBe(true);
          }
          firstRtti.add(syms[0]!);
        } else {
          const descs = latin1.match(MSVC_RE) ?? [];
          expect(descs.length).toBeGreaterThanOrEqual(8);
          firstRtti.add(descs[0]!);
          // PE R-X code flags preserved.
          const layout = parsePeLayout(res.buffer)!;
          expect(layout.sections[layout.sections.length - 1]!.characteristics).toBe(0x60000020);
        }

        // Structural recognition + packer neutrality.
        const info = inspectNativeBinary(res.buffer);
        expect(info.blaProtected, `${spec.label} blaProtected ${seed}`).toBe(true);
        expect(spec.expectMapped(info), `${spec.label} mapped ${seed}`).toBe(true);
        expect(info.nativeMappedSectionInjected).toBe(true);
        expect(detectNativePacker(res.buffer)).toBe("none");

        // End-to-end audit on a slice of seeds keeps runtime bounded.
        if (i < 12) {
          const file = join(dir, `sample-${i}${spec.ext}`);
          writeFileSync(file, res.buffer);
          const audit = auditTarget(file);
          expect(audit.protectionStatus, `${spec.label} audit ${seed}`).toBe("BLA_PROTECTED");
        }
      }

      // Cross-seed divergence: names, RTTI stems, and full output bytes vary.
      expect(names.size, `${spec.label} distinct section names`).toBeGreaterThanOrEqual(5);
      expect(firstRtti.size, `${spec.label} distinct RTTI stems`).toBeGreaterThanOrEqual(50);
      expect(digests.size, `${spec.label} distinct outputs`).toBe(SEED_COUNT);
      if (spec.rtti === "msvc") {
        // Length-matched 8-byte COFF names keep PE output size identical across seeds.
        expect(lengths.size, `${spec.label} output size stability`).toBe(1);
      }
    });
  }

  it("recognizes a stripped (`e_shnum === 0`) hardened ELF64 via its R-X PT_LOAD segment alone", () => {
    const raw = buildElf64SharedObject(0x3e, { strippedSectionTable: true });
    for (const seed of seeds.slice(0, 16)) {
      const res = protectNativeBinary(raw, { intensity: "balanced", seed });
      const layout = validateElf64Layout(res.buffer);
      expect(layout.shnum).toBe(0);
      expect(layout.phnum).toBe(5);
      const info = inspectNativeBinary(res.buffer);
      expect(info.elfMappedSectionInjected).toBe(true);
      expect(info.blaProtected).toBe(true);
    }
  });

  it("never injects a second section when re-run on already-hardened ELF64 / ELF32 / PE output", () => {
    const cases: readonly { readonly label: string; readonly raw: Buffer; readonly count: (b: Buffer) => number }[] = [
      { label: "ELF64", raw: buildElf64SharedObject(0x3e), count: (b) => validateElf64Layout(b).shnum },
      { label: "ELF32", raw: buildElf32SharedObject(), count: (b) => b.readUInt16LE(48) },
      { label: "PE32+", raw: buildPe({ pe32Plus: true, machine: 0x8664 }), count: (b) => parsePeLayout(b)!.numberOfSections },
    ];
    for (const c of cases) {
      const once = protectNativeBinary(c.raw, { intensity: "balanced", seed: "double-harden" });
      const twice = protectNativeBinary(once.buffer, { intensity: "balanced", seed: "double-harden-2" });
      expect(c.count(twice.buffer), c.label).toBe(c.count(once.buffer));
    }
  });

  it("avoids colliding with a candidate section name the input already carries", () => {
    // Input already has `.plt.sec`; the injector must pick a different pool entry
    // and must NOT mistake the ordinary binary for an already-hardened one.
    const raw = buildElf64SharedObject(0x3e, { extraSectionName: ".plt.sec" });
    for (const seed of seeds.slice(0, 24)) {
      const res = protectNativeBinary(raw, { intensity: "balanced", seed });
      expect(res.elfMappedSectionInjected, seed).toBe(true);
      const name = appendedElf64SectionName(res.buffer);
      expect(name).not.toBe(".plt.sec");
      expect(ELF_X86_DECOY_SECTION_NAMES).toContain(name);
    }

    const rawPe = buildPe({ pe32Plus: true, machine: 0x8664, secondSectionName: ".text$mn" });
    for (const seed of seeds.slice(0, 24)) {
      const res = protectNativeBinary(rawPe, { intensity: "balanced", seed });
      const layout = parsePeLayout(res.buffer)!;
      expect(layout.numberOfSections, seed).toBe(3);
      const appended = layout.sections[2]!.name;
      expect(appended).not.toBe(".text$mn");
      expect(PE_DECOY_SECTION_NAMES).toContain(appended);
    }
  });
});

// ---------------------------------------------------------------------------
// 3. Negative anti-spoof (Issue #155 class): names / strings alone never count
// ---------------------------------------------------------------------------

function plantedReaMarkers(): Buffer {
  const rustc = Array.from({ length: 65 }, (_, i) => `/rustc/${i.toString(16).padStart(40, "0")}/`).join("\0");
  const fuse = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX\0".repeat(33);
  const dart = Buffer.from([0xf5, 0xf5, 0xdc, 0xdc]).toString("latin1").repeat(65);
  return Buffer.from(`\0${rustc}\0${fuse}\0.dep-v0\0${dart}`, "latin1");
}

describe("structural native recognition resists name & string spoofing", () => {
  it("does not credit an ELF64 with a candidate-named R-X section and planted Itanium RTTI", () => {
    const planted = Buffer.concat([
      Buffer.from(
        "_ZTS31EnclaveRing0AttestationVerifier\0_ZTS29SessionEpochTransportResolver\0_ZTS27LedgerQuotaBrokerContext\0_ZTS25FrameCacheSealerImpl\0_ZTS23PacketWindowStore\0",
        "ascii",
      ),
      plantedReaMarkers(),
    ]);
    for (const candidate of [".enclave", ".text$mn", ".plt.sec"]) {
      const spoof = buildElf64SharedObject(0x3e, {
        extraSectionName: candidate,
        plantedRodata: planted,
      });
      expect(() => validateElf64Layout(spoof)).not.toThrow();
      const info = inspectNativeBinary(spoof);
      expect(info.elfMappedSectionInjected, candidate).toBe(false);
      expect(info.nativeMappedSectionInjected, candidate).toBe(false);
      expect(info.blaProtected, candidate).toBe(false);

      const file = join(makeTempDir(), `spoof-${candidate.replace(/[^a-z0-9]/gi, "")}.so`);
      writeFileSync(file, spoof);
      expect(auditTarget(file).protectionStatus, candidate).not.toBe("BLA_PROTECTED");
    }
  });

  it("does not credit an ELF32 with planted legacy RTTI inside its R-X PT_LOAD", () => {
    const raw = buildElf32SharedObject();
    const spoof = Buffer.from(raw);
    spoof.write("_ZTS31EnclaveRing0AttestationVerifier\0", 0x240, "ascii");
    const info = inspectNativeBinary(spoof);
    expect(info.elfMappedSectionInjected).toBe(false);
    expect(info.blaProtected).toBe(false);
  });

  it("does not credit a PE32+ with a candidate-named R-X section and planted MSVC RTTI", () => {
    const planted = Buffer.concat([
      Buffer.from(
        ".?AVEnclaveRing0Transport@sgx@security@@\0.?AVSessionEpochTransportResolver@runtime@core@@\0.?AVLedgerQuotaBrokerContext@net@auth@@\0.?AVFrameCacheSealerImpl@crypto@v2@@\0.?AVPacketWindowStore@core@detail@@\0",
        "ascii",
      ),
      plantedReaMarkers(),
    ]);
    for (const candidate of [".enclave", ".text$mn", ".text$zz"]) {
      const spoof = buildPe({
        pe32Plus: true,
        machine: 0x8664,
        secondSectionName: candidate,
        secondSectionChars: 0x60000020,
        plantedRdata: planted,
      });
      const info = inspectNativeBinary(spoof);
      expect(info.peMsvcRttiClassesCount, candidate).toBeGreaterThanOrEqual(4);
      expect(info.peMappedSectionInjected, candidate).toBe(false);
      expect(info.blaProtected, candidate).toBe(false);

      const file = join(makeTempDir(), `spoof-${candidate.replace(/[^a-z0-9]/gi, "")}.exe`);
      writeFileSync(file, spoof);
      expect(auditTarget(file).protectionStatus, candidate).not.toBe("BLA_PROTECTED");
    }
  });

  it("does not credit bare endbr64 / bti c stubs at 64-byte stride without the CALL DAG and composition", () => {
    // 16 x 64-byte slots that start with the real x86-64 prologue and end with
    // `pop rbp; ret`, but with `int3` filler: no CALL DAG, no data xrefs, no RTTI.
    const stubIslands = Buffer.alloc(16 * 64, 0xcc);
    for (let i = 0; i < 16; i++) {
      Buffer.from([0xf3, 0x0f, 0x1e, 0xfa, 0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x30]).copy(stubIslands, i * 64);
      stubIslands[i * 64 + 45] = 0x5d;
      stubIslands[i * 64 + 46] = 0xc3;
    }
    const spoofPe = buildPe({
      pe32Plus: true,
      machine: 0x8664,
      secondSectionName: ".text$mn",
      secondSectionChars: 0x60000020,
      plantedRdata: stubIslands,
    });
    expect(inspectNativeBinary(spoofPe).peMappedSectionInjected).toBe(false);

    const armStubs = Buffer.alloc(16 * 64, 0);
    for (let i = 0; i < 16; i++) {
      armStubs.writeUInt32LE(0xd503245f, i * 64);
      armStubs.writeUInt32LE(0xa9be7bfd, i * 64 + 4);
      armStubs.writeUInt32LE(0x910003fd, i * 64 + 8);
      armStubs.writeUInt32LE(0xd65f03c0, i * 64 + 0x30);
    }
    const spoofArmPe = buildPe({
      pe32Plus: true,
      machine: 0xaa64,
      secondSectionName: ".text$00",
      secondSectionChars: 0x60000020,
      plantedRdata: armStubs,
    });
    expect(inspectNativeBinary(spoofArmPe).peMappedSectionInjected).toBe(false);
  });

  it("reports Node's own real binary as unprotected with no mapped BLA section", () => {
    const info = inspectNativeBinary(readFileSync(process.execPath));
    expect(info.blaProtected).toBe(false);
    expect(info.nativeMappedSectionInjected).toBe(false);
  });
});
