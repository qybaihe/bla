import { describe, expect, it } from "vitest";
import {
  protectNativeBinary,
  validateElf64Layout,
  validateElfLayout,
} from "../src/shields/formats/native.js";

/**
 * ELF extended numbering (gABI): when counts/indexes overflow their
 * 16-bit header fields, the real values live in section header 0 —
 * `e_phnum == PN_XNUM (0xffff)` → sh_info, `e_shnum == 0` (with shoff != 0)
 * → sh_size, `e_shstrndx == SHN_XINDEX (0xffff)` → sh_link. The validator
 * read the sentinels literally: a perfectly valid extended-numbered
 * binary was misparsed as a tiny/empty header (validation silently
 * skipped), and the mapped injector could relocate the wrong table or
 * wrap the count when writing `newPhnum` back as a plain u16.
 *
 * Fixtures below encode SMALL true counts through the extended fields —
 * legal per the gABI and exactly the shape that desynced the old code.
 */

const PN_XNUM = 0xffff;
const SHN_XINDEX = 0xffff;

function elf64ExtendedFixture(): Buffer {
  // Header + 2 program headers (PT_LOAD RX, PT_DYNAMIC) + section table:
  // shdr0 (extended counts) + .shstrtab. True counts: phnum=2, shnum=2, shstrndx=1.
  const buf = Buffer.alloc(720, 0);
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
  buf.writeUInt16LE(3, 16); // ET_DYN
  buf.writeUInt16LE(0x3e, 18); // EM_X86_64
  buf.writeUInt32LE(1, 20);
  buf.writeBigUInt64LE(64n, 32); // e_phoff
  buf.writeBigUInt64LE(512n, 40); // e_shoff
  buf.writeUInt16LE(64, 52);
  buf.writeUInt16LE(56, 54);
  buf.writeUInt16LE(PN_XNUM, 56); // e_phnum sentinel → shdr0.sh_info
  buf.writeUInt16LE(64, 58);
  buf.writeUInt16LE(0, 60); // e_shnum == 0 → shdr0.sh_size
  buf.writeUInt16LE(SHN_XINDEX, 62); // e_shstrndx sentinel → shdr0.sh_link

  // PH0: PT_LOAD RX covering [0..512)
  buf.writeUInt32LE(1, 64);
  buf.writeUInt32LE(5, 68);
  buf.writeBigUInt64LE(0n, 88);
  buf.writeBigUInt64LE(512n, 96);
  buf.writeBigUInt64LE(512n, 104);
  buf.writeBigUInt64LE(0x1000n, 112);
  // PH1: PT_DYNAMIC — Elf64Phdr layout: type@+0 flags@+4 offset@+8 vaddr@+16
  // paddr@+24 filesz@+32 memsz@+40 align@+48 (base 120).
  buf.writeUInt32LE(2, 120);
  buf.writeUInt32LE(6, 124);
  buf.writeBigUInt64LE(448n, 120 + 8); // p_offset inside PT_LOAD RX
  buf.writeBigUInt64LE(0x1000n + 448n, 120 + 16); // p_vaddr
  buf.writeBigUInt64LE(0x1000n + 448n, 120 + 24); // p_paddr
  buf.writeBigUInt64LE(64n, 120 + 32); // p_filesz
  buf.writeBigUInt64LE(64n, 120 + 40); // p_memsz
  buf.writeBigUInt64LE(8n, 120 + 48); // p_align

  // shstrtab at [448..512)
  buf.write("\0.shstrtab\0", 448, "latin1");

  // SHDR 0 @512: carries the extended counts.
  buf.writeBigUInt64LE(2n, 512 + 32); // sh_size = true shnum
  buf.writeUInt32LE(1, 512 + 40); // sh_link = true shstrndx
  buf.writeUInt32LE(2, 512 + 44); // sh_info = true phnum
  // SHDR 1 @576: .shstrtab (SHT_STRTAB=3)
  buf.writeUInt32LE(1, 576);
  buf.writeUInt32LE(3, 576 + 4);
  buf.writeBigUInt64LE(448n, 576 + 24);
  buf.writeBigUInt64LE(11n, 576 + 32);
  return buf;
}

function elf32ExtendedFixture(): Buffer {
  // ELF32: header(52) + 1 PT_LOAD + shdr0 (extended) + .shstrtab hdr.
  // True counts: phnum=1, shnum=2, shstrndx=1.
  const buf = Buffer.alloc(512, 0);
  buf.set([0x7f, 0x45, 0x4c, 0x46, 1, 1, 1], 0);
  buf.writeUInt16LE(3, 16);
  buf.writeUInt16LE(3, 18); // EM_386
  buf.writeUInt32LE(1, 20);
  buf.writeUInt32LE(52, 28); // e_phoff
  buf.writeUInt32LE(256, 32); // e_shoff
  buf.writeUInt16LE(52, 40);
  buf.writeUInt16LE(32, 42);
  buf.writeUInt16LE(PN_XNUM, 44);
  buf.writeUInt16LE(40, 46);
  buf.writeUInt16LE(0, 48); // e_shnum == 0 → shdr0.sh_size
  buf.writeUInt16LE(SHN_XINDEX, 50);
  // PH0 PT_LOAD
  buf.writeUInt32LE(1, 52);
  buf.writeUInt32LE(0, 52 + 4); // p_offset
  buf.writeUInt32LE(256, 52 + 16); // p_filesz
  buf.writeUInt32LE(256, 52 + 20); // p_memsz
  // SHDR0 @256 (ELF32: name,type,flags,addr,offset,size,link,info,...)
  buf.writeUInt32LE(2, 256 + 20); // sh_size = true shnum
  buf.writeUInt32LE(1, 256 + 24); // sh_link = true shstrndx
  buf.writeUInt32LE(1, 256 + 28); // sh_info = true phnum
  // SHDR1 @296: .shstrtab
  buf.writeUInt32LE(3, 296 + 4);
  buf.writeUInt32LE(200, 296 + 16);
  buf.writeUInt32LE(11, 296 + 20);
  buf.write("\0.shstrtab\0", 200, "latin1");
  return buf;
}

describe("ELF64 extended numbering resolves from section header 0", () => {
  it("reports the true counts instead of the sentinels", () => {
    const layout = validateElf64Layout(elf64ExtendedFixture());
    expect(layout.phnum).toBe(2);
    expect(layout.shnum).toBe(2);
    expect(layout.shstrndx).toBe(1);
    expect(layout.programHeaders).toHaveLength(2);
    expect(layout.sectionHeaders).toHaveLength(2);
  });

  it("refuses when the extended phnum runs the table past EOF", () => {
    const buf = elf64ExtendedFixture();
    buf.writeUInt32LE(0x7fffffff, 512 + 44); // sh_info: absurd true count
    expect(() => validateElf64Layout(buf)).toThrow(/program header/);
  });

  it("injector refuses (passthrough) instead of wrapping the count", () => {
    const input = elf64ExtendedFixture();
    const res = protectNativeBinary(input, { intensity: "balanced", seed: "elf-ext" });
    // Extended numbering: the mapped injector must decline cleanly and the
    // native shield falls back to its trailer path — never a wrapped u16
    // in e_phnum. (The named `nativeOutcome` field lives on a sibling
    // branch; here the observable contract is no mapped injection and an
    // untouched sentinel.)
    expect(res.elfMappedSectionInjected).toBe(false);
    expect(res.buffer.readUInt16LE(56)).toBe(PN_XNUM);
  });
});

describe("ELF32 extended numbering resolves from section header 0", () => {
  it("validates instead of silently skipping the tables", () => {
    expect(() => validateElfLayout(elf32ExtendedFixture())).not.toThrow();
  });

  it("refuses when the extended shnum runs the section table past EOF", () => {
    const buf = elf32ExtendedFixture();
    buf.writeUInt32LE(0x3fffffff, 256 + 20); // sh_size: absurd true count
    expect(() => validateElfLayout(buf)).toThrow(/section header/);
  });
});
