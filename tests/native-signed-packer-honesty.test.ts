import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { auditTarget } from "../src/engine/auditor.js";
import { defendTarget } from "../src/engine/defender.js";
import { formatHardenProjectReport, hardenProject } from "../src/engine/harden.js";
import { protectTarget } from "../src/engine/protector.js";
import { packAsarBuffer } from "../src/shields/formats/asar.js";
import { generateBunStandaloneDecoyGraph } from "../src/shields/formats/bun-standalone.js";
import {
  computeAsarHeaderSha256,
  inspectElectronAppAsarIntegrity,
  parseElectronAsarIntegrityFromPlist,
} from "../src/shields/formats/electron-asar-integrity.js";
import {
  detectNativePacker,
  detectNativePackerInFile,
  inspectNativeBinary,
  protectNativeBinary,
  type NativePackerSignature,
} from "../src/shields/formats/native.js";

/**
 * Proposal 1 (parts 1, 2, 4): code-signing- and packer-aware native admission
 * with honest skip reporting, plus Electron macOS `.app` `ElectronAsarIntegrity`
 * stale-hash detection.
 *
 * All fixtures are built clean-room from the public PE/ELF/Mach-O container
 * specs, UPX's published PackHeader / `l_info` layouts, Nuitka's published
 * onefile overlay format, and Electron's public ASAR-integrity specification.
 */

const tempDirs: string[] = [];
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

// ---------------------------------------------------------------------------
// Clean-room container fixtures
// ---------------------------------------------------------------------------

function buildPe64(options: {
  readonly sectionNames?: readonly string[];
  readonly authenticode?: boolean;
  readonly overlay?: Buffer;
  readonly fillByte?: number;
} = {}): Buffer {
  const sectionNames = options.sectionNames ?? [".text", ".rdata"];
  const headersSize = 0x400;
  const rawSize = 0x200;
  const body = Buffer.alloc(headersSize + sectionNames.length * rawSize, options.fillByte ?? 0);
  body.write("MZ", 0, "ascii");
  const peOffset = 0x80;
  body.writeUInt32LE(peOffset, 0x3c);
  body.write("PE\0\0", peOffset, "ascii");
  const coff = peOffset + 4;
  body.writeUInt16LE(0x8664, coff); // IMAGE_FILE_MACHINE_AMD64
  body.writeUInt16LE(sectionNames.length, coff + 2);
  const optSize = 0xf0;
  body.writeUInt16LE(optSize, coff + 16);
  body.writeUInt16LE(0x0022, coff + 18);
  const opt = coff + 20;
  body.writeUInt16LE(0x20b, opt); // PE32+
  body.writeUInt32LE(0x1000, opt + 16); // AddressOfEntryPoint
  body.writeUInt32LE(0x1000, opt + 32); // SectionAlignment
  body.writeUInt32LE(0x200, opt + 36); // FileAlignment
  body.writeUInt32LE(0x1000 * (sectionNames.length + 1), opt + 56); // SizeOfImage
  body.writeUInt32LE(headersSize, opt + 60); // SizeOfHeaders
  body.writeUInt32LE(16, opt + 108); // NumberOfRvaAndSizes
  const secTable = opt + optSize;
  sectionNames.forEach((name, i) => {
    const sh = secTable + i * 40;
    body.write(name.slice(0, 8), sh, "latin1");
    body.writeUInt32LE(0x100, sh + 8); // VirtualSize
    body.writeUInt32LE(0x1000 * (i + 1), sh + 12); // VirtualAddress
    body.writeUInt32LE(rawSize, sh + 16); // SizeOfRawData
    body.writeUInt32LE(headersSize + i * rawSize, sh + 20); // PointerToRawData
    body.writeUInt32LE(i === 0 ? 0x60000020 : 0x40000040, sh + 36);
  });
  body[headersSize] = 0xc3; // ret

  const parts: Buffer[] = [body];
  if (options.overlay) parts.push(options.overlay);
  let total = parts.reduce((n, p) => n + p.length, 0);
  if (options.authenticode) {
    // 8-byte align the certificate table like real Authenticode signing.
    const pad = (8 - (total % 8)) % 8;
    if (pad > 0) {
      parts.push(Buffer.alloc(pad));
      total += pad;
    }
    const cert = Buffer.alloc(16, 0x5a);
    cert.writeUInt32LE(16, 0); // dwLength
    cert.writeUInt16LE(0x0200, 4); // wRevision
    cert.writeUInt16LE(0x0002, 6); // wCertificateType = PKCS_SIGNED_DATA
    body.writeUInt32LE(total, opt + 144); // DataDirectory[4].VirtualAddress (file offset)
    body.writeUInt32LE(cert.length, opt + 148); // DataDirectory[4].Size
    parts.push(cert);
  }
  return Buffer.concat(parts);
}

function buildElf64(options: {
  readonly sectionNames?: readonly string[];
  readonly upxLoaderInfo?: { readonly version?: number; readonly format?: number; readonly lsize?: number };
  readonly littleEndian?: boolean;
} = {}): Buffer {
  const le = options.littleEndian !== false;
  const phoff = 64;
  const phentsize = 56;
  const phnum = 1;
  const linfoSize = options.upxLoaderInfo ? 12 : 0;
  const textOff = 0x400;
  const textSize = 0x40;
  const names = options.sectionNames ?? [".text", ".shstrtab"];
  const withShstr = names.includes(".shstrtab");

  let strtab = Buffer.from("\0", "latin1");
  const nameOffsets: number[] = [];
  for (const n of names) {
    nameOffsets.push(strtab.length);
    strtab = Buffer.concat([strtab, Buffer.from(`${n}\0`, "latin1")]);
  }
  const strtabOff = textOff + textSize;
  const shoff = (strtabOff + strtab.length + 7) & ~7;
  const shentsize = 64;
  const shnum = withShstr ? names.length + 1 : 0;
  const total = shnum > 0 ? shoff + shnum * shentsize : textOff + textSize + linfoSize;
  const buf = Buffer.alloc(Math.max(total, textOff + textSize), 0);

  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, le ? 1 : 2, 1], 0);
  const w16 = (v: number, o: number) => (le ? buf.writeUInt16LE(v, o) : buf.writeUInt16BE(v, o));
  const w32 = (v: number, o: number) => (le ? buf.writeUInt32LE(v, o) : buf.writeUInt32BE(v, o));
  const w64 = (v: bigint, o: number) => (le ? buf.writeBigUInt64LE(v, o) : buf.writeBigUInt64BE(v, o));
  w16(2, 16); // ET_EXEC
  w16(0x3e, 18); // EM_X86_64
  w32(1, 20);
  w64(0x400000n + BigInt(textOff), 24); // e_entry
  w64(BigInt(phoff), 32);
  w64(BigInt(shnum > 0 ? shoff : 0), 40);
  w16(64, 52);
  w16(phentsize, 54);
  w16(phnum, 56);
  w16(shentsize, 58);
  w16(shnum, 60);
  w16(shnum > 0 ? names.indexOf(".shstrtab") + 1 : 0, 62);

  // PT_LOAD covering the whole file
  w32(1, phoff); // p_type
  w32(5, phoff + 4); // p_flags R+X
  w64(0n, phoff + 8);
  w64(0x400000n, phoff + 16);
  w64(0x400000n, phoff + 24);
  w64(BigInt(textOff + textSize), phoff + 32);
  w64(BigInt(textOff + textSize), phoff + 40);
  w64(0x1000n, phoff + 48);

  if (options.upxLoaderInfo) {
    const linfo = phoff + phnum * phentsize;
    buf.writeUInt32LE(0, linfo); // l_checksum
    buf.writeUInt32LE(0x21585055, linfo + 4); // l_magic "UPX!"
    buf.writeUInt16LE(options.upxLoaderInfo.lsize ?? 0x120, linfo + 8);
    buf[linfo + 10] = options.upxLoaderInfo.version ?? 13;
    buf[linfo + 11] = options.upxLoaderInfo.format ?? 22; // UPX_F_LINUX_ELF64_AMD64
  }
  buf[textOff] = 0xc3;
  strtab.copy(buf, strtabOff);
  if (shnum > 0) {
    names.forEach((_, i) => {
      const sh = shoff + (i + 1) * shentsize;
      w32(nameOffsets[i]!, sh);
      const isStr = names[i] === ".shstrtab";
      w32(isStr ? 3 : 1, sh + 4); // SHT_STRTAB / SHT_PROGBITS
      w64(isStr ? 0n : 6n, sh + 8);
      w64(isStr ? 0n : 0x400000n + BigInt(textOff), sh + 16);
      w64(BigInt(isStr ? strtabOff : textOff), sh + 24);
      w64(BigInt(isStr ? strtab.length : textSize), sh + 32);
      w64(1n, sh + 48);
    });
  }
  return buf;
}

function buildMachO64(options: {
  readonly codeSignature?: boolean;
  readonly segmentName?: string;
  readonly sectionName?: string;
  readonly trailing?: Buffer;
} = {}): Buffer {
  const nsects = options.sectionName !== undefined ? 1 : 0;
  const segCmdSize = 72 + nsects * 80;
  const csSize = options.codeSignature ? 16 : 0;
  const sizeofcmds = segCmdSize + csSize;
  const ncmds = options.codeSignature ? 2 : 1;
  const headerSize = 32 + sizeofcmds;
  const bodySize = 256;
  const base = Buffer.alloc(headerSize + bodySize, 0);
  base.writeUInt32LE(0xfeedfacf, 0); // MH_MAGIC_64
  base.writeUInt32LE(0x01000007, 4); // CPU_TYPE_X86_64
  base.writeUInt32LE(3, 8);
  base.writeUInt32LE(2, 12); // MH_EXECUTE
  base.writeUInt32LE(ncmds, 16);
  base.writeUInt32LE(sizeofcmds, 20);
  // LC_SEGMENT_64 (0x19)
  base.writeUInt32LE(0x19, 32);
  base.writeUInt32LE(segCmdSize, 36);
  base.write((options.segmentName ?? "__TEXT").slice(0, 16), 40, "latin1");
  base.writeBigUInt64LE(0x100000000n, 56); // vmaddr
  base.writeBigUInt64LE(BigInt(headerSize + bodySize), 64); // vmsize
  base.writeBigUInt64LE(0n, 72); // fileoff
  base.writeBigUInt64LE(BigInt(headerSize + bodySize), 80); // filesize
  base.writeUInt32LE(5, 88); // maxprot
  base.writeUInt32LE(5, 92); // initprot
  base.writeUInt32LE(nsects, 96); // nsects
  if (nsects === 1) {
    const sec = 32 + 72;
    base.write((options.sectionName ?? "__text").slice(0, 16), sec, "latin1");
    base.write((options.segmentName ?? "__TEXT").slice(0, 16), sec + 16, "latin1");
  }
  if (options.codeSignature) {
    const lc = 32 + segCmdSize;
    base.writeUInt32LE(0x1d, lc); // LC_CODE_SIGNATURE
    base.writeUInt32LE(16, lc + 4);
    base.writeUInt32LE(headerSize + bodySize, lc + 8); // dataoff
    base.writeUInt32LE(16, lc + 12); // datasize
    const blob = Buffer.alloc(16, 0);
    blob.writeUInt32BE(0xfade0cc0, 0); // CSMAGIC_EMBEDDED_SIGNATURE
    blob.writeUInt32BE(16, 4);
    return Buffer.concat([base, blob, ...(options.trailing ? [options.trailing] : [])]);
  }
  return options.trailing ? Buffer.concat([base, options.trailing]) : base;
}

function buildFatMachO(slices: readonly Buffer[]): Buffer {
  const nfat = slices.length;
  const header = Buffer.alloc(8 + nfat * 20, 0);
  header.writeUInt32BE(0xcafebabe, 0);
  header.writeUInt32BE(nfat, 4);
  let offset = 0x1000;
  const offsets: number[] = [];
  slices.forEach((s, i) => {
    offsets.push(offset);
    const e = 8 + i * 20;
    header.writeUInt32BE(0x01000007, e);
    header.writeUInt32BE(3, e + 4);
    header.writeUInt32BE(offset, e + 8);
    header.writeUInt32BE(s.length, e + 12);
    header.writeUInt32BE(12, e + 16);
    offset += Math.ceil(s.length / 0x1000) * 0x1000;
  });
  const out = Buffer.alloc(offset, 0);
  header.copy(out, 0);
  slices.forEach((s, i) => s.copy(out, offsets[i]!));
  return out;
}

/** UPX PackHeader with a valid mod-251 header checksum (public UPX format). */
function buildUpxPackHeader(options: {
  readonly version?: number;
  readonly format?: number;
  readonly method?: number;
  readonly level?: number;
  readonly corruptChecksum?: boolean;
} = {}): Buffer {
  const version = options.version ?? 13;
  const format = options.format ?? 22; // UPX_F_LINUX_ELF64_AMD64
  const method = options.method ?? 8; // M_NRV2E_LE32
  const level = options.level ?? 9;
  const size = format === 1 || format === 2 ? 22 : format === 3 || format === 7 ? 27 : 32;
  const p = Buffer.alloc(size, 0);
  p.writeUInt32LE(0x21585055, 0); // "UPX!"
  p[4] = version;
  p[5] = format;
  p[6] = method;
  p[7] = level;
  if (format < 128) {
    p.writeUInt32LE(0x11111111, 8); // u_adler
    p.writeUInt32LE(0x22222222, 12); // c_adler
    p.writeUInt32LE(0x2000, 16); // u_len
    p.writeUInt32LE(0x1000, 20); // c_len
    p.writeUInt32LE(0x4000, 24); // u_file_size
  } else {
    p.writeUInt32BE(0x2000, 8); // u_len
    p.writeUInt32BE(0x1000, 12); // c_len
    p.writeUInt32BE(0x11111111, 16);
    p.writeUInt32BE(0x22222222, 20);
    p.writeUInt32BE(0x4000, 24);
  }
  let sum = 0;
  for (let i = 4; i < size - 1; i++) sum += p[i]!;
  p[size - 1] = options.corruptChecksum ? (sum + 1) % 251 : sum % 251;
  return p;
}

/**
 * Nuitka onefile overlay payload (public Nuitka format): optional debug magic
 * `"KAYKAY!"`, `{ toc_size: u64le, body_size: u64le }`, TOC entries, body,
 * optional 0–7 zero pad bytes, and the 8-byte little-endian payload size.
 */
function buildNuitkaOverlay(options: {
  readonly names?: readonly string[];
  readonly debugMagic?: boolean;
  readonly tempMode?: boolean;
  readonly utf16?: boolean;
  readonly padTo8?: boolean;
  readonly flagsOverride?: number;
  readonly omitLastFlag?: boolean;
  readonly badPad?: boolean;
} = {}): Buffer {
  const names = options.names ?? ["app.bin", "python311.dll", "libcrypto-3.dll"];
  const chunks: Buffer[] = [];
  names.forEach((name, i) => {
    const isLast = i === names.length - 1;
    let flags = options.flagsOverride ?? (i === 0 ? 1 : 0);
    if (isLast && !options.omitLastFlag) flags |= 4;
    const fixed = Buffer.alloc(options.tempMode ? 12 : 16, 0);
    fixed.writeUInt32LE(flags, 0);
    if (options.tempMode) {
      fixed.writeBigUInt64LE(4n, 4);
    } else {
      fixed.writeUInt32LE(0xdeadbeef, 4); // crc32
      fixed.writeBigUInt64LE(4n, 8);
    }
    const encodedName = options.utf16
      ? Buffer.concat([Buffer.from(name, "utf16le"), Buffer.from([0, 0])])
      : Buffer.concat([Buffer.from(name, "utf8"), Buffer.from([0])]);
    chunks.push(fixed, encodedName);
  });
  const toc = Buffer.concat(chunks);
  const body = Buffer.alloc(names.length * 4, 0x41);
  const header = Buffer.alloc(options.debugMagic ? 23 : 16, 0);
  const off = options.debugMagic ? 7 : 0;
  if (options.debugMagic) header.write("KAYKAY!", 0, "ascii");
  header.writeBigUInt64LE(BigInt(toc.length), off);
  header.writeBigUInt64LE(BigInt(body.length), off + 8);
  let payload = Buffer.concat([header, toc, body]);
  if (options.padTo8) {
    const pad = (8 - (payload.length % 8)) % 8;
    if (pad > 0) {
      payload = Buffer.concat([payload, Buffer.alloc(pad, options.badPad ? 0x7f : 0)]);
    }
  }
  const trailer = Buffer.alloc(8, 0);
  trailer.writeBigUInt64LE(BigInt(payload.length), 0);
  return Buffer.concat([payload, trailer]);
}

// ---------------------------------------------------------------------------
// 1. Packer detection — true positives and buffer/file parity
// ---------------------------------------------------------------------------

describe("detectNativePacker — packer & onefile signatures", () => {
  const cases: readonly { readonly name: string; readonly bytes: Buffer; readonly expected: NativePackerSignature }[] = [
    { name: "PE with UPX0/UPX1 sections", bytes: buildPe64({ sectionNames: ["UPX0", "UPX1"] }), expected: "upx" },
    { name: "PE with .vmp0/.vmp1 sections", bytes: buildPe64({ sectionNames: [".text", ".vmp0", ".vmp1"] }), expected: "vmprotect" },
    { name: "PE with .vmp2 section", bytes: buildPe64({ sectionNames: [".text", ".vmp2"] }), expected: "vmprotect" },
    { name: "PE with .themida section", bytes: buildPe64({ sectionNames: [".text", ".themida"] }), expected: "themida-winlicense" },
    { name: "PE with .winlice section", bytes: buildPe64({ sectionNames: [".text", ".winlice"] }), expected: "themida-winlicense" },
    { name: "PE with .enigma1 section", bytes: buildPe64({ sectionNames: [".text", ".enigma1"] }), expected: "enigma" },
    { name: "PE with .mpress2 section", bytes: buildPe64({ sectionNames: [".text", ".mpress2"] }), expected: "mpress" },
    {
      name: "PE with checksum-valid UPX PackHeader at EOF",
      bytes: buildPe64({ overlay: buildUpxPackHeader({ format: 36, method: 14 }) }),
      expected: "upx",
    },
    { name: "ELF64 with UPX l_info after program headers (stripped)", bytes: buildElf64({ upxLoaderInfo: {} }), expected: "upx" },
    { name: "ELF64 (big-endian) with .vmp1 section", bytes: buildElf64({ sectionNames: [".text", ".vmp1", ".shstrtab"], littleEndian: false }), expected: "vmprotect" },
    { name: "Mach-O with UPX_DATA segment", bytes: buildMachO64({ segmentName: "UPX_DATA", sectionName: "upx_data" }), expected: "upx" },
    { name: "Mach-O with checksum-valid UPX PackHeader", bytes: buildMachO64({ trailing: buildUpxPackHeader({ format: 34 }) }), expected: "upx" },
    {
      name: "Fat Mach-O with one UPX-packed slice",
      bytes: buildFatMachO([buildMachO64(), buildMachO64({ segmentName: "UPX_DATA", sectionName: "upx_data" })]),
      expected: "upx",
    },
    {
      name: "Nuitka onefile release overlay (unsigned PE)",
      bytes: buildPe64({ overlay: buildNuitkaOverlay() }),
      expected: "nuitka-onefile",
    },
    {
      name: "Nuitka onefile release overlay (Authenticode-signed PE, cert table after trailer)",
      bytes: buildPe64({ overlay: buildNuitkaOverlay({ padTo8: true }), authenticode: true }),
      expected: "nuitka-onefile",
    },
    {
      name: "Nuitka onefile temp-mode overlay (12-byte entries, UTF-16LE names)",
      bytes: buildPe64({ overlay: buildNuitkaOverlay({ tempMode: true, utf16: true, padTo8: true }) }),
      expected: "nuitka-onefile",
    },
    {
      name: "Nuitka onefile debug overlay (KAYKAY! magic)",
      bytes: buildPe64({ overlay: buildNuitkaOverlay({ debugMagic: true }) }),
      expected: "nuitka-onefile",
    },
  ];

  for (const c of cases) {
    it(`classifies ${c.name} as ${c.expected} (buffer and file-backed agree)`, () => {
      expect(detectNativePacker(c.bytes)).toBe(c.expected);
      const dir = makeTempDir("bla-packer-tp-");
      const ext = c.name.startsWith("PE") || c.name.startsWith("Nuitka") ? ".exe" : c.name.startsWith("ELF") ? ".elf" : ".macho";
      const file = join(dir, `sample${ext}`);
      writeFileSync(file, c.bytes);
      expect(detectNativePackerInFile(file)).toBe(c.expected);
      const res = protectNativeBinary(c.bytes, { intensity: "bankrupt", seed: "packer-tp" });
      expect(res.nativePacker).toBe(c.expected);
      expect(res.nativeBinaryPreserved).toBe(true);
      expect(res.buffer.equals(c.bytes)).toBe(true);
      expect(res.binarySectionsPatched).toBe(0);
    });
  }
});

// ---------------------------------------------------------------------------
// 2. Precision — zero false positives on ordinary binaries
// ---------------------------------------------------------------------------

describe("detectNativePacker — precision (zero false positives)", () => {
  it("returns none for ordinary unsigned/signed ELF, PE, Mach-O, and EOF-archive carriers", () => {
    const bunGraph = generateBunStandaloneDecoyGraph(new SeededPrng("precision-bun"), "stealth").buffer;
    const eocd = Buffer.alloc(22, 0);
    eocd.writeUInt32LE(0x06054b50, 0);
    const negatives: readonly { readonly name: string; readonly bytes: Buffer }[] = [
      { name: "unsigned PE64", bytes: buildPe64() },
      { name: "Authenticode-signed PE64", bytes: buildPe64({ authenticode: true }) },
      { name: "PE64 with look-alike section names (.vmp, UPX3, .enclave)", bytes: buildPe64({ sectionNames: [".text", ".vmp", "UPX3", ".enclave"] }) },
      { name: "PE64 with bare UPX! ASCII (no PackHeader)", bytes: buildPe64({ overlay: Buffer.from("some text UPX! more text padding padding!", "ascii") }) },
      { name: "PE64 with UPX PackHeader whose checksum is off by one", bytes: buildPe64({ overlay: buildUpxPackHeader({ format: 36, corruptChecksum: true }) }) },
      { name: "PE64 with UPX PackHeader with unknown format id", bytes: buildPe64({ overlay: buildUpxPackHeader({ format: 99 }) }) },
      { name: "PyInstaller onefile carrier", bytes: buildPe64({ overlay: Buffer.concat([Buffer.alloc(32), Buffer.from([0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]), Buffer.alloc(24)]) }) },
      { name: "Deno standalone carrier", bytes: buildPe64({ overlay: Buffer.concat([Buffer.from("d3n0l4nd", "ascii"), Buffer.alloc(24)]) }) },
      { name: "ZIP-SFX carrier", bytes: buildPe64({ overlay: eocd }) },
      { name: "Nuitka overlay with illegal entry flag bit", bytes: buildPe64({ overlay: buildNuitkaOverlay({ flagsOverride: 0x80 }) }) },
      { name: "Nuitka overlay missing LAST flag", bytes: buildPe64({ overlay: buildNuitkaOverlay({ omitLastFlag: true }) }) },
      { name: "Nuitka overlay with non-zero alignment pad", bytes: buildPe64({ overlay: buildNuitkaOverlay({ padTo8: true, badPad: true }) }) },
      { name: "unsigned ELF64 LE", bytes: buildElf64() },
      { name: "unsigned ELF64 BE", bytes: buildElf64({ littleEndian: false }) },
      { name: "ELF64 with bogus l_info format id", bytes: buildElf64({ upxLoaderInfo: { format: 200 } }) },
      { name: "unsigned Mach-O 64", bytes: buildMachO64({ sectionName: "__text" }) },
      { name: "signed Mach-O 64", bytes: buildMachO64({ codeSignature: true, sectionName: "__text" }) },
      { name: "fat Mach-O (signed + unsigned)", bytes: buildFatMachO([buildMachO64({ codeSignature: true }), buildMachO64({ sectionName: "__text" })]) },
      { name: "Bun standalone carrier", bytes: Buffer.concat([buildElf64(), bunGraph]) },
    ];
    const dir = makeTempDir("bla-packer-tn-");
    negatives.forEach((n, i) => {
      expect(detectNativePacker(n.bytes), n.name).toBe("none");
      const file = join(dir, `neg-${i}`);
      writeFileSync(file, n.bytes);
      expect(detectNativePackerInFile(file), n.name).toBe("none");
    });
  });

  it("returns none for BLA's own hardened native output (unsigned ELF / PE / Mach-O)", () => {
    for (const raw of [buildElf64(), buildPe64(), buildMachO64({ sectionName: "__text" })]) {
      const hardened = protectNativeBinary(raw, { intensity: "balanced", seed: "precision-hardened" });
      expect(hardened.nativeBinaryPreserved).toBe(false);
      expect(inspectNativeBinary(hardened.buffer).blaProtected).toBe(true);
      expect(detectNativePacker(hardened.buffer)).toBe("none");
    }
  });

  it("returns none for Node's own binary, system binaries, and BLA's dist/ tree", () => {
    const corpus: string[] = [process.execPath];
    for (const dir of ["/bin", "/usr/bin"]) {
      if (!existsSync(dir)) continue;
      let added = 0;
      for (const name of readdirSync(dir)) {
        if (added >= 40) break;
        const p = join(dir, name);
        try {
          if (statSync(p).isFile()) {
            corpus.push(p);
            added++;
          }
        } catch {
          /* skip unreadable */
        }
      }
    }
    const distDir = join(process.cwd(), "dist");
    if (existsSync(distDir)) {
      for (const name of readdirSync(distDir)) {
        const p = join(distDir, name);
        try {
          if (statSync(p).isFile()) corpus.push(p);
        } catch {
          /* skip */
        }
      }
    }
    let checked = 0;
    for (const file of corpus) {
      let bytes: Buffer;
      try {
        bytes = readFileSync(file);
      } catch {
        continue; // e.g. setuid binaries not readable by the test user
      }
      if (bytes.length < 32) continue;
      expect(detectNativePacker(bytes), file).toBe("none");
      expect(detectNativePackerInFile(file), file).toBe("none");
      checked++;
    }
    expect(checked).toBeGreaterThan(0);
  });

  it("returns none for a real clang-compiled Mach-O (signed ad-hoc by the toolchain) when available", () => {
    if (process.platform !== "darwin") return;
    if (spawnSync("clang", ["--version"], { stdio: "pipe" }).status !== 0) return;
    const dir = makeTempDir("bla-packer-clang-");
    const src = join(dir, "hello.c");
    const bin = join(dir, "hello");
    writeFileSync(src, '#include <stdio.h>\nint main(void){ puts("UPX! .vmp0 .themida"); return 0; }\n', "utf8");
    execFileSync("clang", ["-O2", src, "-o", bin], { stdio: "pipe" });
    // Even a binary whose string literals mention packer markers must not trip detection.
    expect(detectNativePacker(readFileSync(bin))).toBe("none");
    expect(detectNativePackerInFile(bin)).toBe("none");
  });
});

// ---------------------------------------------------------------------------
// 3. Honesty — signed / EOF-archive / pre-packed inputs report skipped protection
// ---------------------------------------------------------------------------

describe("native honesty — signed, EOF-archive, and pre-packed inputs", () => {
  const honestyCases: readonly {
    readonly name: string;
    readonly filename: string;
    readonly bytes: Buffer;
    readonly skipPattern: RegExp;
    readonly expectedLimit: string;
  }[] = [
    {
      name: "signed Mach-O (LC_CODE_SIGNATURE)",
      filename: "app-macho",
      bytes: buildMachO64({ codeSignature: true, sectionName: "__text" }),
      skipPattern: /LC_CODE_SIGNATURE.*Harden before codesign/,
      expectedLimit: "eof-carrier-preserved-unprotected",
    },
    {
      name: "Authenticode PE",
      filename: "app.exe",
      bytes: buildPe64({ authenticode: true }),
      skipPattern: /Authenticode.*Harden before signing/,
      expectedLimit: "eof-carrier-preserved-unprotected",
    },
    {
      name: "PyInstaller onefile",
      filename: "pyi.exe",
      bytes: buildPe64({
        overlay: Buffer.concat([Buffer.alloc(32), Buffer.from([0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e]), Buffer.alloc(24)]),
      }),
      skipPattern: /PyInstaller/,
      expectedLimit: "eof-carrier-preserved-unprotected",
    },
    {
      name: "Deno standalone",
      filename: "deno-app",
      bytes: buildMachO64({ trailing: Buffer.concat([Buffer.from("d3n0l4nd", "ascii"), Buffer.alloc(24)]) }),
      skipPattern: /Deno standalone/,
      expectedLimit: "eof-carrier-preserved-unprotected",
    },
    {
      name: "ZIP-SFX",
      filename: "sfx.exe",
      bytes: (() => {
        const eocd = Buffer.alloc(22, 0);
        eocd.writeUInt32LE(0x06054b50, 0);
        return buildPe64({ overlay: eocd });
      })(),
      skipPattern: /Self-extracting ZIP/,
      expectedLimit: "eof-carrier-preserved-unprotected",
    },
    {
      name: "UPX-packed PE",
      filename: "upx.exe",
      bytes: buildPe64({ sectionNames: ["UPX0", "UPX1"] }),
      skipPattern: /pre-packed with UPX.*harden the unpacked build output before packing/,
      expectedLimit: "prepacked-carrier-preserved-unprotected (upx)",
    },
    {
      name: "VMProtect PE (also Authenticode-signed → packer reason wins)",
      filename: "vmp.exe",
      bytes: buildPe64({ sectionNames: [".text", ".vmp0", ".vmp1"], authenticode: true }),
      skipPattern: /pre-packed with VMProtect/,
      expectedLimit: "prepacked-carrier-preserved-unprotected (vmprotect)",
    },
    {
      name: "UPX-packed ELF (l_info)",
      filename: "upx-elf",
      bytes: buildElf64({ upxLoaderInfo: {} }),
      skipPattern: /pre-packed with UPX/,
      expectedLimit: "prepacked-carrier-preserved-unprotected (upx)",
    },
    {
      name: "Nuitka onefile",
      filename: "nuitka.exe",
      bytes: buildPe64({ overlay: buildNuitkaOverlay({ padTo8: true }) }),
      skipPattern: /Nuitka onefile.*harden the Python sources/,
      expectedLimit: "prepacked-carrier-preserved-unprotected (nuitka-onefile)",
    },
  ];

  for (const c of honestyCases) {
    it(`${c.name}: byte-exact output, protectionSkipped set, no bun-standalone vector, not BLA_PROTECTED`, () => {
      const dir = makeTempDir("bla-native-honesty-");
      const input = join(dir, c.filename);
      const output = join(dir, `out-${c.filename}`);
      writeFileSync(input, c.bytes);

      const report = defendTarget({ inputPath: input, outputPath: output, intensity: "balanced", seed: "honesty" });

      expect(readFileSync(output).equals(c.bytes)).toBe(true);
      expect(existsSync(`${output}.bunfs-snapshot`)).toBe(true);
      expect(report.protection.protectionSkipped).toMatch(c.skipPattern);
      expect(report.protection.counteredReaVectors).not.toContain("bun-standalone-module-graph");
      expect(report.protection.metrics.decoyFunctionsInjected).toBe(0);
      expect(report.protection.metrics.chaffPayloadsEmbedded).toBe(0);
      expect(report.protection.metrics.binarySectionsPatched).toBe(0);
      expect(report.protection.afterAudit.protectionStatus).not.toBe("BLA_PROTECTED");
      expect(report.protection.afterAudit.reaSimulation.triggeredResourceLimits).toContain(c.expectedLimit);
      expect(report.protection.afterAudit.exposedItems[0]?.reason).toMatch(/Unprotected: binary preserved byte-exact/);
      expect(report.verification.overallPassed).toBe(false);
      expect(report.overallSuccess).toBe(false);
      expect(report.stages.find((s) => s.stage === "3-exhaustion-and-deception-shield")?.status).toBe("warn");

      // A standalone re-audit of the untouched output + decoy sidecar agrees.
      const audit = auditTarget(output);
      expect(audit.protectionStatus).not.toBe("BLA_PROTECTED");
    });
  }

  it("real codesign'd Mach-O: honest skip + codesign -vvv --strict + execution stay green", () => {
    if (process.platform !== "darwin") return;
    if (spawnSync("clang", ["--version"], { stdio: "pipe" }).status !== 0) return;
    const dir = makeTempDir("bla-native-real-codesign-");
    const src = join(dir, "main.c");
    const bin = join(dir, "app");
    const out = join(dir, "app-hardened");
    writeFileSync(src, "int main(void) { return 0; }\n", "utf8");
    execFileSync("clang", ["-O2", src, "-o", bin], { stdio: "pipe" });
    chmodSync(bin, 0o755);

    const report = defendTarget({ inputPath: bin, outputPath: out, intensity: "bankrupt", seed: "real-codesign" });
    expect(readFileSync(out).equals(readFileSync(bin))).toBe(true);
    expect(report.protection.protectionSkipped).toMatch(/LC_CODE_SIGNATURE/);
    expect(report.protection.counteredReaVectors).not.toContain("bun-standalone-module-graph");
    expect(report.protection.afterAudit.protectionStatus).not.toBe("BLA_PROTECTED");
    expect(report.overallSuccess).toBe(false);
    expect(spawnSync("codesign", ["-vvv", "--strict", out], { stdio: "pipe" }).status).toBe(0);
    expect(spawnSync(out, [], { stdio: "pipe" }).status).toBe(0);
  });

  it("genuine Bun standalone keeps bun-standalone-module-graph and is not marked skipped", () => {
    const dir = makeTempDir("bla-bun-control-");
    const input = join(dir, "bun-app");
    const output = join(dir, "out", "bun-app");
    const graph = generateBunStandaloneDecoyGraph(new SeededPrng("bun-control"), "stealth").buffer;
    writeFileSync(input, Buffer.concat([buildElf64(), graph]));
    const report = defendTarget({ inputPath: input, outputPath: output, intensity: "balanced", seed: "bun-control" });
    expect(report.protection.protectionSkipped).toBeUndefined();
    expect(report.protection.counteredReaVectors).toContain("bun-standalone-module-graph");
    expect(report.protection.afterAudit.protectionStatus).toBe("BLA_PROTECTED");
    expect(report.overallSuccess).toBe(true);
  });

  it("ordinary unsigned native binaries are still hardened in-binary", () => {
    const dir = makeTempDir("bla-unsigned-control-");
    for (const [name, bytes] of [
      ["plain.exe", buildPe64()],
      ["plain-macho", buildMachO64({ sectionName: "__text" })],
    ] as const) {
      const input = join(dir, name);
      const output = join(dir, `out-${name}`);
      writeFileSync(input, bytes);
      const res = protectTarget({ inputPath: input, outputPath: output, intensity: "balanced", seed: "unsigned" });
      expect(res.protectionSkipped).toBeUndefined();
      expect(res.afterAudit.protectionStatus).toBe("BLA_PROTECTED");
      expect(readFileSync(output).length).toBeGreaterThan(bytes.length);
    }
  });

  it("hardenProject surfaces native skips in artifacts[], nextSteps, and the text report", () => {
    const dir = makeTempDir("bla-harden-native-skip-");
    const distDir = join(dir, "dist");
    mkdirSync(distDir, { recursive: true });
    writeFileSync(join(distDir, "signed.exe"), buildPe64({ authenticode: true }));
    writeFileSync(join(distDir, "packed.exe"), buildPe64({ sectionNames: ["UPX0", "UPX1"] }));

    const report = hardenProject({ directory: distDir, intensity: "balanced", seed: "harden-skip" });
    expect(report.overallSuccess).toBe(false);
    const skipped = report.artifacts.filter((a) => a.protectionSkipped !== undefined);
    expect(skipped).toHaveLength(2);
    const steps = (report.nextSteps ?? []).join("\n");
    expect(steps).toMatch(/left byte-exact and are NOT protected/);
    expect(steps).toMatch(/Authenticode/);
    expect(steps).toMatch(/UPX/);
    const text = formatHardenProjectReport(report);
    expect(text).toMatch(/protection skipped \(left byte-exact\)/);
  });
});

// ---------------------------------------------------------------------------
// 4. Electron macOS `.app` ElectronAsarIntegrity
// ---------------------------------------------------------------------------

function buildBplist(objects: readonly Buffer[], rootId: number): Buffer {
  const header = Buffer.from("bplist00", "ascii");
  const body = Buffer.concat(objects);
  const offsetsStart = header.length + body.length;
  const offsetWidth = offsetsStart <= 0xffff ? 2 : 4;
  const offsets = Buffer.alloc(objects.length * offsetWidth);
  let off = header.length;
  objects.forEach((obj, i) => {
    offsets.writeUIntBE(off, i * offsetWidth, offsetWidth);
    off += obj.length;
  });
  const trailer = Buffer.alloc(32, 0);
  trailer[6] = offsetWidth;
  trailer[7] = 1;
  trailer.writeBigUInt64BE(BigInt(objects.length), 8);
  trailer.writeBigUInt64BE(BigInt(rootId), 16);
  trailer.writeBigUInt64BE(BigInt(offsetsStart), 24);
  return Buffer.concat([header, body, offsets, trailer]);
}

function bplistString(s: string): Buffer {
  if (s.length < 15) return Buffer.concat([Buffer.from([0x50 | s.length]), Buffer.from(s, "ascii")]);
  return Buffer.concat([Buffer.from([0x5f, 0x10, s.length]), Buffer.from(s, "ascii")]);
}

function bplistDict(pairs: readonly (readonly [number, number])[]): Buffer {
  const n = pairs.length;
  const head = n < 15 ? Buffer.from([0xd0 | n]) : Buffer.from([0xdf, 0x10, n]);
  return Buffer.concat([head, Buffer.from(pairs.map((p) => p[0])), Buffer.from(pairs.map((p) => p[1]))]);
}

function buildBinaryInfoPlistWithAsarIntegrity(hash: string): Buffer {
  const objects: Buffer[] = [];
  const push = (b: Buffer): number => objects.push(b) - 1;
  const kBundle = push(bplistString("CFBundleName"));
  const vBundle = push(bplistString("Demo"));
  const kIntegrity = push(bplistString("ElectronAsarIntegrity"));
  const kArchive = push(bplistString("Resources/app.asar"));
  const kAlg = push(bplistString("algorithm"));
  const vAlg = push(bplistString("SHA256"));
  const kHash = push(bplistString("hash"));
  const vHash = push(bplistString(hash));
  const payloadDict = push(bplistDict([[kAlg, vAlg], [kHash, vHash]]));
  const integrityDict = push(bplistDict([[kArchive, payloadDict]]));
  const root = push(bplistDict([[kBundle, vBundle], [kIntegrity, integrityDict]]));
  return buildBplist(objects, root);
}

function buildXmlInfoPlist(hash?: string): string {
  const integrity =
    hash === undefined
      ? ""
      : `\t<key>ElectronAsarIntegrity</key>\n\t<dict>\n\t\t<key>Resources/app.asar</key>\n\t\t<dict>\n\t\t\t<key>algorithm</key>\n\t\t\t<string>SHA256</string>\n\t\t\t<key>hash</key>\n\t\t\t<string>${hash}</string>\n\t\t</dict>\n\t</dict>\n`;
  return `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>\n\t<key>CFBundleName</key>\n\t<string>Demo</string>\n${integrity}</dict>\n</plist>\n`;
}

function makeElectronApp(options: { readonly plistKind: "xml" | "bplist" | "none" }): {
  readonly appDir: string;
  readonly asarPath: string;
  readonly plistPath: string;
  readonly originalHeaderHash: string;
} {
  const dir = makeTempDir("bla-electron-app-");
  const appDir = join(dir, "Demo.app");
  const resources = join(appDir, "Contents", "Resources");
  mkdirSync(resources, { recursive: true });
  const asar = packAsarBuffer([
    { relativePath: "main.js", content: Buffer.from('const { app } = require("electron");\napp.whenReady().then(() => console.log("ok"));\n', "utf8") },
    { relativePath: "package.json", content: Buffer.from('{"name":"demo","main":"main.js"}\n', "utf8") },
  ]);
  const originalHeaderHash = computeAsarHeaderSha256(asar)!;
  expect(originalHeaderHash).toMatch(/^[0-9a-f]{64}$/);
  const asarPath = join(resources, "app.asar");
  writeFileSync(asarPath, asar);
  const plistPath = join(appDir, "Contents", "Info.plist");
  if (options.plistKind === "xml") writeFileSync(plistPath, buildXmlInfoPlist(originalHeaderHash), "utf8");
  else if (options.plistKind === "bplist") writeFileSync(plistPath, buildBinaryInfoPlistWithAsarIntegrity(originalHeaderHash));
  else writeFileSync(plistPath, buildXmlInfoPlist(), "utf8");
  return { appDir, asarPath, plistPath, originalHeaderHash };
}

describe("Electron macOS .app ElectronAsarIntegrity", () => {
  it("parses ElectronAsarIntegrity from both XML and binary Info.plist", () => {
    const hash = createHash("sha256").update("header").digest("hex");
    expect(parseElectronAsarIntegrityFromPlist(Buffer.from(buildXmlInfoPlist(hash), "utf8"))?.get("Resources/app.asar")).toEqual({
      algorithm: "SHA256",
      hash,
    });
    expect(parseElectronAsarIntegrityFromPlist(buildBinaryInfoPlistWithAsarIntegrity(hash))?.get("Resources/app.asar")).toEqual({
      algorithm: "SHA256",
      hash,
    });
    expect(parseElectronAsarIntegrityFromPlist(Buffer.from(buildXmlInfoPlist(), "utf8"))).toBeUndefined();
  });

  for (const plistKind of ["xml", "bplist"] as const) {
    it(`(${plistKind}) warns with the stale ElectronAsarIntegrity hash + codesign step when repacking app.asar`, () => {
      const { asarPath, plistPath, originalHeaderHash } = makeElectronApp({ plistKind });
      const outAsar = join(makeTempDir("bla-electron-out-"), "app.asar");
      const res = protectTarget({ inputPath: asarPath, outputPath: outAsar, intensity: "balanced", seed: "asar-integrity" });
      const newHash = computeAsarHeaderSha256(readFileSync(outAsar))!;
      expect(newHash).not.toBe(originalHeaderHash);
      const warnings = res.protectionWarnings ?? [];
      expect(warnings).toHaveLength(1);
      expect(warnings[0]).toContain(plistPath);
      expect(warnings[0]).toContain("ElectronAsarIntegrity");
      expect(warnings[0]).toContain(originalHeaderHash);
      expect(warnings[0]).toContain(newHash);
      expect(warnings[0]).toMatch(/codesign --force --deep --sign/);
      // Info.plist itself was not touched by the ASAR run.
      expect(inspectElectronAppAsarIntegrity(asarPath, readFileSync(outAsar))?.stale).toBe(true);
    });
  }

  it("skips apple-plist hardening of a bundle Info.plist that carries ElectronAsarIntegrity (byte-exact)", () => {
    for (const plistKind of ["xml", "bplist"] as const) {
      const { plistPath } = makeElectronApp({ plistKind });
      const original = readFileSync(plistPath);
      const outPlist = join(makeTempDir("bla-plist-out-"), "Info.plist");
      const res = protectTarget({ inputPath: plistPath, outputPath: outPlist, intensity: "bankrupt", seed: "plist-skip" });
      expect(readFileSync(outPlist).equals(original)).toBe(true);
      expect(res.protectionSkipped).toMatch(/ElectronAsarIntegrity/);
      expect(res.counteredReaVectors).not.toContain("apple-plist-budget");
      expect(res.metrics.decoyFunctionsInjected).toBe(0);
    }
  });

  it("still hardens an .app Info.plist without ElectronAsarIntegrity and emits no ASAR warning", () => {
    const { asarPath, plistPath } = makeElectronApp({ plistKind: "none" });
    const outDir = makeTempDir("bla-electron-nointegrity-");
    const asarRes = protectTarget({ inputPath: asarPath, outputPath: join(outDir, "app.asar"), intensity: "balanced", seed: "noint" });
    expect(asarRes.protectionWarnings).toBeUndefined();
    const plistRes = protectTarget({ inputPath: plistPath, outputPath: join(outDir, "Info.plist"), intensity: "balanced", seed: "noint" });
    expect(plistRes.protectionSkipped).toBeUndefined();
    expect(plistRes.counteredReaVectors).toContain("apple-plist-budget");
  });

  it("does not warn for an .asar outside a .app bundle", () => {
    const { asarPath } = makeElectronApp({ plistKind: "xml" });
    const looseDir = makeTempDir("bla-loose-asar-");
    const looseAsar = join(looseDir, "app.asar");
    writeFileSync(looseAsar, readFileSync(asarPath));
    const res = protectTarget({ inputPath: looseAsar, outputPath: join(looseDir, "out.asar"), intensity: "balanced", seed: "loose" });
    expect(res.protectionWarnings).toBeUndefined();
  });

  it("hardenProject over an .app bundle surfaces the stale-hash warning and the Info.plist skip in nextSteps", () => {
    const { appDir, originalHeaderHash } = makeElectronApp({ plistKind: "xml" });
    const report = hardenProject({ directory: appDir, intensity: "balanced", seed: "app-harden" });
    const asarSummary = report.artifacts.find((a) => a.relativePath.endsWith("app.asar"));
    const plistSummary = report.artifacts.find((a) => a.relativePath.endsWith("Info.plist"));
    expect(asarSummary?.protectionWarnings?.[0]).toContain(originalHeaderHash);
    expect(plistSummary?.protectionSkipped).toMatch(/ElectronAsarIntegrity/);
    const steps = (report.nextSteps ?? []).join("\n");
    expect(steps).toContain("ElectronAsarIntegrity");
    expect(steps).toContain(originalHeaderHash);
    expect(steps).toMatch(/codesign --force --deep --sign/);
    expect(steps).toMatch(/Info\.plist.*left byte-exact|left byte-exact.*Info\.plist/s);
  });
});
