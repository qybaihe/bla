import { statSync, openSync, readSync, closeSync } from "node:fs";
import { basename, extname } from "node:path";
import type { ArtifactFormat } from "./types.js";

/**
 * TypeScript declaration files (`index.d.ts`, `index.d.mts`, `index.d.cts`,
 * and TS 5 arbitrary-extension declarations such as `styles.d.css.ts`).
 *
 * They are ambient: no statement in them ever executes, so there is nothing to
 * protect, and injecting runtime code turns every line into a TS1036/TS1039
 * error for the package's consumers. Every write path must leave them
 * byte-identical.
 */
export function isTypeScriptDeclarationPath(targetPath: string): boolean {
  const name = basename(targetPath);
  return name.endsWith(".d.mts") || name.endsWith(".d.cts") ||
    (name.endsWith(".ts") && name.includes(".d."));
}

/**
 * Format-aware detector that inspects both magic bytes and file extensions
 * to route targets accurately across all 26 artifact formats.
 */
/**
 * Bytes a format shield or the detector may inspect to recognise a PE image and
 * its optional CLR metadata root.
 */
export const MANAGED_HEADER_SCAN_BYTES = 4096;

const PE_SIGNATURE = 0x00004550; // "PE\0\0"
const CLR_METADATA_ROOT = 0x424a5342; // "BSJB" little-endian
const COR20_HEADER_BYTES = 0x48;

function mapPeRvaToOffset(
  header: Buffer,
  sectionTableOffset: number,
  numberOfSections: number,
  rva: number,
): number {
  for (let i = 0; i < numberOfSections; i++) {
    const sec = sectionTableOffset + i * 40;
    if (sec + 40 > header.length) return -1;
    const virtualSize = header.readUInt32LE(sec + 8);
    const virtualAddress = header.readUInt32LE(sec + 12);
    const rawSize = header.readUInt32LE(sec + 16);
    const rawPtr = header.readUInt32LE(sec + 20);
    if (rva >= virtualAddress && rva - virtualAddress < Math.max(virtualSize, rawSize)) {
      const offset = rawPtr + (rva - virtualAddress);
      return offset < header.length ? offset : -1;
    }
  }
  return -1;
}

/**
 * `true` for a PE32/PE32+ image whose COM Descriptor data directory (index 14)
 * points to an `IMAGE_COR20_HEADER` whose metadata directory points to a `BSJB`
 * root. Native PE images that merely contain the bytes `BSJB` in code or data
 * do not have a CLR header and are not managed assemblies.
 */
export function hasManagedClrMetadata(header: Buffer): boolean {
  if (header.length < 0x40 || header[0] !== 0x4d || header[1] !== 0x5a) return false;
  const peOffset = header.readUInt32LE(0x3c);
  if (peOffset < 0x40 || peOffset + 24 > header.length) return false;
  if (header.readUInt32LE(peOffset) !== PE_SIGNATURE) return false;
  const coff = peOffset + 4;
  const numberOfSections = header.readUInt16LE(coff + 2);
  const sizeOfOptionalHeader = header.readUInt16LE(coff + 16);
  if (numberOfSections < 1 || numberOfSections > 96) return false;
  const opt = peOffset + 24;
  if (sizeOfOptionalHeader < 2 || opt + sizeOfOptionalHeader > header.length) return false;
  const magic = header.readUInt16LE(opt);
  const dataDirsOffset = magic === 0x10b ? 96 : magic === 0x20b ? 112 : -1;
  if (dataDirsOffset < 0 || sizeOfOptionalHeader < dataDirsOffset + 15 * 8) return false;
  if (header.readUInt32LE(opt + dataDirsOffset - 4) <= 14) return false;

  const clrDir = opt + dataDirsOffset + 14 * 8;
  const clrRva = header.readUInt32LE(clrDir);
  if (clrRva === 0 || header.readUInt32LE(clrDir + 4) < COR20_HEADER_BYTES) return false;
  const sectionTable = opt + sizeOfOptionalHeader;
  const cliOffset = mapPeRvaToOffset(header, sectionTable, numberOfSections, clrRva);
  if (cliOffset < 0 || cliOffset + 16 > header.length) return false;
  if (header.readUInt32LE(cliOffset) < COR20_HEADER_BYTES) return false;
  const metadataRva = header.readUInt32LE(cliOffset + 8);
  if (metadataRva === 0 || header.readUInt32LE(cliOffset + 12) < 16) return false;
  const metadataOffset = mapPeRvaToOffset(header, sectionTable, numberOfSections, metadataRva);
  return (
    metadataOffset >= 0 &&
    metadataOffset + 4 <= header.length &&
    header.readUInt32LE(metadataOffset) === CLR_METADATA_ROOT
  );
}

function readFileRange(
  fd: number,
  fileSize: number,
  offset: number,
  length: number,
): Buffer | null {
  if (
    !Number.isSafeInteger(offset) ||
    !Number.isSafeInteger(length) ||
    offset < 0 ||
    length < 0 ||
    offset + length > fileSize
  ) {
    return null;
  }
  const buffer = Buffer.alloc(length);
  let total = 0;
  while (total < length) {
    const read = readSync(fd, buffer, total, length - total, offset + total);
    if (read === 0) return null;
    total += read;
  }
  return buffer;
}

function mapPeRvaToFileOffset(
  sectionTable: Buffer,
  numberOfSections: number,
  rva: number,
  fileSize: number,
): number {
  for (let index = 0; index < numberOfSections; index++) {
    const section = index * 40;
    const virtualSize = sectionTable.readUInt32LE(section + 8);
    const virtualAddress = sectionTable.readUInt32LE(section + 12);
    const rawSize = sectionTable.readUInt32LE(section + 16);
    const rawOffset = sectionTable.readUInt32LE(section + 20);
    if (rva >= virtualAddress && rva - virtualAddress < Math.max(virtualSize, rawSize)) {
      const offset = rawOffset + (rva - virtualAddress);
      return offset >= 0 && offset < fileSize ? offset : -1;
    }
  }
  return -1;
}

function hasManagedClrMetadataInFile(
  fd: number,
  fileSize: number,
  header: Buffer,
): boolean {
  if (header.length < 0x40 || header[0] !== 0x4d || header[1] !== 0x5a) return false;
  const peOffset = header.readUInt32LE(0x3c);
  if (peOffset < 0x40) return false;
  const peHeader = readFileRange(fd, fileSize, peOffset, 24);
  if (peHeader === null || peHeader.readUInt32LE(0) !== PE_SIGNATURE) return false;

  const numberOfSections = peHeader.readUInt16LE(6);
  const sizeOfOptionalHeader = peHeader.readUInt16LE(20);
  if (numberOfSections < 1 || numberOfSections > 96 || sizeOfOptionalHeader < 2) return false;
  const optionalOffset = peOffset + 24;
  const optional = readFileRange(fd, fileSize, optionalOffset, sizeOfOptionalHeader);
  if (optional === null) return false;
  const magic = optional.readUInt16LE(0);
  const dataDirsOffset = magic === 0x10b ? 96 : magic === 0x20b ? 112 : -1;
  if (dataDirsOffset < 0 || sizeOfOptionalHeader < dataDirsOffset + 15 * 8) return false;
  if (optional.readUInt32LE(dataDirsOffset - 4) <= 14) return false;

  const clrDirectory = dataDirsOffset + 14 * 8;
  const clrRva = optional.readUInt32LE(clrDirectory);
  if (clrRva === 0 || optional.readUInt32LE(clrDirectory + 4) < COR20_HEADER_BYTES) return false;
  const sectionTable = readFileRange(
    fd,
    fileSize,
    optionalOffset + sizeOfOptionalHeader,
    numberOfSections * 40,
  );
  if (sectionTable === null) return false;
  const cliOffset = mapPeRvaToFileOffset(sectionTable, numberOfSections, clrRva, fileSize);
  const cli = cliOffset < 0 ? null : readFileRange(fd, fileSize, cliOffset, 16);
  if (cli === null || cli.readUInt32LE(0) < COR20_HEADER_BYTES) return false;

  const metadataRva = cli.readUInt32LE(8);
  if (metadataRva === 0 || cli.readUInt32LE(12) < 16) return false;
  const metadataOffset = mapPeRvaToFileOffset(
    sectionTable,
    numberOfSections,
    metadataRva,
    fileSize,
  );
  const signature = metadataOffset < 0
    ? null
    : readFileRange(fd, fileSize, metadataOffset, 4);
  return signature !== null && signature.readUInt32LE(0) === CLR_METADATA_ROOT;
}

export function detectArtifactFormat(targetPath: string): ArtifactFormat {
  let stats;
  try {
    stats = statSync(targetPath);
  } catch {
    return "unknown";
  }

  if (stats.isDirectory()) {
    return "directory";
  }
  if (!stats.isFile()) return "unknown";

  const ext = extname(targetPath).toLowerCase();

  // Read a small prefix for magic values. Managed PE metadata can live in a
  // later section, so the PE path reads only the referenced headers and
  // signature from the same descriptor instead of buffering the whole file.
  let header = Buffer.alloc(Math.min(MANAGED_HEADER_SCAN_BYTES, stats.size));
  let managedClrMetadata = false;
  if (header.length > 0) {
    // An open/read failure propagates so callers can record the unreadable path
    // (audit `unreadableFiles`, harden `discoveryReadErrors`) instead of
    // silently treating an artifact that exists as an unclassified one.
    const fd = openSync(targetPath, "r");
    try {
      const bytesRead = readSync(fd, header, 0, header.length, 0);
      header = header.subarray(0, bytesRead);
      managedClrMetadata = hasManagedClrMetadataInFile(fd, stats.size, header);
    } finally {
      closeSync(fd);
    }
  }

  // SF-19: a strong format extension wins over conflicting magic. The header
  // above is still read (and PE/CLR probing still happens for extensionless
  // files), but routing follows the declared format for files whose suffix
  // unambiguously names it — a `.plist` carrying SQLite magic is a plist.
  // Extensionless/unknown-suffix files keep the magic-first chain below.
  const strongExtFormat: ArtifactFormat | undefined =
    ext === ".plist" || ext === ".entitlements" || ext === ".mobileprovision"
      ? "apple-plist"
      : ext === ".sqlite" || ext === ".sqlite3"
        ? "sqlite"
        : ext === ".gguf"
          ? "model-gguf"
          : ext === ".dex"
            ? "android-dex"
            : ext === ".safetensors"
              ? "model-safetensors"
              : ext === ".asar"
                ? "electron-asar"
                : ext === ".wasm"
                  ? "wasm"
                  : ext === ".pyc"
                    ? "python-pyc"
                    : ext === ".class"
                      ? "jvm-class"
                      : ext === ".beam"
                        ? "erlang-beam"
                        : ext === ".uf2"
                          ? "firmware-uf2"
                          : ext === ".pcap" || ext === ".pcapng" || ext === ".cap"
                            ? "pcap-capture"
                            : ext === ".apk"
                              ? "android-apk"
                              : undefined;
  if (strongExtFormat !== undefined) return strongExtFormat;

  // 0. Apple Binary PropertyList (`bplist00` / `bplist01`)
  if (
    header.length >= 8 &&
    header.subarray(0, 6).toString("latin1") === "bplist"
  ) {
    return "apple-plist";
  }

  // 1. SQLite 3 database: `SQLite format 3\0`
  if (
    header.length >= 16 &&
    header.subarray(0, 16).toString("latin1") === "SQLite format 3\0"
  ) {
    return "sqlite";
  }

  // 2. GGUF model artifact: `GGUF` (0x47 0x47 0x55 0x46)
  if (
    header.length >= 4 &&
    header[0] === 0x47 &&
    header[1] === 0x47 &&
    header[2] === 0x55 &&
    header[3] === 0x46
  ) {
    return "model-gguf";
  }

  // 3. Android Dalvik Executable (`.dex`): `dex\n` (0x64 0x65 0x78 0x0a)
  if (
    header.length >= 4 &&
    header[0] === 0x64 &&
    header[1] === 0x65 &&
    header[2] === 0x78 &&
    header[3] === 0x0a
  ) {
    return "android-dex";
  }

  // 4. Unity IL2CPP `global-metadata.dat`: magic 0xFAB11BAF (little-endian: AF 1B B1 FA)
  if (header.length >= 4 && header.readUInt32LE(0) === 0xfab11baf) {
    return "il2cpp-metadata";
  }

  // 5. WebAssembly binary: `\0asm` (0x00 0x61 0x73 0x6d)
  if (
    header.length >= 4 &&
    header[0] === 0x00 &&
    header[1] === 0x61 &&
    header[2] === 0x73 &&
    header[3] === 0x6d
  ) {
    return "wasm";
  }

  // 6. ELF binary: `\x7fELF`
  if (
    header.length >= 4 &&
    header[0] === 0x7f &&
    header[1] === 0x45 &&
    header[2] === 0x4c &&
    header[3] === 0x46
  ) {
    return "native-elf";
  }

  // 7. JVM `.class` vs Mach-O binary (thin 32/64 BE/LE or fat universal)
  if (header.length >= 4) {
    const magicBE = header.readUInt32BE(0);
    if (magicBE === 0xcafebabe) {
      if (ext === ".class") return "jvm-class";
      // In Mach-O universal fat binaries, uint32BE(4) is nfat_arch (1..20).
      // In JVM .class files, uint16BE(4) is minor_version and uint16BE(6) is major_version (>= 45).
      if (header.length >= 8) {
        const nfatOrVersion = header.readUInt32BE(4);
        const majorVersion = header.readUInt16BE(6);
        if (nfatOrVersion > 30 && majorVersion >= 45 && majorVersion <= 90) {
          return "jvm-class";
        }
      }
      return "native-macho";
    }
    if (
      magicBE === 0xfeedface ||
      magicBE === 0xcefaedfe ||
      magicBE === 0xfeedfacf ||
      magicBE === 0xcffaedfe ||
      magicBE === 0xbebafeca
    ) {
      return "native-macho";
    }
  }

  // 8. PE binary (`MZ`) or .NET Managed CLR assembly (contains `BSJB` metadata root)
  if (header.length >= 2 && header[0] === 0x4d && header[1] === 0x5a) {
    return managedClrMetadata ? "dotnet-managed" : "native-pe";
  }

  // 9. Electron ASAR archive: Pickles header (uint32LE(0) === 4, uint32LE(12) === jsonLen)
  if (
    ext === ".asar" ||
    (header.length >= 16 &&
      header.readUInt32LE(0) === 4 &&
      header.subarray(16).toString("utf8").trimStart().startsWith('{"files"'))
  ) {
    return "electron-asar";
  }

  // 10. Safetensors model artifact: `.safetensors` or 8-byte uint64 LE header size followed by `{"`
  if (
    ext === ".safetensors" ||
    (header.length >= 10 &&
      header[8] === 0x7b &&
      header[9] === 0x22 &&
      header.readUInt32LE(4) === 0 &&
      header.readUInt32LE(0) > 2 &&
      header.readUInt32LE(0) < 100_000_000)
  ) {
    return "model-safetensors";
  }

  // 11. ZIP / APK archive: `PK\x03\x04`
  if (
    header.length >= 4 &&
    header[0] === 0x50 &&
    header[1] === 0x4b &&
    header[2] === 0x03 &&
    header[3] === 0x04
  ) {
    return ext === ".apk" ? "android-apk" : "archive-zip";
  }

  // 12. CPython `.pyc` bytecode (magic bytes 0x0d 0x0a at offset 2..3)
  if (
    ext === ".pyc" ||
    (header.length >= 16 &&
      header[2] === 0x0d &&
      header[3] === 0x0a &&
      header.readUInt16LE(0) >= 3000 &&
      header.readUInt16LE(0) < 4000 &&
      header.readUInt32LE(4) <= 3)
  ) {
    return "python-pyc";
  }

  // 13. Erlang BEAM IFF: `FOR1....BEAM`
  if (
    header.length >= 12 &&
    header.subarray(0, 4).toString("latin1") === "FOR1" &&
    header.subarray(8, 12).toString("latin1") === "BEAM"
  ) {
    return "erlang-beam";
  }

  // 14. Classic libpcap / pcapng magic
  if (header.length >= 4) {
    const magicLE = header.readUInt32LE(0);
    if (
      magicLE === 0xa1b2c3d4 ||
      magicLE === 0xa1b23c4d ||
      magicLE === 0xd4c3b2a1 ||
      magicLE === 0x4d3cb2a1
    ) {
      return "pcap-capture";
    }
    // pcapng section header block
    if (magicLE === 0x0a0d0d0a) {
      return "pcap-capture";
    }
  }

  // 15. Microsoft UF2 firmware container (three magics on a complete first block)
  if (
    header.length >= 512 &&
    header.readUInt32LE(0) === 0x0a324655 &&
    header.readUInt32LE(4) === 0x9e5d5157 &&
    header.readUInt32LE(508) === 0x0ab16f30
  ) {
    return "firmware-uf2";
  }

  // 16. Extension-based formats

  if ([".js", ".mjs", ".cjs", ".jsx"].includes(ext)) return "javascript";
  if ([".ts", ".mts", ".cts", ".tsx"].includes(ext)) return "typescript";
  if (ext === ".map") return "sourcemap";
  if ([".html", ".htm"].includes(ext)) return "html-bundle";
  if ([".py", ".pyw"].includes(ext)) return "python-source";
  if (ext === ".wasm") return "wasm";
  // Only unambiguous `.sqlite`/`.sqlite3` extensions fall back without magic so
  // corrupt SQLite files still fail closed; generic `.db` files (JSON/hex state,
  // LevelDB, etc.) require the `SQLite format 3\0` magic check at step 5 (#130).
  if ([".sqlite", ".sqlite3"].includes(ext)) return "sqlite";
  if (ext === ".gguf") return "model-gguf";
  if (ext === ".dex") return "android-dex";
  if ([".plist", ".entitlements", ".mobileprovision"].includes(ext)) return "apple-plist";
  if (ext === ".class") return "jvm-class";
  if (ext === ".beam") return "erlang-beam";
  if ([".evm", ".bin-evm", ".solidity-bin"].includes(ext)) return "evm-bytecode";
  if ([".pcap", ".pcapng", ".cap"].includes(ext)) return "pcap-capture";
  if (ext === ".ptx") return "gpu-ptx";
  if (ext === ".uf2") return "firmware-uf2";

  return "unknown";
}
