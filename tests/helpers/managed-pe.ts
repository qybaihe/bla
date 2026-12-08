/**
 * Minimal, structurally valid PE32 image for detector and shield tests.
 * Layout: DOS header (e_lfanew=0x80), PE signature + COFF at 0x80,
 * PE32 optional header (224 bytes) at 0x98, one `.text` section header at 0x178,
 * `.text` raw data defaults to 0x200 (RVA 0x2000) and can move through
 * `rawDataOffset` for detector boundary tests.
 * When `managed` is true, Data Directory 14 points to an IMAGE_COR20_HEADER at
 * the raw data offset whose metadata RVA points to a `BSJB` root 0x48 bytes later.
 */
export function buildPeFixture(
  options: {
    readonly managed: boolean;
    readonly extraStrings?: Buffer;
    readonly rawDataOffset?: number;
    /** Image `SectionAlignment` (optional header +32). Left 0 → not a power of two → shield skips. */
    readonly sectionAlignment?: number;
    /** Image `FileAlignment` (optional header +36). */
    readonly fileAlignment?: number;
    /** Image `SizeOfHeaders` (optional header +60); the injected-section path needs room for 40 more bytes. */
    readonly sizeOfHeaders?: number;
  } = { managed: true },
): Buffer {
  const rawDataOffset = options.rawDataOffset ?? 0x200;
  const buf = Buffer.alloc(Math.max(0x400, rawDataOffset + 0x200), 0);
  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(0x80, 0x3c);
  buf.write("PE\0\0", 0x80, "ascii");
  buf.writeUInt16LE(0x14c, 0x84); // Machine = I386
  buf.writeUInt16LE(1, 0x86); // NumberOfSections
  buf.writeUInt16LE(0xe0, 0x94); // SizeOfOptionalHeader

  const opt = 0x98;
  buf.writeUInt16LE(0x10b, opt); // PE32 magic
  buf.writeUInt32LE(16, opt + 92); // NumberOfRvaAndSizes
  if (options.sectionAlignment !== undefined) buf.writeUInt32LE(options.sectionAlignment, opt + 32);
  if (options.fileAlignment !== undefined) buf.writeUInt32LE(options.fileAlignment, opt + 36);
  if (options.sizeOfHeaders !== undefined) buf.writeUInt32LE(options.sizeOfHeaders, opt + 60);
  const clrDir = opt + 96 + 14 * 8;
  if (options.managed) {
    buf.writeUInt32LE(0x2000, clrDir);
    buf.writeUInt32LE(0x48, clrDir + 4);
  }

  const sec = opt + 0xe0;
  buf.write(".text\0\0\0", sec, "latin1");
  buf.writeUInt32LE(0x200, sec + 8); // VirtualSize
  buf.writeUInt32LE(0x2000, sec + 12); // VirtualAddress
  buf.writeUInt32LE(0x200, sec + 16); // SizeOfRawData
  buf.writeUInt32LE(rawDataOffset, sec + 20); // PointerToRawData

  if (options.managed) {
    buf.writeUInt32LE(0x48, rawDataOffset); // COR20 cb
    buf.writeUInt16LE(2, rawDataOffset + 0x04);
    buf.writeUInt16LE(5, rawDataOffset + 0x06);
    buf.writeUInt32LE(0x2048, rawDataOffset + 0x08); // MetaData RVA
    buf.writeUInt32LE(0x40, rawDataOffset + 0x0c); // MetaData size
    buf.writeUInt32LE(0x01, rawDataOffset + 0x10); // COMIMAGE_FLAGS_ILONLY
    buf.write("BSJB", rawDataOffset + 0x48, "ascii");
  } else {
    buf.write("BSJB", rawDataOffset + 0x20, "ascii");
  }
  if (options.extraStrings) {
    options.extraStrings.copy(buf, rawDataOffset + 0x80);
  }
  return buf;
}
