/**
 * Minimal, structurally valid PE32 image for detector and shield tests.
 * Layout: DOS header (e_lfanew=0x80), PE signature + COFF at 0x80,
 * PE32 optional header (224 bytes) at 0x98, one `.text` section header at 0x178,
 * `.text` raw data at 0x200 (RVA 0x2000).
 * When `managed` is true, Data Directory 14 points to an IMAGE_COR20_HEADER at
 * 0x200 whose metadata RVA points to a `BSJB` root at 0x248.
 */
export function buildPeFixture(options: { readonly managed: boolean; readonly extraStrings?: Buffer } = { managed: true }): Buffer {
  const buf = Buffer.alloc(0x400, 0);
  buf.write("MZ", 0, "ascii");
  buf.writeUInt32LE(0x80, 0x3c);
  buf.write("PE\0\0", 0x80, "ascii");
  buf.writeUInt16LE(0x14c, 0x84); // Machine = I386
  buf.writeUInt16LE(1, 0x86); // NumberOfSections
  buf.writeUInt16LE(0xe0, 0x94); // SizeOfOptionalHeader

  const opt = 0x98;
  buf.writeUInt16LE(0x10b, opt); // PE32 magic
  buf.writeUInt32LE(16, opt + 92); // NumberOfRvaAndSizes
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
  buf.writeUInt32LE(0x200, sec + 20); // PointerToRawData

  if (options.managed) {
    buf.writeUInt32LE(0x48, 0x200); // COR20 cb
    buf.writeUInt16LE(2, 0x204);
    buf.writeUInt16LE(5, 0x206);
    buf.writeUInt32LE(0x2048, 0x208); // MetaData RVA
    buf.writeUInt32LE(0x40, 0x20c); // MetaData size
    buf.writeUInt32LE(0x01, 0x210); // COMIMAGE_FLAGS_ILONLY
    buf.write("BSJB", 0x248, "ascii");
  } else {
    buf.write("BSJB", 0x220, "ascii");
  }
  if (options.extraStrings) {
    options.extraStrings.copy(buf, 0x280);
  }
  return buf;
}
