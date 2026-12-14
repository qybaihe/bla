import { describe, expect, it } from "vitest";
import { deflateRawSync } from "node:zlib";
import {
  protectZipOrApkBuffer,
  readZipEntries,
  UnsupportedArchiveError,
  writeZipArchive,
} from "../src/shields/formats/archive.js";

/**
 * Admission widening, carefully bounded: streaming writers (Go, Python,
 * Java) emit local entries with no sizes/CRC in the local header, the
 * real values only in a data descriptor after the data and in the
 * central directory; Info-ZIP/Java writers set GP bit 11 (UTF-8 names)
 * even for pure-ASCII names. Both are common real-world ZIPs the reader
 * refused outright. Accept exactly those two bits — still rejecting
 * encryption and every other flag — and only when the central directory
 * verifies: descriptor (when present) must match central CRC/sizes,
 * names must stay printable ASCII, and every existing check (CRC,
 * decoded-size caps, offsets, duplicates) still runs.
 */

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (const byte of buf) {
    crc ^= byte;
    for (let k = 0; k < 8; k++) crc = crc & 1 ? 0xedb88320 ^ (crc >>> 1) : crc >>> 1;
  }
  return (crc ^ 0xffffffff) >>> 0;
}

interface StreamingEntry {
  readonly name: string;
  readonly data: Buffer;
  readonly descriptorSignature: boolean;
}

/** Hand-built streaming ZIP: local header sizes zeroed, descriptor after data. */
function streamingZip(entries: readonly StreamingEntry[]): Buffer {
  const localChunks: Buffer[] = [];
  const centralChunks: Buffer[] = [];
  let offset = 0;
  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const compressed = deflateRawSync(entry.data);
    const crc = crc32(entry.data);

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0x0808, 6); // bit 3 (data descriptor) | bit 11 (UTF-8)
    local.writeUInt16LE(8, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(0, 14); // CRC deferred to descriptor
    local.writeUInt32LE(0, 18); // sizes deferred
    local.writeUInt32LE(0, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(local, 30);

    const descriptor = Buffer.alloc(entry.descriptorSignature ? 16 : 12);
    let d = 0;
    if (entry.descriptorSignature) { descriptor.writeUInt32LE(0x08074b50, 0); d = 4; }
    descriptor.writeUInt32LE(crc, d);
    descriptor.writeUInt32LE(compressed.length, d + 4);
    descriptor.writeUInt32LE(entry.data.length, d + 8);

    localChunks.push(local, compressed, descriptor);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0x0808, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compressed.length, 20);
    central.writeUInt32LE(entry.data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);
    centralChunks.push(central);

    offset += local.length + compressed.length + descriptor.length;
  }
  const centralSize = centralChunks.reduce((a, b) => a + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(offset, 16);
  return Buffer.concat([...localChunks, ...centralChunks, eocd]);
}

const PAYLOAD = Buffer.from("streaming payload ".repeat(20));

describe("streaming ZIP admission (UTF-8 flag + data descriptors)", () => {
  it("reads and protects a signed-descriptor streaming archive", () => {
    const input = streamingZip([{ name: "file.txt", data: PAYLOAD, descriptorSignature: true }]);
    const entries = readZipEntries(input);
    expect(entries[0]?.data.equals(PAYLOAD)).toBe(true);
    const result = protectZipOrApkBuffer(input, { intensity: "stealth", seed: "stream-zip" });
    const out = readZipEntries(result.buffer);
    expect(out.find((e) => e.name === "file.txt")?.data.equals(PAYLOAD)).toBe(true);
  });

  it("reads a signature-less (12-byte) descriptor archive", () => {
    const input = streamingZip([{ name: "file.txt", data: PAYLOAD, descriptorSignature: false }]);
    expect(readZipEntries(input)[0]?.data.equals(PAYLOAD)).toBe(true);
  });

  it("still rejects a descriptor that disagrees with the central directory", () => {
    const good = streamingZip([{ name: "file.txt", data: PAYLOAD, descriptorSignature: true }]);
    const tampered = Buffer.from(good);
    // Corrupt the descriptor CRC (it follows the compressed data + signature).
    const nameLen = Buffer.byteLength("file.txt");
    const dataStart = 30 + nameLen;
    const compressedLen = deflateRawSync(PAYLOAD).length;
    tampered.writeUInt32LE(0xdeadbeef, dataStart + compressedLen + 4);
    expect(() => readZipEntries(tampered)).toThrow(UnsupportedArchiveError);
  });

  it("still rejects encryption and unknown flag bits", () => {
    const base = writeZipArchive([{ name: "file.txt", data: Buffer.from("hello world ".repeat(10)) }]);
    const central = base.readUInt32LE(base.length - 6);
    const encrypted = Buffer.from(base);
    encrypted.writeUInt16LE(0x0809, 6); // bit3 + bit11 + bit0 (encryption)
    encrypted.writeUInt16LE(0x0809, central + 8);
    expect(() => readZipEntries(encrypted)).toThrow(UnsupportedArchiveError);
    const unknown = Buffer.from(base);
    unknown.writeUInt16LE(0x0808 | 0x0002, 6); // bit 1 is reserved
    unknown.writeUInt16LE(0x0808 | 0x0002, central + 8);
    expect(() => readZipEntries(unknown)).toThrow(UnsupportedArchiveError);
  });
});
