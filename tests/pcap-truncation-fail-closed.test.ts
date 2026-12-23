import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import {
  inspectPcapCapture,
  protectPcapCaptureBuffer,
} from "../src/shields/formats/pcap-capture.js";

const PCAP_MAGIC = 0xa1b2c3d4;
const MAX_RECORDS = 100_000;
const BALANCED_INJECTED = 8;
const BANKRUPT_INJECTED = 96 + 64 + 10;

function globalHeader(linkType = 1, snaplen = 65535): Buffer {
  const h = Buffer.alloc(24, 0);
  h.writeUInt32LE(PCAP_MAGIC, 0);
  h.writeUInt16LE(2, 4);
  h.writeUInt16LE(4, 6);
  h.writeUInt32LE(snaplen, 16);
  h.writeUInt32LE(linkType, 20);
  return h;
}

function globalHeaderBE(linkType = 1, snaplen = 65535): Buffer {
  const h = Buffer.alloc(24, 0);
  h.writeUInt32BE(PCAP_MAGIC, 0);
  h.writeUInt16BE(2, 4);
  h.writeUInt16BE(4, 6);
  h.writeUInt32BE(snaplen, 16);
  h.writeUInt32BE(linkType, 20);
  return h;
}

function record(payload: Buffer): Buffer {
  const h = Buffer.alloc(16, 0);
  h.writeUInt32LE(payload.length, 8);
  h.writeUInt32LE(payload.length, 12);
  return Buffer.concat([h, payload]);
}

function recordBE(payload: Buffer): Buffer {
  const h = Buffer.alloc(16, 0);
  h.writeUInt32BE(payload.length, 8);
  h.writeUInt32BE(payload.length, 12);
  return Buffer.concat([h, payload]);
}

function captureWithRecords(count: number, header = globalHeader()): Buffer {
  const chunk = record(Buffer.from("12345678", "latin1"));
  const batch = Buffer.concat(Array.from({ length: 1000 }, () => chunk));
  const parts: Buffer[] = [header];
  let left = count;
  while (left >= 1000) {
    parts.push(batch);
    left -= 1000;
  }
  if (left > 0) parts.push(batch.subarray(0, left * chunk.length));
  return Buffer.concat(parts);
}

const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("protect refuses a libpcap capture whose record table is incomplete", () => {
  it("rejects a record that declares more bytes than the file holds", () => {
    const truncated = Buffer.concat([
      globalHeader(),
      Buffer.alloc(16, 0), // record header claiming 0x0 bytes...
    ]);
    truncated.writeUInt32LE(4000, 24 + 8); // ...then a 4000-byte incl_len with nothing behind it
    truncated.writeUInt32LE(4000, 24 + 12);

    expect(() => protectPcapCaptureBuffer(truncated)).toThrow(/libpcap capture/i);
  });

  it("keeps inspectPcapCapture read-only on the same truncated input", () => {
    const truncated = Buffer.concat([globalHeader(), Buffer.alloc(16, 0)]);
    truncated.writeUInt32LE(4000, 24 + 8);

    const inspection = inspectPcapCapture(truncated);
    expect(inspection.validMagic).toBe(true);
    expect(inspection.exactFraming).toBe(false);
  });

  it("rejects trailing bytes that cannot form a record header", () => {
    const withFragment = Buffer.concat([
      globalHeader(),
      record(Buffer.from("12345678", "latin1")),
      Buffer.from([0x01, 0x02, 0x03]),
    ]);
    expect(() => protectPcapCaptureBuffer(withFragment)).toThrow(/libpcap capture/i);
  });

  it("does not claim exact framing when inspection stopped at its packet cap", () => {
    // 100_001 well-formed records: inspection stops at its cap with bytes
    // unread, so the framing cannot be exact even though every record read
    // was well-formed.
    const big = captureWithRecords(MAX_RECORDS + 1);
    const inspection = inspectPcapCapture(big);
    expect(inspection.packetCount).toBeGreaterThan(MAX_RECORDS);
    expect(inspection.exactFraming).toBe(false);
  });

  it("reserves room for injected decoys under the inspection record cap and skips byte-exact", () => {
    const atCap = captureWithRecords(MAX_RECORDS - BALANCED_INJECTED);
    const accepted = protectPcapCaptureBuffer(atCap, { intensity: "balanced", seed: "pcap-cap" });
    expect(accepted.applied).toBe(true);
    expect(accepted.packetsInjected).toBe(BALANCED_INJECTED);
    const acceptedInspection = inspectPcapCapture(accepted.buffer);
    expect(acceptedInspection.packetCount).toBe(MAX_RECORDS);
    expect(acceptedInspection.exactFraming).toBe(true);
    expect(acceptedInspection.blaProtected).toBe(true);

    for (const count of [MAX_RECORDS - BALANCED_INJECTED + 1, MAX_RECORDS, MAX_RECORDS + 1]) {
      const over = captureWithRecords(count);
      const skipped = protectPcapCaptureBuffer(over, { intensity: "balanced", seed: "pcap-cap" });
      expect(skipped.applied).toBe(false);
      expect(skipped.packetsInjected).toBe(0);
      expect(skipped.canaryTokensEmbedded).toBe(0);
      expect(skipped.diagnosticsEmbedded).toBe(0);
      expect(skipped.buffer.equals(over)).toBe(true);
      expect(skipped.skipReason).toMatch(/record.*cap/i);
    }

    const bankruptAtCap = captureWithRecords(MAX_RECORDS - BANKRUPT_INJECTED);
    const bankruptAccepted = protectPcapCaptureBuffer(bankruptAtCap, {
      intensity: "bankrupt",
      seed: "pcap-cap-bankrupt",
    });
    expect(bankruptAccepted.applied).toBe(true);
    expect(bankruptAccepted.packetsInjected).toBe(BANKRUPT_INJECTED);
    const bankruptInspection = inspectPcapCapture(bankruptAccepted.buffer);
    expect(bankruptInspection.packetCount).toBe(MAX_RECORDS);
    expect(bankruptInspection.exactFraming).toBe(true);
    expect(bankruptInspection.blaProtected).toBe(true);

    const bankruptOver = captureWithRecords(MAX_RECORDS - BANKRUPT_INJECTED + 1);
    const bankruptSkipped = protectPcapCaptureBuffer(bankruptOver, {
      intensity: "bankrupt",
      seed: "pcap-cap-bankrupt",
    });
    expect(bankruptSkipped.applied).toBe(false);
    expect(bankruptSkipped.buffer.equals(bankruptOver)).toBe(true);
    expect(bankruptSkipped.skipReason).toMatch(/record.*cap/i);
  });

  it("does not abort directory protection when one capture exceeds the inspection record cap", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-pcap-dir-"));
    tempDirs.push(dir);
    const srcDir = join(dir, "src");
    const outDir = join(dir, "out");
    mkdirSync(srcDir);
    const bigPcap = captureWithRecords(MAX_RECORDS + 1);
    writeFileSync(join(srcDir, "large.pcap"), bigPcap);
    writeFileSync(join(srcDir, "app.js"), "module.exports = () => 42;\n", "utf8");

    const res = protectTarget({
      inputPath: srcDir,
      outputPath: outDir,
      intensity: "balanced",
      seed: "pcap-dir-cap",
    });
    expect(res.detectedFormat).toBe("directory");
    expect(res.counteredReaVectors).not.toContain("pcap-capture-inspection");
    expect(res.counteredReaVectors.length).toBeGreaterThan(0);
  });

  it("refuses a snaplen too small to retain the decoy marker instead of claiming applied", () => {
    for (const snaplen of [64, 96, 160]) {
      const input = globalHeader(1, snaplen);
      const result = protectPcapCaptureBuffer(input, {
        intensity: "balanced",
        seed: "pcap-snaplen",
      });
      expect(result.applied).toBe(false);
      expect(result.packetsInjected).toBe(0);
      expect(result.buffer.equals(input)).toBe(true);
      expect(result.skipReason).toMatch(/snaplen/i);
    }

    const usable = globalHeader(1, 200);
    const result = protectPcapCaptureBuffer(usable, {
      intensity: "balanced",
      seed: "pcap-snaplen",
    });
    expect(result.applied).toBe(true);
    const inspected = inspectPcapCapture(result.buffer);
    expect(inspected.decoyPacketCount).toBeGreaterThanOrEqual(8);
    expect(inspected.blaProtected).toBe(true);
  });

  it("preserves big-endian framing for protection, snaplen skips, and corrupt-record refusal", () => {
    const input = Buffer.concat([
      globalHeaderBE(),
      recordBE(Buffer.from("12345678", "latin1")),
    ]);
    const result = protectPcapCaptureBuffer(input, { intensity: "balanced", seed: "pcap-be" });
    expect(result.applied).toBe(true);
    expect(result.buffer.subarray(0, input.length).equals(input)).toBe(true);
    const firstAppendedIncl = result.buffer.readUInt32BE(input.length + 8);
    expect(firstAppendedIncl).toBeGreaterThan(0);
    expect(firstAppendedIncl).toBeLessThan(65535);
    const inspected = inspectPcapCapture(result.buffer);
    expect(inspected.validMagic).toBe(true);
    expect(inspected.exactFraming).toBe(true);
    expect(inspected.packetCount).toBe(1 + BALANCED_INJECTED);
    expect(inspected.blaProtected).toBe(true);

    const beSmallSnaplen = globalHeaderBE(1, 96);
    const beSkipped = protectPcapCaptureBuffer(beSmallSnaplen, { seed: "pcap-be" });
    expect(beSkipped.applied).toBe(false);
    expect(beSkipped.buffer.equals(beSmallSnaplen)).toBe(true);

    const beTruncated = Buffer.concat([globalHeaderBE(), Buffer.alloc(16, 0)]);
    beTruncated.writeUInt32BE(4000, 24 + 8);
    expect(() => protectPcapCaptureBuffer(beTruncated)).toThrow(/libpcap capture/i);
  });

  it("still protects a well-formed capture", () => {
    const wellFormed = Buffer.concat([
      globalHeader(),
      record(Buffer.from("12345678", "latin1")),
      record(Buffer.from("abcdefgh", "latin1")),
    ]);
    const result = protectPcapCaptureBuffer(wellFormed, { intensity: "balanced", seed: "pcap-ok" });
    expect(result.buffer.length).toBeGreaterThan(wellFormed.length);
    expect(inspectPcapCapture(result.buffer).validMagic).toBe(true);
  });
});
