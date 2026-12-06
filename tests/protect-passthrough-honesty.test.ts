import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";

/**
 * The pcap shield recognises a capture whose link type is not Ethernet and
 * passes it through byte-exact, because the record framing it would rewrite is
 * Ethernet-specific. `protect` must then say so (`protectionSkipped`) instead of
 * reporting a patched section and a countered REA vector for an artifact it did
 * not touch — the contract the apple-plist branch and the native `passthrough`
 * gate already follow.
 */

const PCAP_MAGIC = 0xa1b2c3d4;

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function pcapHeader(linkType: number): Buffer {
  const header = Buffer.alloc(24, 0);
  header.writeUInt32LE(PCAP_MAGIC, 0);
  header.writeUInt16LE(2, 4);
  header.writeUInt16LE(4, 6);
  header.writeUInt32LE(65535, 16);
  header.writeUInt32LE(linkType, 20);
  return header;
}

function pcapRecord(payload: Buffer): Buffer {
  const header = Buffer.alloc(16, 0);
  header.writeUInt32LE(payload.length, 8);
  header.writeUInt32LE(payload.length, 12);
  return Buffer.concat([header, payload]);
}

describe("protect reports a passed-through capture as a skip, not as protection", () => {
  it("claims no patched section and no countered vector for a non-Ethernet capture", () => {
    const dir = tempDir("bla-pcap-passthrough-");
    const input = join(dir, "capture.pcap");
    const output = join(dir, "capture.hardened.pcap");
    writeFileSync(
      input,
      Buffer.concat([
        pcapHeader(113), // LINKTYPE_LINUX_SLL, what `tcpdump -i any` writes
        pcapRecord(Buffer.from("12345678", "latin1")),
      ]),
    );

    const res = protectTarget({
      inputPath: input,
      outputPath: output,
      intensity: "balanced",
      seed: "pcap-passthrough",
    });

    expect(res.detectedFormat).toBe("pcap-capture");
    expect(res.originalSha256).toBe(res.protectedSha256);
    expect(res.protectionSkipped).toMatch(/link type 113/);
    expect(res.metrics.binarySectionsPatched).toBe(0);
    expect(res.metrics.decoyFunctionsInjected).toBe(0);
    expect(res.counteredReaVectors).not.toContain("pcap-capture-inspection");
  });

  it("still reports a real Ethernet capture as protected", () => {
    const dir = tempDir("bla-pcap-protected-");
    const input = join(dir, "capture.pcap");
    const output = join(dir, "capture.hardened.pcap");
    writeFileSync(
      input,
      Buffer.concat([
        pcapHeader(1),
        pcapRecord(Buffer.from("12345678", "latin1")),
        pcapRecord(Buffer.from("abcdefgh", "latin1")),
      ]),
    );

    const res = protectTarget({
      inputPath: input,
      outputPath: output,
      intensity: "balanced",
      seed: "pcap-protected",
    });

    expect(res.originalSha256).not.toBe(res.protectedSha256);
    expect(res.protectionSkipped).toBeUndefined();
    expect(res.counteredReaVectors).toContain("pcap-capture-inspection");
  });
});
