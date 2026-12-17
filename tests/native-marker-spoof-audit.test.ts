import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";
import { protectNativeBinary } from "../src/shields/formats/native.js";

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function tempFile(name: string, bytes: Buffer): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-native-spoof-"));
  tempDirs.push(dir);
  const path = join(dir, name);
  writeFileSync(path, bytes);
  return path;
}

/** A small ELF64 ET_DYN header with PT_LOAD/PT_DYNAMIC and valid empty tables. */
function buildMinimalElf64(): Buffer {
  const phoff = 64;
  const phentsize = 56;
  const phnum = 2;
  const shoff = 256;
  const shentsize = 64;
  const shnum = 1;
  const bytes = Buffer.alloc(shoff + shentsize);

  bytes.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1], 0);
  bytes.writeUInt16LE(3, 16); // ET_DYN
  bytes.writeUInt16LE(0x3e, 18); // EM_X86_64
  bytes.writeUInt32LE(1, 20); // EV_CURRENT
  bytes.writeBigUInt64LE(BigInt(phoff), 32);
  bytes.writeBigUInt64LE(BigInt(shoff), 40);
  bytes.writeUInt16LE(64, 52); // e_ehsize
  bytes.writeUInt16LE(phentsize, 54);
  bytes.writeUInt16LE(phnum, 56);
  bytes.writeUInt16LE(shentsize, 58);
  bytes.writeUInt16LE(shnum, 60);
  bytes.writeUInt16LE(0, 62); // no section-name table

  // One load segment spanning the file.
  bytes.writeUInt32LE(1, phoff);
  bytes.writeUInt32LE(5, phoff + 4); // PF_R | PF_X
  bytes.writeBigUInt64LE(0n, phoff + 8);
  bytes.writeBigUInt64LE(0x1000n, phoff + 16);
  bytes.writeBigUInt64LE(0x1000n, phoff + 24);
  bytes.writeBigUInt64LE(BigInt(bytes.length), phoff + 32);
  bytes.writeBigUInt64LE(BigInt(bytes.length), phoff + 40);
  bytes.writeBigUInt64LE(0x1000n, phoff + 48);

  // PT_DYNAMIC at the section-table location, empty but structurally bounded.
  const dynamic = phoff + phentsize;
  bytes.writeUInt32LE(2, dynamic);
  bytes.writeUInt32LE(4, dynamic + 4); // PF_R
  bytes.writeBigUInt64LE(BigInt(shoff), dynamic + 8);
  bytes.writeBigUInt64LE(0x1100n, dynamic + 16);
  bytes.writeBigUInt64LE(0x1100n, dynamic + 24);
  bytes.writeBigUInt64LE(16n, dynamic + 32);
  bytes.writeBigUInt64LE(16n, dynamic + 40);
  bytes.writeBigUInt64LE(8n, dynamic + 48);
  return bytes;
}

function plantNativeShieldMarkers(input: Buffer): Buffer {
  const rustc = Array.from({ length: 65 }, (_, i) => {
    const hash = i.toString(16).padStart(40, "0");
    return `/rustc/${hash}/`;
  }).join("\0");
  const fuse = "dL7pKGdnNz796PbbjQWNKmHXBZaB9tsX\0".repeat(33);
  const dartMagic = Buffer.from([0xf5, 0xf5, 0xdc, 0xdc]).toString("latin1").repeat(65);
  return Buffer.concat([
    input,
    Buffer.from(`\0${rustc}\0${fuse}\0.dep-v0\0${dartMagic}`, "latin1"),
  ]);
}

describe("native audit requires structural protection evidence", () => {
  it("does not call an ELF protected from planted REA-limit markers alone", () => {
    const original = buildMinimalElf64();
    const spoof = plantNativeShieldMarkers(original);
    const path = tempFile("spoof.so", spoof);

    const report = auditTarget(path);

    expect(report.protectionStatus).not.toBe("BLA_PROTECTED");
    expect(report.reaSimulation.triggeredResourceLimits).not.toContain("native-rodata-chaff-mirage");
  });

  it("still recognizes a real native shield output", () => {
    const original = buildMinimalElf64();
    const protectedBytes = protectNativeBinary(original, {
      intensity: "balanced",
      seed: "native-marker-spoof-positive-control",
    }).buffer;
    const path = tempFile("protected.so", protectedBytes);

    const report = auditTarget(path);

    expect(report.protectionStatus).toBe("BLA_PROTECTED");
    expect(report.reaSimulation.triggeredResourceLimits).toContain("native-rodata-chaff-mirage");
  });
});
