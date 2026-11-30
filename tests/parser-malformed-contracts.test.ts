import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { inspectErlangBeam, protectErlangBeamBuffer } from "../src/shields/formats/erlang-beam.js";
import { inspectPcapCapture, protectPcapCaptureBuffer } from "../src/shields/formats/pcap-capture.js";
import { protectApplePlistBuffer } from "../src/shields/formats/apple-plist.js";
import {
  inspectAndroidDex,
  protectAndroidDexBuffer,
  protectIl2cppMetadataBuffer,
} from "../src/shields/formats/mobile-game.js";
import { protectDotnetManagedBuffer } from "../src/shields/formats/dotnet-managed.js";
import { inspectGpuPtx, protectGpuPtxText } from "../src/shields/formats/gpu-ptx.js";
import { protectEvmBytecodeBuffer } from "../src/shields/formats/evm-bytecode.js";
import { UF2_BLOCK_BYTES, protectUf2FirmwareBuffer } from "../src/shields/formats/firmware-uf2.js";
import { auditTarget } from "../src/engine/auditor.js";
import { verifyTarget } from "../src/engine/verifier.js";

const u32 = (n: number): Buffer => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0);
  return b;
};

const chunk = (name: string, payload: Buffer): Buffer =>
  Buffer.concat([
    Buffer.from(name, "latin1"), u32(payload.length), payload,
    Buffer.alloc((4 - payload.length % 4) % 4),
  ]);

function buildMinimalBeam(): Buffer {
  const atoms = ["demo_mod", "module_info"];
  const atomBody = Buffer.concat([
    u32(atoms.length),
    ...atoms.map((a) => Buffer.concat([Buffer.from([a.length]), Buffer.from(a, "utf8")])),
  ]);
  const code = Buffer.concat([u32(16), u32(0), u32(169), u32(4), u32(2), Buffer.from("code")]);
  const form = Buffer.concat([
    Buffer.from("BEAM", "latin1"),
    chunk("AtU8", atomBody),
    chunk("Code", code),
  ]);
  return Buffer.concat([Buffer.from("FOR1", "latin1"), u32(form.length), form]);
}

function buildMinimalPcapHeader(): Buffer {
  const hdr = Buffer.alloc(24);
  hdr.writeUInt32LE(0xa1b2c3d4, 0);
  hdr.writeUInt16LE(2, 4);
  hdr.writeUInt16LE(4, 6);
  hdr.writeUInt32LE(65535, 16);
  hdr.writeUInt32LE(1, 20);
  return hdr;
}

describe("parser shields fail closed on malformed input", () => {
  it("refuses to synthesize a replacement libpcap capture", () => {
    expect(() => protectPcapCaptureBuffer(Buffer.alloc(0), {})).toThrow(/libpcap capture/);
    expect(() =>
      protectPcapCaptureBuffer(Buffer.from([0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0]), {}),
    ).toThrow(/libpcap capture/);
  });

  it("preserves the original libpcap global header and existing bytes", () => {
    const header = buildMinimalPcapHeader();
    const out = protectPcapCaptureBuffer(header, { intensity: "balanced", seed: "pcap-contract" });
    expect(out.buffer.subarray(0, header.length).equals(header)).toBe(true);
    expect(out.buffer.length).toBeGreaterThan(header.length);
    expect(inspectPcapCapture(out.buffer).validMagic).toBe(true);
  });

  it("refuses to synthesize a replacement BEAM module", () => {
    expect(() => protectErlangBeamBuffer(Buffer.alloc(0), {})).toThrow(/BEAM module/);
    expect(() => protectErlangBeamBuffer(Buffer.from("FOR1xxxxNOPE"), {})).toThrow(/BEAM module/);
  });

  it("keeps original BEAM atoms and chunks when the container is valid", () => {
    const raw = buildMinimalBeam();
    expect(inspectErlangBeam(raw).validMagic).toBe(true);
    const out = protectErlangBeamBuffer(raw, { intensity: "balanced", seed: "beam-contract" });
    expect(inspectErlangBeam(out.buffer).validMagic).toBe(true);
    expect(out.buffer.toString("utf8")).toContain("demo_mod");
    expect(out.buffer.length).toBeGreaterThan(raw.length);
  });

  it("refuses to synthesize a replacement Apple plist", () => {
    expect(() => protectApplePlistBuffer(Buffer.alloc(0))).toThrow(/Apple property list/);
    expect(() => protectApplePlistBuffer(Buffer.from("not a plist at all"))).toThrow(
      /Apple property list/,
    );
  });

  it("refuses a truncated binary plist that has no trailer room", () => {
    const raw = Buffer.from("bplist00", "latin1");
    expect(() =>
      protectApplePlistBuffer(raw, { intensity: "balanced", seed: "plist-contract" }),
    ).toThrow(/binary Apple property list/i);
  });

  it("never loses PTX or managed-assembly input bytes and refuses empty PTX", () => {
    expect(() => protectGpuPtxText("", { intensity: "balanced" })).toThrow(/GPU PTX/);
    expect(() => protectGpuPtxText("   \n\t  ", { intensity: "balanced" })).toThrow(/GPU PTX/);

    const ptx = "hello world   \n\n";
    expect(protectGpuPtxText(ptx, { intensity: "balanced" }).text.startsWith(ptx)).toBe(true);

    // A managed-assembly fixture: `MZ` plus the CLR metadata root, the same shape
    // the detector routes on.
    const managed = Buffer.concat([Buffer.from([0x4d, 0x5a]), Buffer.from("BSJB", "ascii")]);
    const out = protectDotnetManagedBuffer(managed, { intensity: "balanced" });
    expect(out.buffer.subarray(0, managed.length).equals(managed)).toBe(true);
  });

  it("refuses to synthesize or truncate UF2 firmware containers", () => {
    expect(() => protectUf2FirmwareBuffer(Buffer.alloc(0))).toThrow(/UF2 firmware/);
    expect(() => protectUf2FirmwareBuffer(Buffer.from("not-uf2"))).toThrow(/UF2 firmware/);

    const validBlock = Buffer.alloc(UF2_BLOCK_BYTES, 0);
    validBlock.writeUInt32LE(0x0a324655, 0);
    validBlock.writeUInt32LE(0x9e5d5157, 4);
    validBlock.writeUInt32LE(0x0ab16f30, UF2_BLOCK_BYTES - 4);
    const withPartial = Buffer.concat([validBlock, Buffer.from([1, 2, 3, 4])]);
    expect(() => protectUf2FirmwareBuffer(withPartial)).toThrow(/UF2 firmware/);
  });

  it("refuses empty EVM bytecode and never strips non-BLA bytes matching CBOR map headers", () => {
    expect(() => protectEvmBytecodeBuffer(Buffer.alloc(0))).toThrow(/EVM bytecode/);

    // Byte 0xa1 (LOG1 / CBOR map of length 1) followed by 2 payload bytes and uint16 length 0x0003:
    // Previously stripTerminalMetadata would strip this to 0 bytes!
    const trickyBytecode = Buffer.from([0x60, 0x00, 0xa1, 0xaa, 0xbb, 0x00, 0x03]);
    const out = protectEvmBytecodeBuffer(trickyBytecode, { intensity: "balanced", seed: "evm-contract" });
    expect(out.buffer.subarray(0, trickyBytecode.length).equals(trickyBytecode)).toBe(true);
  });

  it("refuses to synthesize a replacement Android DEX container", () => {
    expect(() => protectAndroidDexBuffer(Buffer.alloc(0), {})).toThrow(/Android DEX container/);
    expect(() => protectAndroidDexBuffer(Buffer.from("not a dex file at all"), {})).toThrow(
      /Android DEX container/,
    );
    // 3 magic bytes are not enough: the full 'dex\n' header is required.
    expect(() => protectAndroidDexBuffer(Buffer.from("dex", "latin1"), {})).toThrow(
      /Android DEX container/,
    );
  });

  it("keeps a valid Android DEX container and header intact", () => {
    const dex = Buffer.alloc(112, 0);
    dex.write("dex\n035\0", 0, "latin1");
    dex.writeUInt32LE(112, 32);
    dex.writeUInt32LE(112, 36);
    dex.writeUInt32LE(0x12345678, 40);
    const out = protectAndroidDexBuffer(dex, { intensity: "balanced", seed: "dex-contract" });
    expect(out.buffer.subarray(0, 8).toString("latin1")).toBe("dex\n035\0");
    expect(out.buffer.length).toBeGreaterThan(dex.length);
    expect(inspectAndroidDex(out.buffer)).toMatchObject({ validDex: true, fileSize: out.buffer.length });
  });

  it("refuses to synthesize a replacement Unity IL2CPP metadata container", () => {
    expect(() => protectIl2cppMetadataBuffer(Buffer.alloc(0), {})).toThrow(/IL2CPP metadata/);
    expect(() => protectIl2cppMetadataBuffer(Buffer.from("not metadata"), {})).toThrow(
      /IL2CPP metadata/,
    );
  });

  it("keeps a valid Unity IL2CPP metadata header intact", () => {
    const meta = Buffer.alloc(256, 0);
    meta.writeUInt32LE(0xfab11baf, 0);
    const out = protectIl2cppMetadataBuffer(meta, { intensity: "balanced", seed: "il2cpp-contract" });
    expect(out.buffer.readUInt32LE(0)).toBe(0xfab11baf);
    expect(out.buffer.length).toBeGreaterThan(meta.length);
  });

  it("rejects bare [BLA-PTX-SHIELD] marker spoofing without structural decoy kernels (#155)", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-ptx-spoof-"));
    try {
      const origPath = join(dir, "original.ptx");
      const spoofPath = join(dir, "spoofed.ptx");
      const basePtx = `.version 7.5\n.target sm_80\n.address_size 64\n.visible .entry customerKernel() {\n  ret;\n}\n`;
      const spoofedPtx = `${basePtx}\n// [BLA-PTX-SHIELD]\n`;
      writeFileSync(origPath, basePtx, "utf8");
      writeFileSync(spoofPath, spoofedPtx, "utf8");

      const inspected = inspectGpuPtx(spoofedPtx);
      expect(inspected.blaProtected).toBe(false);
      expect(inspected.decoyEntryCount).toBe(0);

      const audit = auditTarget(spoofPath);
      expect(audit.protectionStatus).toBe("UNPROTECTED");
      expect(audit.reaSimulation.decoyFunctionsDetectedAsReal).toBe(0);
      expect(audit.reaSimulation.triggeredResourceLimits).toEqual([]);

      const verify = verifyTarget(spoofPath, origPath);
      expect(verify.overallPassed).toBe(false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});