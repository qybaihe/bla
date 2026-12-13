import { describe, expect, it } from "vitest";
import { assertNoForbiddenMarkers } from "../src/core/identifiers.js";
import {
  inspectGpuPtx,
  protectGpuPtxText,
} from "../src/shields/formats/gpu-ptx.js";
import {
  UF2_BLOCK_BYTES,
  UF2_SHIELD_MARKER,
  inspectUf2Firmware,
  protectUf2FirmwareBuffer,
} from "../src/shields/formats/firmware-uf2.js";
import {
  inspectErlangBeam,
  protectErlangBeamBuffer,
} from "../src/shields/formats/erlang-beam.js";
import {
  inspectPcapCapture,
  protectPcapCaptureBuffer,
} from "../src/shields/formats/pcap-capture.js";

/**
 * Anti static de-blinding for the append-trailer format shields (PTX, UF2,
 * BEAM, PCAP). For each format: the hardened artifact carries no fixed
 * `[BLA-<FORMAT>-SHIELD]` / `bla_tarpit_*` / `X-BLA-Nested-` literal, the
 * (seed-independent) structural recognizer still classifies it as protected,
 * output varies across seeds yet is reproducible per seed, and a pre-existing
 * artifact bearing the legacy marker is still recognized (back-compat).
 */

/* -------------------------------- PTX -------------------------------- */

const PTX_SRC =
  ".version 7.5\n.target sm_70\n.address_size 64\n\n.visible .entry real_kernel(.param .u64 a)\n{\n  ret;\n}\n";

describe("anti static de-blinding — GPU PTX", () => {
  it("emits no fixed marker/stem, stays structurally recognized, preserves the original", () => {
    const res = protectGpuPtxText(PTX_SRC, { intensity: "balanced", seed: "ptx-a" });
    expect(res.text).not.toContain("[BLA-PTX-SHIELD]");
    expect(res.text).not.toContain("bla_tarpit_kernel_");
    assertNoForbiddenMarkers(res.text, "hardened PTX");
    expect(res.text.startsWith(PTX_SRC)).toBe(true);
    const info = inspectGpuPtx(res.text);
    expect(info.blaProtected).toBe(true);
    expect(info.decoyEntryCount).toBeGreaterThanOrEqual(8);
  });

  it("varies the decoy kernel stem across seeds and is reproducible per seed", () => {
    const a1 = protectGpuPtxText(PTX_SRC, { intensity: "balanced", seed: "ptx-a" }).text;
    const a2 = protectGpuPtxText(PTX_SRC, { intensity: "balanced", seed: "ptx-a" }).text;
    const b = protectGpuPtxText(PTX_SRC, { intensity: "balanced", seed: "ptx-b" }).text;
    expect(a1).toBe(a2);
    expect(a1).not.toBe(b);
  });

  it("does not classify a bare marker without structural decoy kernels", () => {
    const spoof = `${PTX_SRC}\n// [BLA-PTX-SHIELD]\n`;
    expect(inspectGpuPtx(spoof).blaProtected).toBe(false);
  });
});

/* -------------------------------- UF2 -------------------------------- */

function makeUf2Block(flags: number, payload = ""): Buffer {
  const block = Buffer.alloc(UF2_BLOCK_BYTES, 0);
  block.writeUInt32LE(0x0a324655, 0);
  block.writeUInt32LE(0x9e5d5157, 4);
  block.writeUInt32LE(flags >>> 0, 8);
  block.writeUInt32LE(0, 12);
  const body = Buffer.from(payload, "utf8");
  block.writeUInt32LE(Math.min(body.length, 476), 16);
  block.writeUInt32LE(0, 20);
  block.writeUInt32LE(1, 24);
  block.writeUInt32LE(0xe48bff56, 28);
  body.subarray(0, 476).copy(block, 32);
  block.writeUInt32LE(0x0ab16f30, UF2_BLOCK_BYTES - 4);
  return block;
}

describe("anti static de-blinding — UF2 firmware", () => {
  const base = makeUf2Block(0x0, "REAL_FLASH_PAYLOAD");

  it("emits no fixed marker, stays structurally recognized, preserves the original block", () => {
    const res = protectUf2FirmwareBuffer(base, { intensity: "balanced", seed: "uf2-a" });
    expect(res.buffer.includes(Buffer.from(UF2_SHIELD_MARKER, "utf8"))).toBe(false);
    expect(res.buffer.subarray(0, UF2_BLOCK_BYTES).equals(base)).toBe(true);
    expect(inspectUf2Firmware(res.buffer).blaProtected).toBe(true);
  });

  it("varies across seeds and is reproducible per seed", () => {
    const a1 = protectUf2FirmwareBuffer(base, { intensity: "balanced", seed: "uf2-a" }).buffer;
    const a2 = protectUf2FirmwareBuffer(base, { intensity: "balanced", seed: "uf2-a" }).buffer;
    const b = protectUf2FirmwareBuffer(base, { intensity: "balanced", seed: "uf2-b" }).buffer;
    expect(a1.equals(a2)).toBe(true);
    expect(a1.equals(b)).toBe(false);
  });

  it("still recognizes a pre-existing artifact carrying the legacy marker", () => {
    const legacy = Buffer.concat([
      base,
      makeUf2Block(0x1, `${UF2_SHIELD_MARKER}\nfam\nx\n`),
      makeUf2Block(0x1, `${UF2_SHIELD_MARKER}\nfam\ny\n`),
      makeUf2Block(0x1, `${UF2_SHIELD_MARKER}\nfam\nz\n`),
    ]);
    expect(inspectUf2Firmware(legacy).blaProtected).toBe(true);
  });
});

/* -------------------------------- BEAM ------------------------------- */

function u32be(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
}
function pad4(b: Buffer): Buffer {
  const p = (4 - (b.length % 4)) % 4;
  return p === 0 ? b : Buffer.concat([b, Buffer.alloc(p)]);
}
function beamChunk(name: string, payload: Buffer): Buffer {
  return Buffer.concat([Buffer.from(name, "latin1"), u32be(payload.length), pad4(payload)]);
}
function buildBeam(extraChunks: readonly Buffer[] = []): Buffer {
  const atomNames = ["demo_mod", "module_info", "start"];
  const atomBody = Buffer.concat([
    u32be(atomNames.length),
    ...atomNames.map((n) => {
      const e = Buffer.from(n, "utf8");
      return Buffer.concat([Buffer.from([e.length]), e]);
    }),
  ]);
  const form = Buffer.concat([
    Buffer.from("BEAM", "latin1"),
    beamChunk("AtU8", atomBody),
    beamChunk("Code", Buffer.concat([u32be(16), u32be(0), u32be(169), u32be(4), u32be(2), Buffer.from("code")])),
    beamChunk("ExpT", Buffer.concat([u32be(1), u32be(2), u32be(0), u32be(1)])),
    ...extraChunks,
  ]);
  return Buffer.concat([Buffer.from("FOR1", "latin1"), u32be(form.length), form]);
}

describe("anti static de-blinding — Erlang BEAM", () => {
  const raw = buildBeam();

  it("emits no fixed marker/atom stem, stays structurally recognized, preserves original atoms", () => {
    const res = protectErlangBeamBuffer(raw, { intensity: "balanced", seed: "beam-a" });
    const text = res.buffer.toString("latin1");
    expect(text).not.toContain("[BLA-BEAM-SHIELD]");
    expect(text).not.toContain("bla_tarpit_atom_");
    expect(text).not.toContain("bla_beam_canary");
    expect(text).toContain("demo_mod"); // original atom index preserved
    expect(inspectErlangBeam(res.buffer).blaProtected).toBe(true);
  });

  it("varies across seeds and is reproducible per seed", () => {
    const a1 = protectErlangBeamBuffer(raw, { intensity: "balanced", seed: "beam-a" }).buffer;
    const a2 = protectErlangBeamBuffer(raw, { intensity: "balanced", seed: "beam-a" }).buffer;
    const b = protectErlangBeamBuffer(raw, { intensity: "balanced", seed: "beam-b" }).buffer;
    expect(a1.equals(a2)).toBe(true);
    expect(a1.equals(b)).toBe(false);
  });

  it("still recognizes a pre-existing artifact whose decoys carry the legacy marker on standard-named chunks", () => {
    const marker = Buffer.from("[BLA-BEAM-SHIELD]\0payload", "utf8");
    const legacy = buildBeam([
      beamChunk("Attr", marker),
      beamChunk("Dbgi", marker),
      beamChunk("Docs", marker),
      beamChunk("Meta", marker),
    ]);
    expect(inspectErlangBeam(legacy).blaProtected).toBe(true);
  });
});

/* -------------------------------- PCAP ------------------------------- */

function pcapGlobalHeader(): Buffer {
  const hdr = Buffer.alloc(24);
  hdr.writeUInt32LE(0xa1b2c3d4, 0);
  hdr.writeUInt16LE(2, 4);
  hdr.writeUInt16LE(4, 6);
  hdr.writeUInt32LE(65535, 16);
  hdr.writeUInt32LE(1, 20); // LINKTYPE_ETHERNET
  return hdr;
}

describe("anti static de-blinding — libpcap capture", () => {
  it("emits no fixed marker/header, stays structurally recognized", () => {
    const res = protectPcapCaptureBuffer(pcapGlobalHeader(), { intensity: "balanced", seed: "pcap-a" });
    expect(res.buffer.includes(Buffer.from("[BLA-PCAP-SHIELD]", "utf8"))).toBe(false);
    expect(res.buffer.includes(Buffer.from("X-BLA-Nested-", "utf8"))).toBe(false);
    expect(res.buffer.includes(Buffer.from("bla/tarpit/exhaust", "utf8"))).toBe(false);
    const info = inspectPcapCapture(res.buffer);
    expect(info.blaProtected).toBe(true);
    expect(info.decoyPacketCount).toBeGreaterThanOrEqual(8);
  });

  it("varies across seeds and is reproducible per seed", () => {
    const a1 = protectPcapCaptureBuffer(pcapGlobalHeader(), { intensity: "balanced", seed: "pcap-a" }).buffer;
    const a2 = protectPcapCaptureBuffer(pcapGlobalHeader(), { intensity: "balanced", seed: "pcap-a" }).buffer;
    const b = protectPcapCaptureBuffer(pcapGlobalHeader(), { intensity: "balanced", seed: "pcap-b" }).buffer;
    expect(a1.equals(a2)).toBe(true);
    expect(a1.equals(b)).toBe(false);
  });

  it("still recognizes a pre-existing capture whose decoy frames carry the legacy marker", () => {
    const records: Buffer[] = [];
    const frame = Buffer.from("[BLA-PCAP-SHIELD]", "utf8");
    for (let i = 0; i < 8; i++) {
      const rec = Buffer.alloc(16);
      rec.writeUInt32LE(1, 0);
      rec.writeUInt32LE(i, 4);
      rec.writeUInt32LE(frame.length, 8);
      rec.writeUInt32LE(frame.length, 12);
      records.push(rec, frame);
    }
    const legacy = Buffer.concat([pcapGlobalHeader(), ...records]);
    expect(inspectPcapCapture(legacy).blaProtected).toBe(true);
  });
});
