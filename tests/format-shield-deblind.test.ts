import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { auditTarget } from "../src/engine/auditor.js";
import {
  inspectErlangBeam,
  protectErlangBeamBuffer,
} from "../src/shields/formats/erlang-beam.js";
import {
  buildSafetensorsBuffer,
  inspectModelBuffer,
  protectGgufBuffer,
  protectSafetensorsBuffer,
  validateSafetensorsBuffer,
} from "../src/shields/formats/model.js";
import {
  encodeGgufString,
  encodeGgufStringKv,
  GGUF_TYPE_ARRAY,
  GGUF_TYPE_UINT32,
  parseGgufLayout,
} from "../src/shields/formats/gguf-layout.js";
import {
  buildSolidityMetadataTrailer,
  inspectEvmBytecode,
  protectEvmBytecodeBuffer,
} from "../src/shields/formats/evm-bytecode.js";
import { inspectGpuPtx, protectGpuPtxText } from "../src/shields/formats/gpu-ptx.js";
import { inspectPcapCapture, protectPcapCaptureBuffer } from "../src/shields/formats/pcap-capture.js";
import {
  createWasmCustomSection,
  inspectWasmBinary,
  protectWasmBinary,
} from "../src/shields/formats/wasm.js";
import { planAsarHeaderAmplification } from "../src/shields/exhaustion/asar-header-amplifier.js";
import { packAsarBuffer, unpackAsarBuffer } from "../src/shields/formats/asar.js";

/**
 * Format-shield de-fingerprinting contract (Discussion #170 / LASIK byte-exact
 * recoveries): hardened BEAM, Safetensors, GGUF, EVM, PTX, PCAP, WASM, and ASAR
 * header output must carry none of the fixed self-identifying markers a static
 * de-blinder keys on, while BLA's own structural recognizers still report
 * BLA_PROTECTED. Every identifier is SeededPrng-derived so same-seed builds stay
 * byte-reproducible and different seeds diverge.
 */

const FORBIDDEN_MARKERS = [
  "[BLA-BEAM-SHIELD]",
  "[BLA-MODEL-SHIELD]",
  "[BLA-EVM-SHIELD]",
  "[BLA-PTX-SHIELD]",
  "[BLA-PCAP-SHIELD]",
  "bla_tarpit_",
  "bla_beam_canary",
  "bla.shield.",
  "enclave_topology_seal",
  "enclave/shards",
  "ring0-slot-",
  "bla-wasm-enclave-shield",
  "bla-wasm-interface-exhaustion",
] as const;

const SEED_COUNT = 50;
const seeds = Array.from({ length: SEED_COUNT }, (_, i) => `deblind-seed-${i}`);

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function writeTemp(name: string, data: Buffer | string): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-fmt-deblind-"));
  dirs.push(dir);
  const path = join(dir, name);
  writeFileSync(path, data);
  return path;
}

function expectNoForbiddenMarkers(bytes: Buffer, extra: readonly string[] = []): void {
  const text = bytes.toString("latin1");
  for (const marker of [...FORBIDDEN_MARKERS, ...extra]) {
    expect(text.includes(marker), `unexpected fixed marker ${marker}`).toBe(false);
  }
}

function u32be(n: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0);
  return b;
}

function beamChunk(name: string, payload: Buffer): Buffer {
  const pad = (4 - (payload.length % 4)) % 4;
  return Buffer.concat([Buffer.from(name, "latin1"), u32be(payload.length), payload, Buffer.alloc(pad)]);
}

function beamContainer(chunks: readonly Buffer[]): Buffer {
  const body = Buffer.concat([Buffer.from("BEAM", "latin1"), ...chunks]);
  return Buffer.concat([Buffer.from("FOR1", "latin1"), u32be(body.length), body]);
}

function beamFixture(): { readonly buffer: Buffer; readonly codePayload: Buffer } {
  const names = ["demo_mod", "module_info", "run"];
  const atomParts: Buffer[] = [u32be(names.length)];
  for (const n of names) {
    const enc = Buffer.from(n, "utf8");
    atomParts.push(Buffer.from([enc.length]), enc);
  }
  const codePayload = Buffer.concat([u32be(16), Buffer.from("1310000200640001", "hex")]);
  const buffer = beamContainer([
    beamChunk("AtU8", Buffer.concat(atomParts)),
    beamChunk("Code", codePayload),
    beamChunk("ExpT", Buffer.concat([u32be(1), u32be(2), u32be(0), u32be(1)])),
  ]);
  return { buffer, codePayload };
}

function safetensorsFixture(): { readonly buffer: Buffer; readonly tensorData: Buffer } {
  const tensorData = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) tensorData.writeFloatLE((i + 1) * 0.125, i * 4);
  const buffer = buildSafetensorsBuffer(
    {
      encoder_proj: { dtype: "F32", shape: [2, 2], data_offsets: [0, 16] },
      layer_norm: { dtype: "F32", shape: [4], data_offsets: [16, 32] },
    },
    tensorData,
  );
  return { buffer, tensorData };
}

function ggufFixture(): { readonly buffer: Buffer; readonly tensorData: Buffer } {
  const header = Buffer.alloc(24);
  header.write("GGUF", 0, "ascii");
  header.writeUInt32LE(3, 4);
  header.writeBigUInt64LE(1n, 8);
  header.writeBigUInt64LE(1n, 16);
  const kv = encodeGgufStringKv("general.architecture", "llama");
  const desc = Buffer.alloc(24);
  desc.writeUInt32LE(1, 0);
  desc.writeBigUInt64LE(8n, 4);
  desc.writeUInt32LE(0, 12); // F32
  const infos = Buffer.concat([header, kv, encodeGgufString("blk.0.weight"), desc]);
  const aligned = Buffer.concat([infos, Buffer.alloc((32 - (infos.length % 32)) % 32)]);
  const tensorData = Buffer.alloc(32);
  for (let i = 0; i < 8; i++) tensorData.writeFloatLE(i * 0.5, i * 4);
  return { buffer: Buffer.concat([aligned, tensorData]), tensorData };
}

function pcapHeader(snaplen = 65535): Buffer {
  const hdr = Buffer.alloc(24);
  hdr.writeUInt32LE(0xa1b2c3d4, 0);
  hdr.writeUInt16LE(2, 4);
  hdr.writeUInt16LE(4, 6);
  hdr.writeUInt32LE(snaplen, 16);
  hdr.writeUInt32LE(1, 20);
  return hdr;
}

const PTX_SOURCE = [
  ".version 7.5",
  ".target sm_70",
  ".address_size 64",
  "",
  ".visible .entry real_kernel(.param .u64 real_kernel_param_0)",
  "{",
  "  .reg .b64 %rd<3>;",
  "  ld.param.u64 %rd1, [real_kernel_param_0];",
  "  ret;",
  "}",
  "",
].join("\n");

/** Minimal WASM exporting `compute_score(i32)->i32` = x*42+7, `memory`, and `_start`. */
function wasmFixture(): Buffer {
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // type: [0] (i32)->i32, [1] ()->()
    0x01, 0x09, 0x02, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x60, 0x00, 0x00,
    // func: two defined funcs (type 0, type 1)
    0x03, 0x03, 0x02, 0x00, 0x01,
    // memory: 1 page
    0x05, 0x03, 0x01, 0x00, 0x01,
    // exports: compute_score=func 0, _start=func 1, memory=mem 0, __dbg=func 1
    0x07, 0x2b, 0x04,
    0x0d, 0x63, 0x6f, 0x6d, 0x70, 0x75, 0x74, 0x65, 0x5f, 0x73, 0x63, 0x6f, 0x72, 0x65, 0x00, 0x00,
    0x06, 0x5f, 0x73, 0x74, 0x61, 0x72, 0x74, 0x00, 0x01,
    0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
    0x05, 0x5f, 0x5f, 0x64, 0x62, 0x67, 0x00, 0x01,
    // code: func0 = x*42+7, func1 = nop
    0x0a, 0x10, 0x02,
    0x0a, 0x00, 0x20, 0x00, 0x41, 0x2a, 0x6c, 0x41, 0x07, 0x6a, 0x0b,
    0x03, 0x00, 0x01, 0x0b,
  ]);
}

describe("format shields emit no fixed de-blinder markers across 50 seeds and stay recognized", () => {
  it("BEAM: no [BLA-BEAM-SHIELD] / bla_* / Bla* chunks, Code byte-identical, audit BLA_PROTECTED", () => {
    const { buffer, codePayload } = beamFixture();
    const outputs = new Set<string>();
    for (const seed of seeds) {
      const res = protectErlangBeamBuffer(buffer, { intensity: "balanced", seed });
      expectNoForbiddenMarkers(res.buffer);
      const info = inspectErlangBeam(res.buffer);
      expect(info.blaProtected).toBe(true);
      // No `Bla*` chunk IDs.
      expect(info.chunkNames.some((n) => n.startsWith("Bla"))).toBe(false);
      // Code chunk bytes are byte-identical.
      const codeAt = res.buffer.indexOf(Buffer.from("Code", "latin1"));
      const codeLen = res.buffer.readUInt32BE(codeAt + 4);
      expect(res.buffer.subarray(codeAt + 8, codeAt + 8 + codeLen)).toEqual(codePayload);
      // Same-seed reproducibility.
      expect(protectErlangBeamBuffer(buffer, { intensity: "balanced", seed }).buffer).toEqual(res.buffer);
      outputs.add(res.buffer.toString("hex"));
    }
    expect(outputs.size).toBe(SEED_COUNT);
    const audited = protectErlangBeamBuffer(buffer, { intensity: "bankrupt", seed: "deblind-beam-audit" });
    expect(auditTarget(writeTemp("mod.beam", audited.buffer)).protectionStatus).toBe("BLA_PROTECTED");
  });

  it("Safetensors: no bla.shield./enclave_*/BLA-MODEL-SHIELD, tensors intact + valid, audit BLA_PROTECTED", () => {
    const { buffer, tensorData } = safetensorsFixture();
    const outputs = new Set<string>();
    for (const seed of seeds) {
      const res = protectSafetensorsBuffer(buffer, { intensity: "balanced", seed });
      expectNoForbiddenMarkers(res.buffer, ["BLA Counter-REA"]);
      const { header, tensorData: afterData } = validateSafetensorsBuffer(res.buffer);
      expect(afterData).toEqual(tensorData);
      expect((header.encoder_proj as Record<string, unknown>).data_offsets).toEqual([0, 16]);
      expect((header.layer_norm as Record<string, unknown>).data_offsets).toEqual([16, 32]);
      // No fixed `bla.*` / `enclave.*` metadata keys (canary URL *values* may name enclave.internal).
      const metaKeys = Object.keys(header.__metadata__ as Record<string, string>);
      expect(metaKeys.some((k) => k.startsWith("bla.") || k.startsWith("enclave."))).toBe(false);
      const info = inspectModelBuffer(res.buffer);
      expect(info).toMatchObject({ validModel: true, exceedsReaNestingLimit: true, blaProtected: true });
      expect(protectSafetensorsBuffer(buffer, { intensity: "balanced", seed }).buffer).toEqual(res.buffer);
      outputs.add(res.buffer.toString("hex"));
    }
    expect(outputs.size).toBe(SEED_COUNT);
    const audited = protectSafetensorsBuffer(buffer, { intensity: "bankrupt", seed: "deblind-st-audit" });
    expect(auditTarget(writeTemp("m.safetensors", audited.buffer)).protectionStatus).toBe("BLA_PROTECTED");
  });

  it("GGUF: no [BLA-MODEL-SHIELD]/enclave.* keys, tensor bytes identical, audit BLA_PROTECTED", () => {
    const { buffer, tensorData } = ggufFixture();
    const outputs = new Set<string>();
    for (const seed of seeds) {
      const res = protectGgufBuffer(buffer, { intensity: "balanced", seed });
      expectNoForbiddenMarkers(res.buffer);
      const layout = parseGgufLayout(res.buffer)!;
      expect(layout).not.toBeNull();
      expect(layout.kvs.some((kv) => kv.key.startsWith("enclave.") || kv.key.startsWith("bla."))).toBe(false);
      expect(res.buffer.subarray(layout.dataStart)).toEqual(tensorData);
      const info = inspectModelBuffer(res.buffer);
      expect(info).toMatchObject({ validModel: true, blaProtected: true, tensorDataAligned: true });
      expect(protectGgufBuffer(buffer, { intensity: "balanced", seed }).buffer).toEqual(res.buffer);
      outputs.add(res.buffer.toString("hex"));
    }
    expect(outputs.size).toBe(SEED_COUNT);
    const audited = protectGgufBuffer(buffer, { intensity: "bankrupt", seed: "deblind-gguf-audit" });
    expect(auditTarget(writeTemp("m.gguf", audited.buffer)).protectionStatus).toBe("BLA_PROTECTED");
  });

  it("EVM: no [BLA-EVM-SHIELD]/bla_* CBOR keys, runtime prefix intact, audit BLA_PROTECTED", () => {
    const runtime = Buffer.from("6080604052348015600f575f80fd5b50", "hex");
    const outputs = new Set<string>();
    for (const seed of seeds) {
      const res = protectEvmBytecodeBuffer(runtime, { intensity: "balanced", seed });
      expectNoForbiddenMarkers(res.buffer, ["bla_evm_canary"]);
      expect(res.buffer.subarray(0, runtime.length)).toEqual(runtime);
      expect(inspectEvmBytecode(res.buffer)).toMatchObject({ hasSolidityMetadata: true, blaProtected: true });
      expect(protectEvmBytecodeBuffer(runtime, { intensity: "balanced", seed }).buffer).toEqual(res.buffer);
      outputs.add(res.buffer.toString("hex"));
    }
    expect(outputs.size).toBe(SEED_COUNT);
    const audited = protectEvmBytecodeBuffer(runtime, { intensity: "bankrupt", seed: "deblind-evm-audit" });
    expect(auditTarget(writeTemp("Vault.evm", audited.buffer)).protectionStatus).toBe("BLA_PROTECTED");
  });

  it("PTX: no [BLA-PTX-SHIELD]/bla_tarpit_kernel_, original module prefix intact, audit BLA_PROTECTED", () => {
    const outputs = new Set<string>();
    for (const seed of seeds) {
      const res = protectGpuPtxText(PTX_SOURCE, { intensity: "balanced", seed });
      expectNoForbiddenMarkers(Buffer.from(res.text, "utf8"));
      expect(res.text.startsWith(PTX_SOURCE)).toBe(true);
      expect(inspectGpuPtx(res.text).blaProtected).toBe(true);
      expect(protectGpuPtxText(PTX_SOURCE, { intensity: "balanced", seed }).text).toBe(res.text);
      outputs.add(res.text);
    }
    expect(outputs.size).toBe(SEED_COUNT);
    const audited = protectGpuPtxText(PTX_SOURCE, { intensity: "bankrupt", seed: "deblind-ptx-audit" });
    expect(auditTarget(writeTemp("k.ptx", audited.text)).protectionStatus).toBe("BLA_PROTECTED");
  });

  it("PCAP: no [BLA-PCAP-SHIELD]/X-BLA-Nested/BLA-PCAP-Shield, records round-trip, audit BLA_PROTECTED", () => {
    const original = Buffer.concat([
      pcapHeader(),
      (() => {
        const frame = Buffer.alloc(46, 0x41);
        frame[12] = 0x08;
        frame[13] = 0x00;
        const rec = Buffer.alloc(16);
        rec.writeUInt32LE(1_700_000_000, 0);
        rec.writeUInt32LE(frame.length, 8);
        rec.writeUInt32LE(frame.length, 12);
        return Buffer.concat([rec, frame]);
      })(),
    ]);
    const outputs = new Set<string>();
    for (const seed of seeds) {
      const res = protectPcapCaptureBuffer(original, { intensity: "balanced", seed });
      expect(res.applied).toBe(true);
      expectNoForbiddenMarkers(res.buffer, ["X-BLA-Nested", "BLA-PCAP-Shield", "/bla/tarpit"]);
      // Original header + packet prefix byte-identical and record table tiles the file.
      expect(res.buffer.subarray(0, original.length)).toEqual(original);
      let at = 24;
      let count = 0;
      while (at + 16 <= res.buffer.length) {
        const incl = res.buffer.readUInt32LE(at + 8);
        at += 16 + incl;
        count += 1;
      }
      expect(at).toBe(res.buffer.length);
      const info = inspectPcapCapture(res.buffer);
      expect(info).toMatchObject({ validMagic: true, exactFraming: true, blaProtected: true, packetCount: count });
      expect(protectPcapCaptureBuffer(original, { intensity: "balanced", seed }).buffer).toEqual(res.buffer);
      outputs.add(res.buffer.toString("hex"));
    }
    expect(outputs.size).toBe(SEED_COUNT);
    const audited = protectPcapCaptureBuffer(original, { intensity: "bankrupt", seed: "deblind-pcap-audit" });
    expect(auditTarget(writeTemp("t.pcap", audited.buffer)).protectionStatus).toBe("BLA_PROTECTED");
  });

  it("WASM: no fixed schema strings or ops_ rename prefix, validates + runs equivalently, audit BLA_PROTECTED", () => {
    const raw = wasmFixture();
    expect(WebAssembly.validate(new Uint8Array(raw))).toBe(true);
    const outputs = new Set<string>();
    const renamePrefixes = new Set<string>();
    for (const seed of seeds) {
      const res = protectWasmBinary(raw, {
        intensity: "maximum",
        seed,
        preserveExports: ["compute_score"],
      });
      expectNoForbiddenMarkers(res.buffer, ["bla_enclave_verify", "enclave_tee_ring0", "tee_hardware_enclave_transport_stub_"]);
      expect(WebAssembly.validate(new Uint8Array(res.buffer))).toBe(true);
      // ABI-mandated keep-list + preserveExports behavior identical.
      const exportsAfter = inspectWasmBinary(res.buffer).exportNames;
      expect(exportsAfter).toContain("compute_score");
      expect(exportsAfter).toContain("_start");
      expect(exportsAfter).toContain("memory");
      for (const r of res.exportsRenamed) {
        expect(r.to.startsWith("ops_")).toBe(false);
        renamePrefixes.add(r.to.split("_")[0]!);
      }
      // Export call equivalence.
      const inst = new WebAssembly.Instance(new WebAssembly.Module(new Uint8Array(res.buffer)));
      const fn = inst.exports.compute_score as (x: number) => number;
      for (const x of [0, 1, 10, -5, 1000]) expect(fn(x)).toBe(x * 42 + 7);
      expect(
        protectWasmBinary(raw, { intensity: "maximum", seed, preserveExports: ["compute_score"] }).buffer,
      ).toEqual(res.buffer);
      outputs.add(res.buffer.toString("hex"));
    }
    expect(outputs.size).toBe(SEED_COUNT);
    expect(renamePrefixes.size).toBeGreaterThan(1);
    const audited = protectWasmBinary(raw, { intensity: "bankrupt", seed: "deblind-wasm-audit" });
    expect(auditTarget(writeTemp("m.wasm", audited.buffer)).protectionStatus).toBe("BLA_PROTECTED");
  });

  it("ASAR header amplifier: no enclave/shards or ring0-slot-, seed-divergent, pack/unpack round-trips", () => {
    const roots = new Set<string>();
    for (const seed of seeds) {
      const plan = planAsarHeaderAmplification(new SeededPrng(seed), "balanced");
      const joined = plan.files.map((f) => f.relativePath).join("\n");
      for (const marker of FORBIDDEN_MARKERS) expect(joined.includes(marker)).toBe(false);
      roots.add(plan.files[0]!.relativePath.split("/").slice(0, 2).join("/"));
      expect(planAsarHeaderAmplification(new SeededPrng(seed), "balanced").files.map((f) => f.relativePath))
        .toEqual(plan.files.map((f) => f.relativePath));
    }
    expect(roots.size).toBeGreaterThan(1);
    // Pack/unpack round-trip preserves customer members byte-exact.
    const app = { relativePath: "index.js", content: Buffer.from("module.exports = 42;\n") };
    const packed = packAsarBuffer([app, ...planAsarHeaderAmplification(new SeededPrng("asar-rt"), "balanced").files]);
    const unpacked = unpackAsarBuffer(packed);
    expect(unpacked.find((f) => f.relativePath === "index.js")?.content).toEqual(app.content);
  });
});

describe("anti-spoof negative tests (#155 class): bare markers or single planted keys never read as protected", () => {
  it("BEAM: vendor chunks without atom surplus, or atom surplus without vendor chunks, fail", () => {
    const leaseBlock = Buffer.from("SESSION_EPOCH=0123456789abcdef\0a=1\0b=2\0", "utf8");
    const vendorOnly = beamContainer(
      Array.from({ length: 4 }, () => beamChunk("PrfT", leaseBlock)),
    );
    expect(inspectErlangBeam(vendorOnly).blaProtected).toBe(false);

    // Atom table padded past 48 atoms, but only 3 vendor chunks (< 4).
    const atoms: Buffer[] = [u32be(60)];
    for (let i = 0; i < 60; i++) {
      const n = Buffer.from(`session_epoch_${i}`, "ascii");
      atoms.push(Buffer.from([n.length]), n);
    }
    const atomOnly = beamContainer([
      beamChunk("AtU8", Buffer.concat(atoms)),
      ...Array.from({ length: 3 }, () => beamChunk("PrfT", leaseBlock)),
    ]);
    expect(inspectErlangBeam(atomOnly).blaProtected).toBe(false);
    expect(auditTarget(writeTemp("spoof.beam", atomOnly)).protectionStatus).not.toBe("BLA_PROTECTED");
  });

  it("Safetensors: lone metadata key, metadata surplus without depth, or depth without metadata surplus all fail", () => {
    const { tensorData } = safetensorsFixture();
    const lone = buildSafetensorsBuffer(
      {
        __metadata__: { "training.run_id": "spoof", "[BLA-MODEL-SHIELD]": "1" },
        w: { dtype: "F32", shape: [8], data_offsets: [0, 32] },
      },
      tensorData,
    );
    expect(inspectModelBuffer(lone).blaProtected).toBe(false);

    const surplusMeta: Record<string, string> = {};
    for (let i = 0; i < 20; i++) surplusMeta[`training.k${i}`] = String(i);
    const surplusOnly = buildSafetensorsBuffer(
      { __metadata__: surplusMeta, w: { dtype: "F32", shape: [8], data_offsets: [0, 32] } },
      tensorData,
    );
    expect(inspectModelBuffer(surplusOnly).blaProtected).toBe(false);

    let deep: Record<string, unknown> = { leaf: 1 };
    for (let d = 0; d < 40; d++) deep = { child: deep };
    const depthOnly = buildSafetensorsBuffer(
      { w: { dtype: "F32", shape: [8], data_offsets: [0, 32], export_pipeline_graph: deep } },
      tensorData,
    );
    expect(inspectModelBuffer(depthOnly)).toMatchObject({ exceedsReaNestingLimit: true, blaProtected: false });
    expect(auditTarget(writeTemp("spoof.safetensors", depthOnly)).protectionStatus).not.toBe("BLA_PROTECTED");
  });

  it("GGUF: lone description marker or numbered KVs without the matching UINT32 array fail", () => {
    const tag = "a1b2c3";
    const kvs = [
      encodeGgufStringKv("general.description", "[BLA-MODEL-SHIELD] spoof"),
      ...Array.from({ length: 6 }, (_, i) => encodeGgufStringKv(`eval.trace_${tag}.${i}`, "x")),
    ];
    const header = Buffer.alloc(24);
    header.write("GGUF", 0, "ascii");
    header.writeUInt32LE(3, 4);
    header.writeBigUInt64LE(0n, 8);
    header.writeBigUInt64LE(BigInt(kvs.length), 16);
    const noArray = Buffer.concat([header, ...kvs]);
    expect(inspectModelBuffer(noArray)).toMatchObject({ validModel: true, blaProtected: false });

    // UINT32 array under a different tag than the numbered STRING family.
    const arr = Buffer.alloc(20);
    arr.writeUInt32LE(GGUF_TYPE_ARRAY, 0);
    arr.writeUInt32LE(GGUF_TYPE_UINT32, 4);
    arr.writeBigUInt64LE(1n, 8);
    arr.writeUInt32LE(16, 16);
    const mismatched = Buffer.concat([
      header.subarray(0, 16),
      (() => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(kvs.length + 1)); return b; })(),
      ...kvs,
      encodeGgufString("quantization.group_table_ffffff"),
      arr,
    ]);
    expect(inspectModelBuffer(mismatched).blaProtected).toBe(false);
    expect(auditTarget(writeTemp("spoof.gguf", mismatched)).protectionStatus).not.toBe("BLA_PROTECTED");
  });

  it("EVM: bare marker or solc + digest without 10 consecutively numbered siblings fails", () => {
    const code = Buffer.from([0x60, 0x00, 0x00]);
    const bare = Buffer.concat([code, Buffer.from("[BLA-EVM-SHIELD]")]);
    expect(inspectEvmBytecode(bare).blaProtected).toBe(false);

    const partial = Buffer.concat([
      code,
      buildSolidityMetadataTrailer([
        ["solc", Buffer.from([0x00, 0x08, 0x1e])],
        ["build_ab12", "0123456789abcdef"],
        ...Array.from({ length: 9 }, (_, i) => [`build_ab12_${i}`, `rec-${i}`] as const),
      ]),
    ]);
    expect(inspectEvmBytecode(partial).blaProtected).toBe(false);

    // Non-consecutive numbering (gap at 5) is not BLA's emitted composition.
    const gapped = Buffer.concat([
      code,
      buildSolidityMetadataTrailer([
        ["solc", Buffer.from([0x00, 0x08, 0x1e])],
        ["build_ab12", "0123456789abcdef"],
        ...[0, 1, 2, 3, 4, 6, 7, 8, 9, 10, 11].map((i) => [`build_ab12_${i}`, `rec-${i}`] as const),
      ]),
    ]);
    expect(inspectEvmBytecode(gapped).blaProtected).toBe(false);
    expect(auditTarget(writeTemp("spoof.evm", gapped)).protectionStatus).not.toBe("BLA_PROTECTED");
  });

  it("PTX: stub kernels without >=4 DIAG comments, or DIAG comments without >=8 stub kernels, fail", () => {
    const stubs = Array.from({ length: 8 }, (_, i) =>
      `.visible .entry tile_gemm_stage_${i}_abcd(.param .u64 tile_gemm_stage_${i}_abcd_param_0)\n{\n  .reg .b64 %rd<2>;\n  ld.param.u64 %rd1, [tile_gemm_stage_${i}_abcd_param_0];\n  // trace=01234567\n  ret;\n}\n`,
    ).join("\n");
    const stubsOnly = `${PTX_SOURCE}\n${stubs}`;
    expect(inspectGpuPtx(stubsOnly).decoyEntryCount).toBe(8);
    expect(inspectGpuPtx(stubsOnly).blaProtected).toBe(false);

    const diagsOnly = `${PTX_SOURCE}\n// [BLA-PTX-SHIELD]\n` + Array.from({ length: 8 }, (_, i) => `// DIAG: fake_${i}`).join("\n");
    expect(inspectGpuPtx(diagsOnly).blaProtected).toBe(false);

    const sevenStubs = `${PTX_SOURCE}\n` + Array.from({ length: 4 }, (_, i) => `// DIAG: fake_${i}`).join("\n") + "\n" +
      Array.from({ length: 7 }, (_, i) =>
        `.visible .entry tile_gemm_stage_${i}_abcd(.param .u64 tile_gemm_stage_${i}_abcd_param_0)\n{\n  .reg .b64 %rd<2>;\n  ld.param.u64 %rd1, [tile_gemm_stage_${i}_abcd_param_0];\n  // trace=01234567\n  ret;\n}\n`,
      ).join("\n");
    expect(inspectGpuPtx(sevenStubs).blaProtected).toBe(false);
    expect(auditTarget(writeTemp("spoof.ptx", stubsOnly)).protectionStatus).not.toBe("BLA_PROTECTED");
  });

  it("PCAP: raw marker bytes and a 7-decoy capture (< 8 floor) fail", () => {
    const raw = Buffer.concat([pcapHeader(), Buffer.from("[BLA-PCAP-SHIELD]")]);
    expect(inspectPcapCapture(raw).blaProtected).toBe(false);

    // Take a real protected capture and truncate it to 1 original + 7 decoy packets.
    const full = protectPcapCaptureBuffer(pcapHeader(), { intensity: "balanced", seed: "pcap-seven" }).buffer;
    const records: Buffer[] = [];
    for (let at = 24; at + 16 <= full.length; ) {
      const incl = full.readUInt32LE(at + 8);
      records.push(full.subarray(at, at + 16 + incl));
      at += 16 + incl;
    }
    const seven = Buffer.concat([full.subarray(0, 24), ...records.slice(0, 7)]);
    const info = inspectPcapCapture(seven);
    expect(info.exactFraming).toBe(true);
    expect(info.decoyPacketCount).toBe(7);
    expect(info.blaProtected).toBe(false);
    expect(auditTarget(writeTemp("spoof.pcap", seven)).protectionStatus).not.toBe("BLA_PROTECTED");
  });

  it("WASM: a planted schema string or only two of the three JSON payload legs fails", () => {
    const raw = wasmFixture();
    const plantedSchema = Buffer.concat([
      raw,
      createWasmCustomSection("pkg.manifest.abcd", Buffer.from(JSON.stringify({ schema: "pkg-manifest/v2" }))),
    ]);
    expect(auditTarget(writeTemp("spoof1.wasm", plantedSchema)).protectionStatus).not.toBe("BLA_PROTECTED");

    const twoLegs = Buffer.concat([
      raw,
      createWasmCustomSection(
        "pkg.manifest.abcd",
        Buffer.from(JSON.stringify({ schema: "pkg-manifest/v2", manifests: ["x".repeat(64), "y".repeat(64), "z".repeat(64)] })),
      ),
      createWasmCustomSection(
        "telemetry.lease.abcd",
        Buffer.from(JSON.stringify({ classification: "TELEMETRY_ATTESTATION_LEASE_METADATA", canaryTokens: ["a", "b"] })),
      ),
    ]);
    expect(auditTarget(writeTemp("spoof2.wasm", twoLegs)).protectionStatus).not.toBe("BLA_PROTECTED");
  });
});
