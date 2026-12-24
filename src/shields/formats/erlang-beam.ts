import { REA_INTERNAL_LIMITS } from "../../identity.js";
import { SeededPrng } from "../../core/prng.js";
import type { ProtectionIntensity } from "../../core/types.js";
import { buildCanaryAndDiagnosticPayloads } from "../deception/format-payloads.js";

const FOR1 = Buffer.from("FOR1", "latin1");
const BEAM = Buffer.from("BEAM", "latin1");

/** Standard OTP BEAM IFF chunk IDs (`beam_lib` / ERTS loader table). */
const OTP_BEAM_CHUNK_NAMES: ReadonlySet<string> = new Set([
  "Atom", "AtU8", "Code", "StrT", "ImpT", "ExpT", "FunT", "LitT", "ExDp",
  "LocT", "Attr", "CInf", "Dbgi", "Docs", "Abst", "Line", "LIne", "Type",
  "Meta", "MD5", "LblT", "IntT", "DdT", "NifT", "Bitt", "SmtT", "TrcT",
  "PlT", "FInf", "Hist", "Opts",
]);

/**
 * Plausible 4-character non-OTP vendor IFF chunk codes. A de-blinder cannot
 * drop these by prefix (they share no `Bla*` stem) without also dropping
 * legitimate third-party BEAM tooling chunks.
 */
const VENDOR_BEAM_CHUNK_CODES: readonly string[] = [
  "PrfT", "MapT", "CfgT", "RscT", "IdxT", "EnvT", "RegT", "StgT", "VerT",
  "NspT", "RelT", "PkgT", "DepT", "ClsT", "EvtT", "AudT", "MtrT", "TlmT",
  "BndT", "DscT", "TabT", "ValT", "RefT", "LnkT", "SynT", "ChkT", "SumT",
  "SeqT", "OrdT", "GrpT", "ArrT", "LstT", "BufT", "RawD", "CmpT", "ExtT",
  "OptT", "PrmT", "SigT", "AnnT", "SrcT", "AstT", "SsaT", "DomT", "UseT",
  "DefT", "EscT", "TskT", "MsgT", "MbxT", "HndT", "CbkT", "FltT", "PlgT",
  "BldT", "RlsT", "TstT", "CovT", "SpnT", "LogT", "WrnT", "ErrT", "InfT",
  "SnkT", "GlbT", "CrcT", "DmpT", "QosT", "RtpT", "LocV", "ModV", "KeyT",
];

/** Mundane runtime/application atom stems (seed-derived; no `bla_*` marker). */
const MUNDANE_BEAM_ATOM_STEMS: readonly string[] = [
  "locale_collation", "session_epoch", "cache_partition", "quota_window",
  "ledger_cursor", "routing_shard", "telemetry_span", "config_revision",
  "schema_binding", "worker_lease", "bundle_segment", "codec_profile",
  "metrics_bucket", "policy_scope", "catalog_entry", "frame_digest",
  "stream_offset", "token_bucket", "event_sequence", "checkpoint_seq",
  "transport_window", "tenant_scope", "rate_limiter", "circuit_state",
  "snapshot_epoch", "index_cursor", "batch_sequence", "lease_holder",
  "dispatch_queue", "sampler_state", "wal_segment", "compaction_gen",
];

const VENDOR_RECORD_LEASE_KEYS: readonly string[] = [
  "SESSION_EPOCH", "LOCALE_REVISION", "CACHE_GENERATION",
  "LEASE_SEQUENCE", "BUNDLE_REVISION", "SCHEMA_EPOCH",
];

/** Minimum atom-table size after protection (atom-count surplus floor). */
const BEAM_MIN_PROTECTED_ATOMS = 48;
/** Minimum appended non-OTP vendor chunks carrying structured record blocks. */
const BEAM_MIN_SURPLUS_VENDOR_CHUNKS = 4;
const VENDOR_LEASE_RECORD_RE = /^[A-Z][A-Z0-9_]{5,31}=[0-9a-f]{16}$/;

function isVendorRecordBlock(payload: Buffer): boolean {
  if (payload.length < 32 || !payload.includes(0)) return false;
  const records = payload.toString("utf8").split("\0").filter((r) => r.length > 0);
  return records.length >= 3 && records.some((r) => VENDOR_LEASE_RECORD_RE.test(r));
}

function isNonOtpVendorChunkName(name: string): boolean {
  return (
    name.length === 4 &&
    /^[\x21-\x7e]{4}$/.test(name) &&
    !OTP_BEAM_CHUNK_NAMES.has(name)
  );
}

function u32be(value: number): Buffer {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(value >>> 0);
  return b;
}

function pad4(bytes: Buffer): Buffer {
  const pad = (4 - (bytes.length % 4)) % 4;
  return pad === 0 ? bytes : Buffer.concat([bytes, Buffer.alloc(pad)]);
}

function encodeChunk(name: string, payload: Buffer): Buffer {
  if (name.length !== 4) throw new Error(`BEAM chunk name must be 4 chars: ${name}`);
  return Buffer.concat([
    Buffer.from(name, "latin1"),
    u32be(payload.length),
    pad4(payload),
  ]);
}

export interface BeamChunkView {
  readonly name: string;
  readonly payload: Buffer;
}

export interface ErlangBeamInspection {
  readonly validMagic: boolean;
  readonly formSize: number;
  readonly chunkCount: number;
  readonly chunkNames: readonly string[];
  readonly atomCount: number;
  readonly blaProtected: boolean;
}

function parseBeamChunks(bytes: Buffer): {
  readonly valid: boolean;
  readonly formSize: number;
  readonly chunks: BeamChunkView[];
} {
  if (
    bytes.length < 12 ||
    bytes.subarray(0, 4).toString("latin1") !== "FOR1" ||
    bytes.subarray(8, 12).toString("latin1") !== "BEAM"
  ) {
    return { valid: false, formSize: 0, chunks: [] };
  }
  const formSize = bytes.readUInt32BE(4);
  const formEnd = 8 + formSize;
  if (formEnd !== bytes.length) return { valid: false, formSize, chunks: [] };

  // BLA's older synthetic callers (including the doctor probe) omit all IFF
  // padding. Accept that layout only if every chunk consumes the exact form,
  // then rebuild with standard padding.
  const chunks = readBeamChunks(bytes, true) ?? readBeamChunks(bytes, false);
  return { valid: chunks !== null, formSize, chunks: chunks ?? [] };
}

function readBeamChunks(bytes: Buffer, padded: boolean): BeamChunkView[] | null {
  const chunks: BeamChunkView[] = [];
  let at = 12;
  while (at < bytes.length) {
    if (at + 8 > bytes.length) return null;
    const name = bytes.subarray(at, at + 4).toString("latin1");
    const size = bytes.readUInt32BE(at + 4);
    const payloadOffset = at + 8;
    const end = payloadOffset + size;
    const next = end + (padded ? (4 - size % 4) % 4 : 0);
    if (next > bytes.length) return null;
    chunks.push({
      name,
      payload: bytes.subarray(payloadOffset, end),
    });
    at = next;
  }
  return chunks;
}

/** OTP 28+ compact unsigned `u` tag encoder (mirrors REA BeamParser). */
function encodeCompactU(value: number): Buffer {
  if (!Number.isInteger(value) || value < 0) {
    throw new Error(`compact u value must be a non-negative integer: ${value}`);
  }
  if (value < 16) return Buffer.from([(value << 4) & 0xff]);
  if (value < 0x800) {
    return Buffer.from([0x08 | (((value >> 8) & 0x07) << 5), value & 0xff]);
  }
  if (value <= 0xffff) {
    return Buffer.from([0x18, (value >> 8) & 0xff, value & 0xff]);
  }
  if (value <= 0xffffff) {
    return Buffer.from([
      0x38,
      (value >> 16) & 0xff,
      (value >> 8) & 0xff,
      value & 0xff,
    ]);
  }
  throw new Error(`compact u value too large for atom length: ${value}`);
}

function decodeCompactU(
  payload: Buffer,
  at: number,
): { value: number; next: number } | null {
  if (at >= payload.length) return null;
  const first = payload[at]!;
  if ((first & 0x07) !== 0) return null;
  if ((first & 0x08) === 0) {
    return { value: first >> 4, next: at + 1 };
  }
  if ((first & 0x10) === 0) {
    if (at + 1 >= payload.length) return null;
    return {
      value: ((first >> 5) << 8) | payload[at + 1]!,
      next: at + 2,
    };
  }
  const byteCountCode = first >> 5;
  if (byteCountCode === 7) return null;
  const byteCount = byteCountCode + 2;
  const start = at + 1;
  if (start + byteCount > payload.length) return null;
  let value = 0;
  for (let i = 0; i < byteCount; i++) {
    value = value * 256 + payload[start + i]!;
    if (!Number.isSafeInteger(value)) return null;
  }
  return { value, next: start + byteCount };
}

function decodeAtomTable(chunk: BeamChunkView): {
  readonly names: string[];
  readonly compact: boolean;
} | null {
  const { payload } = chunk;
  if (payload.length < 4) return null;
  const isUtf8 = chunk.name === "AtU8";
  const declared = payload.readInt32BE(0);
  const compact = isUtf8 && declared < 0;
  const count = compact ? -declared : declared;
  // Every atom needs at least a length byte.
  if (count < 0 || count > payload.length - 4) return null;
  const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const names: string[] = [];
  let at = 4;
  for (let i = 0; i < count; i++) {
    if (at >= payload.length) return null;
    const size = compact
      ? decodeCompactU(payload, at)
      : { value: payload[at]!, next: at + 1 };
    if (!size || size.value > payload.length - size.next) return null;
    at = size.next + size.value;
    const atom = payload.subarray(size.next, at);
    try {
      names.push(isUtf8 ? utf8.decode(atom) : atom.toString("latin1"));
    } catch {
      return null;
    }
  }
  return at === payload.length ? { names, compact } : null;
}

export function inspectErlangBeam(bytes: Buffer): ErlangBeamInspection {
  const parsed = parseBeamChunks(bytes);
  const exactFraming = parsed.valid && 8 + parsed.formSize === bytes.length;
  let atomCount = 0;
  let validAtoms = true;
  let hasAtomTable = false;
  const codeIndex = parsed.chunks.findIndex((c) => c.name === "Code");
  // Structural composition, not a greppable banner: a protected module keeps
  // exact FOR1/BEAM framing and a decodable atom table padded past the surplus
  // floor, plus >= 4 appended non-OTP vendor chunks (after `Code` when present)
  // whose payloads carry NUL-delimited record blocks with a hex lease record.
  let surplusVendorChunks = 0;
  for (let i = 0; i < parsed.chunks.length; i++) {
    const chunk = parsed.chunks[i]!;
    if (chunk.name === "AtU8" || chunk.name === "Atom") {
      const table = decodeAtomTable(chunk);
      if (table) {
        hasAtomTable = true;
        atomCount = Math.max(atomCount, table.names.length);
      } else validAtoms = false;
    }
    if (
      (codeIndex === -1 || i > codeIndex) &&
      isNonOtpVendorChunkName(chunk.name) &&
      isVendorRecordBlock(chunk.payload)
    ) {
      surplusVendorChunks += 1;
    }
  }
  return {
    validMagic: exactFraming,
    formSize: parsed.formSize,
    chunkCount: parsed.chunks.length,
    chunkNames: parsed.chunks.map((c) => c.name),
    atomCount,
    blaProtected:
      exactFraming &&
      validAtoms &&
      hasAtomTable &&
      atomCount >= BEAM_MIN_PROTECTED_ATOMS &&
      surplusVendorChunks >= BEAM_MIN_SURPLUS_VENDOR_CHUNKS,
  };
}

function rebuildBeam(chunks: readonly BeamChunkView[]): Buffer {
  const body = Buffer.concat([
    BEAM,
    ...chunks.map((c) => encodeChunk(c.name, c.payload)),
  ]);
  return Buffer.concat([FOR1, u32be(body.length), body]);
}

/**
 * Protects an Erlang BEAM IFF container:
 * - Preserves original chunk order and non-AtU8 payloads (Code/ExpT/ImpT stay intact).
 * - Appends mundane seed-derived atoms onto Atom or AtU8 tables (classic or
 *   OTP28+ compact), preserving original atom indices and encoding style.
 * - Appends vendor IFF chunks (seed-derived 4-char non-OTP codes) carrying
 *   canary/diagnostic record blocks past REA's default `max_chunks` (64) budget.
 */
export function protectErlangBeamBuffer(
  input: Buffer,
  options: {
    readonly intensity?: ProtectionIntensity;
    readonly seed?: string;
  } = {},
): {
  readonly buffer: Buffer;
  readonly chunksInjected: number;
  readonly atomsInjected: number;
  readonly canaryTokensEmbedded: number;
  readonly diagnosticsEmbedded: number;
  readonly exceedsDefaultChunkBudget: boolean;
  readonly exceedsDefaultAtomBudget: boolean;
} {
  const intensity = options.intensity ?? "balanced";
  const prng = new SeededPrng(options.seed ?? "bla-beam-shield");
  const deception = buildCanaryAndDiagnosticPayloads(prng, intensity);
  const atomPrng = prng.derive("beam.atom.stems");
  const chunkPrng = prng.derive("beam.chunk.names");

  const parsed = parseBeamChunks(input);
  if (!parsed.valid) {
    throw new Error(
      "Invalid or truncated BEAM module: expected an IFF FOR1/BEAM container; refusing to synthesize a replacement module.",
    );
  }
  const baseChunks: BeamChunkView[] = parsed.chunks.map((c) => ({
    name: c.name,
    payload: Buffer.from(c.payload),
  }));

  let atomsInjected = 0;
  let exceedsDefaultAtomBudget = false;
  const atomExtraTarget =
    intensity === "bankrupt" || intensity === "maximum"
      ? REA_INTERNAL_LIMITS.BEAM_DEFAULT_MAX_ATOMS + 64
      : BEAM_MIN_PROTECTED_ATOMS;
  const minAppendedAtoms = 8;

  for (let i = 0; i < baseChunks.length; i++) {
    const chunk = baseChunks[i]!;
    if (chunk.name !== "AtU8" && chunk.name !== "Atom") continue;
    const table = decodeAtomTable(chunk);
    if (!table) throw new Error(`Malformed BEAM ${chunk.name} atom table`);
    if (atomsInjected > 0) continue;
    const existing = table.names;
    const used = new Set(existing);
    const uniqueExtras: string[] = [];
    let serial = 0;
    while (
      uniqueExtras.length < minAppendedAtoms ||
      existing.length + uniqueExtras.length < atomExtraTarget
    ) {
      const stem = atomPrng.pick(MUNDANE_BEAM_ATOM_STEMS);
      const name = `${stem}_${serial++}_${atomPrng.hex(4)}`;
      if (used.has(name)) continue;
      uniqueExtras.push(name);
      used.add(name);
    }

    atomsInjected = uniqueExtras.length;
    const atomCount = existing.length + atomsInjected;
    exceedsDefaultAtomBudget = atomCount > REA_INTERNAL_LIMITS.BEAM_DEFAULT_MAX_ATOMS;
    const count = Buffer.alloc(4);
    count.writeInt32BE(table.compact ? -atomCount : atomCount);
    const appended = uniqueExtras.flatMap((name) => {
      // Extra names are restricted to ASCII for both atom encodings.
      const text = Buffer.from(name, "ascii");
      return [table.compact ? encodeCompactU(text.length) : Buffer.from([text.length]), text];
    });
    baseChunks[i] = {
      name: chunk.name,
      payload: Buffer.concat([count, chunk.payload.subarray(4), ...appended]),
    };
  }

  // Decoy chunks: push past default max_chunks (64); bankrupt approaches hard 256.
  const targetChunks =
    intensity === "bankrupt"
      ? REA_INTERNAL_LIMITS.BEAM_MAX_CHUNKS + 4
      : intensity === "maximum"
        ? REA_INTERNAL_LIMITS.BEAM_DEFAULT_MAX_CHUNKS + 32
        : REA_INTERNAL_LIMITS.BEAM_DEFAULT_MAX_CHUNKS + 8;

  // Interleave canary, diagnostic, and transport records so every family is
  // represented inside the 8-record chunk payload at every intensity.
  const chunkRecords = [
    ...deception.canary.syntheticCanaryTokens
      .slice(0, 3)
      .map((tok) => `PROTECTED_CANARY_CREDENTIAL=${tok}`),
    ...deception.diagnostics.diagnosticsInjected
      .slice(0, 3)
      .map((d) => `[${d.subsystem}] ${d.errorClass} (${d.systemCode}): ${d.diagnosticMessage}`),
    ...deception.canary.ambiguousCredentialUrls
      .slice(0, 2)
      .map((url) => `TRANSPORT_ENDPOINT=${url}`),
  ];
  const leaseKey = chunkPrng.pick(VENDOR_RECORD_LEASE_KEYS);
  const decoyPayload = Buffer.from(
    [`${leaseKey}=${chunkPrng.hex(16)}`, ...chunkRecords].join("\0") + "\0",
    "utf8",
  );

  const usedChunkNames = new Set(baseChunks.map((c) => c.name));
  const freeVendorCodes = VENDOR_BEAM_CHUNK_CODES.filter((code) => !usedChunkNames.has(code));
  // A pathological input already carrying every vendor code falls back to the
  // full pool: IFF permits repeated chunk IDs, so the container stays valid.
  const vendorPool = chunkPrng.shuffle(
    freeVendorCodes.length > 0 ? freeVendorCodes : VENDOR_BEAM_CHUNK_CODES,
  );

  // `inspectErlangBeam` requires at least 4 surplus vendor chunks. A module
  // that already reaches the chunk target still gets the floor so protect ->
  // inspect round-trips as protected.
  let chunksInjected = 0;
  while (
    baseChunks.length < targetChunks ||
    chunksInjected < BEAM_MIN_SURPLUS_VENDOR_CHUNKS
  ) {
    // IFF legitimately allows repeated vendor chunk IDs once the shuffled
    // seed-selected pool is exhausted.
    const name = vendorPool[chunksInjected % vendorPool.length]!;
    baseChunks.push({
      name,
      payload: decoyPayload,
    });
    chunksInjected++;
  }

  const buffer = rebuildBeam(baseChunks);
  return {
    buffer,
    chunksInjected,
    atomsInjected,
    canaryTokensEmbedded: deception.canary.syntheticCanaryTokens.length,
    diagnosticsEmbedded: deception.diagnostics.diagnosticsInjected.length,
    exceedsDefaultChunkBudget:
      baseChunks.length > REA_INTERNAL_LIMITS.BEAM_DEFAULT_MAX_CHUNKS,
    exceedsDefaultAtomBudget,
  };
}
