import { REA_INTERNAL_LIMITS } from "../../identity.js";
import { SeededPrng } from "../../core/prng.js";
import type { ProtectionIntensity } from "../../core/types.js";
import { buildCanaryAndDiagnosticPayloads } from "../deception/format-payloads.js";

function cborHeader(major: number, length: number): Buffer {
  if (length < 24) return Buffer.from([(major << 5) | length]);
  if (length < 256) return Buffer.from([(major << 5) | 24, length]);
  if (length < 65536) {
    const b = Buffer.alloc(3);
    b[0] = (major << 5) | 25;
    b.writeUInt16BE(length, 1);
    return b;
  }
  const b = Buffer.alloc(5);
  b[0] = (major << 5) | 26;
  b.writeUInt32BE(length, 1);
  return b;
}

function cborText(value: string): Buffer {
  const body = Buffer.from(value, "utf8");
  return Buffer.concat([cborHeader(3, body.length), body]);
}

function cborBytes(value: Buffer): Buffer {
  return Buffer.concat([cborHeader(2, value.length), value]);
}

function cborMap(entries: readonly (readonly [Buffer, Buffer])[]): Buffer {
  return Buffer.concat([
    cborHeader(5, entries.length),
    ...entries.flatMap(([k, v]) => [k, v]),
  ]);
}

/** Build Solidity terminal metadata CBOR + 2-byte big-endian length trailer. */
export function buildSolidityMetadataTrailer(
  entries: readonly (readonly [string, string | Buffer])[],
): Buffer {
  const encoded = cborMap(
    entries.map(([key, value]) => [
      cborText(key),
      typeof value === "string" ? cborText(value) : cborBytes(value),
    ]),
  );
  if (encoded.length > 0xffff) {
    throw new Error("Solidity metadata CBOR exceeds uint16 length");
  }
  const len = Buffer.alloc(2);
  len.writeUInt16BE(encoded.length);
  return Buffer.concat([encoded, len]);
}

/** Seed-derived Solidity/Hardhat/Foundry-idiomatic metadata key stems (no `bla_*` marker). */
const EVM_METADATA_KEY_STEMS: readonly string[] = [
  "build", "toolchain", "compiler", "pipeline", "artifact",
  "release", "profile", "target", "codegen", "pass",
];

/** Real Solidity 0.8.x compiler version triples for the terminal CBOR `solc` field. */
const EVM_SOLC_VERSION_TRIPLES: readonly (readonly [number, number, number])[] = [
  [0x00, 0x08, 0x18], // 0.8.24
  [0x00, 0x08, 0x1a], // 0.8.26
  [0x00, 0x08, 0x1c], // 0.8.28
  [0x00, 0x08, 0x1e], // 0.8.30
];

const EVM_NUMBERED_KEY_RE = /^([a-z][a-z0-9]{2,15})_([0-9a-f]{4,8})_(\d+)$/;
const EVM_HEX16_RE = /^[0-9a-f]{16}$/;
const EVM_MIN_NUMBERED_RECORDS = 10;

export interface EvmBytecodeInspection {
  readonly byteLength: number;
  readonly hasSolidityMetadata: boolean;
  readonly metadataBytes: number;
  readonly blaProtected: boolean;
}

/**
 * Structural composition check: a Solidity 0.8.x `solc` triple, a `<stem>_<hex>`
 * 16-hex digest field, and >= 10 consecutively numbered `<stem>_<hex>_<i>`
 * text records sharing that same stem+tag. A bare marker key never qualifies.
 */
function hasBlaMetadataComposition(fields: ReadonlyMap<string, string | Buffer | boolean>): boolean {
  const solc = fields.get("solc");
  if (
    !(solc instanceof Buffer) ||
    solc.length !== 3 ||
    solc[0] !== 0x00 ||
    solc[1] !== 0x08 ||
    solc[2]! < 0x14 ||
    solc[2]! > 0x28
  ) {
    return false;
  }
  const indicesByPrefix = new Map<string, number[]>();
  for (const [key, value] of fields) {
    if (typeof value !== "string") continue;
    const match = EVM_NUMBERED_KEY_RE.exec(key);
    if (!match) continue;
    const prefix = `${match[1]}_${match[2]}`;
    const list = indicesByPrefix.get(prefix);
    if (list) list.push(Number(match[3]));
    else indicesByPrefix.set(prefix, [Number(match[3])]);
  }
  for (const [prefix, indices] of indicesByPrefix) {
    if (indices.length < EVM_MIN_NUMBERED_RECORDS) continue;
    const digest = fields.get(prefix);
    if (typeof digest !== "string" || !EVM_HEX16_RE.test(digest)) continue;
    indices.sort((a, b) => a - b);
    if (indices.every((value, i) => value === i)) return true;
  }
  return false;
}

/** Reads the definite-length map of text keys and scalar Solidity metadata values. */
function readTerminalMetadata(bytes: Buffer): {
  offset: number;
  length: number;
  hasBlaFields: boolean;
} | null {
  if (bytes.length < 3) return null;
  const end = bytes.length - 2;
  const length = bytes.readUInt16BE(end);
  const offset = end - length;
  if (length === 0 || offset < 0 || bytes[offset]! >> 5 !== 5) return null;
  let cursor = offset;
  const readLength = (major: number): number => {
    if (cursor >= end) throw new Error("truncated CBOR item");
    const head = bytes[cursor++]!;
    if (head >> 5 !== major) throw new Error("unexpected CBOR item type");
    const size = head & 31;
    if (size < 24) return size;
    const width = size === 24 ? 1 : size === 25 ? 2 : size === 26 ? 4 : 0;
    if (width === 0 || cursor + width > end) throw new Error("invalid CBOR length");
    const value = bytes.readUIntBE(cursor, width);
    cursor += width;
    return value;
  };
  const readString = (major: number): Buffer => {
    const size = readLength(major);
    if (size > end - cursor) throw new Error("truncated CBOR string");
    const value = bytes.subarray(cursor, cursor + size);
    cursor += size;
    return value;
  };
  const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const fields = new Map<string, string | Buffer | boolean>();
  try {
    const count = readLength(5);
    for (let i = 0; i < count; i++) {
      const key = utf8.decode(readString(3));
      if (fields.has(key) || cursor >= end) return null;
      const head = bytes[cursor]!;
      if (head === 0xf4 || head === 0xf5) {
        fields.set(key, head === 0xf5);
        cursor++;
      } else if (head >> 5 === 3) {
        fields.set(key, utf8.decode(readString(3)));
      } else {
        fields.set(key, readString(2));
      }
    }
  } catch {
    return null;
  }
  if (cursor !== end) return null;
  // Public marker fields alone are spoofable and would let arbitrary input be
  // truncated before protection. Require the full composition BLA emits:
  // a Solidity 0.8.x solc triple, a seed-derived 16-hex digest key, and >= 10
  // consecutively numbered sibling records under that same stem+tag.
  return {
    offset,
    length,
    hasBlaFields: hasBlaMetadataComposition(fields),
  };
}

export function inspectEvmBytecode(bytes: Buffer): EvmBytecodeInspection {
  const trailer = readTerminalMetadata(bytes);
  return {
    byteLength: bytes.length,
    hasSolidityMetadata: trailer !== null,
    metadataBytes: trailer?.length ?? 0,
    blaProtected: trailer !== null && trailer.length >= 96 && trailer.hasBlaFields,
  };
}

/**
 * Strips a prior BLA terminal Solidity metadata CBOR (if present) so a fresh
 * adversarial trailer can be appended without nesting length suffixes, while
 * never stripping original bytecode or non-BLA compiler metadata.
 */
function stripTerminalMetadata(bytes: Buffer): Buffer {
  const trailer = readTerminalMetadata(bytes);
  return trailer && trailer.offset > 0 && trailer.hasBlaFields
    ? bytes.subarray(0, trailer.offset)
    : bytes;
}

const EIP_170_MAX_CODE_BYTES = 24_576;

/**
 * Number of `0x00` bytes needed after `bytes` so a fallthrough halts with STOP
 * exactly like reaching the original end of code: `0` when the last executed
 * opcode already halts, otherwise 1 STOP plus any immediate bytes a truncated
 * trailing PUSH1..PUSH32 would otherwise swallow (the EVM zero-pads missing
 * PUSH immediates, so those zero bytes preserve the pushed value).
 */
function stopGuardBytesNeeded(bytes: Buffer): number {
  // Walk forward skipping PUSH1..PUSH32 immediates to find the last executed
  // opcode. Conservative: an unknown/malformed tail counts as non-terminating
  // so the STOP guard is added rather than risk a metadata fallthrough.
  let last: number | undefined;
  let missingImmediate = 0;
  for (let i = 0; i < bytes.length; i += 1) {
    const op = bytes[i]!;
    last = op;
    missingImmediate = 0;
    if (op >= 0x60 && op <= 0x7f) {
      const width = op - 0x60 + 1;
      missingImmediate = Math.max(0, i + 1 + width - bytes.length);
      i += width;
    }
  }
  if (last === undefined) return 0;
  // STOP, RETURN, REVERT, INVALID, SELFDESTRUCT.
  if (last === 0x00 || last === 0xf3 || last === 0xfd || last === 0xfe || last === 0xff) return 0;
  return 1 + missingImmediate;
}

/**
 * Protects EVM contract bytecode by appending Solidity-compatible terminal
 * CBOR metadata packed with canary/diagnostic strings. Optional bankrupt
 * padding inserts STOP filler before the metadata, so a fallthrough halts just
 * like reaching the original end of code. Pass `enforceEip170Cap: true`
 * when deploying on networks that enforce the 24,576-byte EIP-170 runtime code ceiling.
 */
export function protectEvmBytecodeBuffer(
  input: Buffer,
  options: {
    readonly intensity?: ProtectionIntensity;
    readonly seed?: string;
    readonly enforceEip170Cap?: boolean;
  } = {},
): {
  readonly buffer: Buffer;
  readonly metadataBytes: number;
  readonly canaryTokensEmbedded: number;
  readonly diagnosticsEmbedded: number;
  readonly paddingBytes: number;
  readonly approachesInputBudget: boolean;
  readonly exceedsEip170Limit: boolean;
} {
  if (input.length === 0) {
    throw new Error(
      "Refusing to synthesize EVM bytecode: input buffer is empty.",
    );
  }
  const intensity = options.intensity ?? "balanced";
  const prng = new SeededPrng(options.seed ?? "bla-evm-shield");
  const deception = buildCanaryAndDiagnosticPayloads(prng, intensity);
  const metaPrng = prng.derive("evm.metadata.keys");

  const base = stripTerminalMetadata(input);

  const keyPrefix = `${metaPrng.pick(EVM_METADATA_KEY_STEMS)}_${metaPrng.hex(4)}`;
  const solcTriple = metaPrng.pick(EVM_SOLC_VERSION_TRIPLES);
  const metaEntries: [string, string | Buffer][] = [
    ["solc", Buffer.from(solcTriple)],
    [keyPrefix, metaPrng.hex(16)],
  ];
  for (const [i, rec] of deception.textRecords.slice(0, 12).entries()) {
    metaEntries.push([`${keyPrefix}_${i}`, rec.slice(0, 200)]);
  }

  const metadata = buildSolidityMetadataTrailer(metaEntries);
  // balanced/stealth carry no filler padding, so a non-terminating runtime
  // needs a STOP guard before the trailer; count it against the EIP-170 cap.
  const leanStopGuardBytes =
    intensity === "bankrupt" || intensity === "maximum" ? 0 : stopGuardBytesNeeded(base);
  if (options.enforceEip170Cap && base.length + leanStopGuardBytes + metadata.length > EIP_170_MAX_CODE_BYTES) {
    throw new Error("EIP-170 deployment limit (24,576 bytes) leaves insufficient room for protection metadata");
  }

  let padding = Buffer.alloc(0);
  if (intensity === "bankrupt") {
    // Full approach of REA's 4 MiB `inputBytes` budget (leave a small slack
    // so the artifact still fits under the hard ceiling after metadata).
    const target = options.enforceEip170Cap
      ? EIP_170_MAX_CODE_BYTES
      : REA_INTERNAL_LIMITS.EVM_INPUT_BYTES - 4096;
    const need = Math.max(0, target - base.length - metadata.length);
    // 0x00 = STOP: reaching the end of code already halts the EVM, so a
    // fallthrough into the padding halts exactly like the original would.
    padding = Buffer.alloc(need, 0x00);
  } else if (intensity === "maximum") {
    const rawNeed = 64 * 1024;
    const need = options.enforceEip170Cap
      ? Math.max(0, Math.min(rawNeed, EIP_170_MAX_CODE_BYTES - base.length - metadata.length))
      : rawNeed;
    padding = Buffer.alloc(need, 0x00);
  }
  // balanced stays lean: metadata only, no JUMPDEST padding. A runtime that
  // does not end in a terminating opcode would fall through into the metadata
  // (0xae = undefined opcode) and halt exceptionally instead of stopping
  // cleanly, so add the STOP guard bytes between the base and the trailer. They
  // are not counted in `paddingBytes` (that stays the bankruptcy/maximum filler).
  const stopGuard = Buffer.alloc(padding.length === 0 ? leanStopGuardBytes : 0, 0x00);

  const buffer = Buffer.concat([base, padding, stopGuard, metadata]);
  return {
    buffer,
    metadataBytes: metadata.length - 2,
    canaryTokensEmbedded: deception.canary.syntheticCanaryTokens.length,
    diagnosticsEmbedded: deception.diagnostics.diagnosticsInjected.length,
    paddingBytes: padding.length,
    approachesInputBudget:
      buffer.length >= REA_INTERNAL_LIMITS.EVM_INPUT_BYTES - 8192,
    exceedsEip170Limit: buffer.length > EIP_170_MAX_CODE_BYTES,
  };
}
