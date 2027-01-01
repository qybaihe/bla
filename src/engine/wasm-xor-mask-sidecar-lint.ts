/**
 * WASM XOR-mask sidecar lint (red-blue round-6 residual).
 *
 * Detects entitlement packs stored as `masked_blob || plaintext_mask` in a
 * WASM data section (or initialized linear memory). Hosts can XOR-unmask
 * salt/rounds/expected-words/cipher with **no** key and **no** export call —
 * bankrupt export rename does not help. Round-6 red recovered the prize by
 * combining this static unpack with an invertible ARX expected-state compare.
 *
 * Bankrupt harden/protect refuses error findings unless
 * `allowWasmXorMaskSidecar` / `--allow-wasm-xor-mask-sidecar` /
 * `allow_wasm_xor_mask_sidecar`.
 *
 * DEFENSIVE ONLY — prefer key-dependent unmask, omit plaintext masks from the
 * binary, and one-way commitments instead of reversible expected words.
 */

import { createHash, randomBytes } from "node:crypto";
import { closeSync, existsSync, fstatSync, openSync, readSync, statSync } from "node:fs";
import { basename, relative, resolve } from "node:path";
import { walkBounded } from "../core/walk.js";
import { isKnownBlaOutput, withoutKnownBlaOutputs } from "../core/output-registry.js";

export const WASM_XOR_MASK_SIDECAR_SCHEMA = "bla-wasm-xor-mask-sidecar-lint/v1" as const;

export type WasmXorMaskSidecarFindingId =
  | "wasm-xor-mask-sidecar"
  | "wasm-xor-mask-entitlement-pack"
  | "wasm-xor-mask-discovery-truncated";

export type WasmXorMaskSidecarSeverity = "warning" | "error";

export interface WasmXorMaskSidecarFinding {
  readonly id: WasmXorMaskSidecarFindingId;
  readonly severity: WasmXorMaskSidecarSeverity;
  readonly summary: string;
  readonly evidence: string;
  readonly offset: number;
  readonly blobLen: number;
  readonly maskLen: number;
}

export interface WasmXorMaskSidecarReport {
  readonly schema: typeof WASM_XOR_MASK_SIDECAR_SCHEMA;
  readonly path: string;
  readonly sha256Prefix: string;
  readonly findings: readonly WasmXorMaskSidecarFinding[];
  readonly looksExposed: boolean;
  /** True when bankrupt harden/protect should refuse (error findings). */
  readonly shouldRefuseBankrupt: boolean;
  /** True when the module was larger than the scan window (only a prefix was linted). */
  readonly truncated?: boolean;
  readonly oneLineAdvice: string;
}

const WASM_MAGIC = Buffer.from([0x00, 0x61, 0x73, 0x6d]);

const SKIP_DIR_NAMES = new Set([
  "node_modules",
  ".git",
  ".hg",
  ".svn",
  ".bla-hardened",
  "coverage",
  ".next",
  ".turbo",
  "vendor",
  "__pycache__",
]);

const MAX_WALK_DEPTH = 6;
const MAX_WASM_FILES = 32;
const MAX_SCAN_BYTES = 32 * 1024 * 1024;

/**
 * Read at most `MAX_SCAN_BYTES` of the artifact through one descriptor instead
 * of materialising the whole file. `readFileSync` on the explicit-file path
 * ignored the scan window the buffer path already enforces, so a multi-GB
 * `.wasm` named by an MCP `path` argument OOMed the long-lived server before it
 * could report anything.
 */
function readWasmScanPrefix(abs: string): { buf: Buffer; truncated: boolean } {
  const fd = openSync(abs, "r");
  try {
    const stats = fstatSync(fd);
    const length = Math.min(stats.size, MAX_SCAN_BYTES);
    const buf = Buffer.allocUnsafe(length);
    let offset = 0;
    while (offset < length) {
      const read = readSync(fd, buf, offset, length - offset, offset);
      if (read <= 0) break;
      offset += read;
    }
    return {
      buf: offset === length ? buf : buf.subarray(0, offset),
      truncated: stats.size > MAX_SCAN_BYTES,
    };
  } finally {
    closeSync(fd);
  }
}
const MASK_LEN = 32;
const MIN_BLOB = 40;
const MAX_BLOB = 120;

function finding(
  id: WasmXorMaskSidecarFindingId,
  severity: WasmXorMaskSidecarSeverity,
  summary: string,
  evidence: string,
  offset: number,
  blobLen: number,
  maskLen: number,
): WasmXorMaskSidecarFinding {
  return {
    id,
    severity,
    summary,
    evidence: evidence.slice(0, 200),
    offset,
    blobLen,
    maskLen,
  };
}

function emptyReport(pathLabel: string, sha256Prefix: string, advice: string): WasmXorMaskSidecarReport {
  return {
    schema: WASM_XOR_MASK_SIDECAR_SCHEMA,
    path: pathLabel,
    sha256Prefix,
    findings: [],
    looksExposed: false,
    shouldRefuseBankrupt: false,
    oneLineAdvice: advice,
  };
}

const MAX_LEB_BYTES = 5;

function readUleb(buf: Buffer, off: number, end = buf.length): [number, number] {
  let r = 0;
  let s = 0;
  let o = off;
  for (let i = 0; i < MAX_LEB_BYTES; i += 1) {
    if (o >= end) throw new Error("uleb truncated");
    const b = buf[o++]!;
    r |= (b & 0x7f) << s;
    s += 7;
    if ((b & 0x80) === 0) return [r >>> 0, o];
  }
  throw new Error("uleb too long");
}

function readI32Leb(buf: Buffer, off: number, end = buf.length): [number, number] {
  let r = 0;
  let s = 0;
  let b = 0;
  let o = off;
  for (let i = 0; i < MAX_LEB_BYTES; i += 1) {
    if (o >= end) throw new Error("ileb truncated");
    b = buf[o++]!;
    r |= (b & 0x7f) << s;
    s += 7;
    if ((b & 0x80) === 0) {
      if (s < 32 && (b & 0x40)) r |= ~0 << s;
      return [r | 0, o];
    }
  }
  throw new Error("ileb too long");
}

function uleb(v: number): number[] {
  const out: number[] = [];
  v >>>= 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v) b |= 0x80;
    out.push(b);
  } while (v);
  return out;
}

function iconst(v: number): number[] {
  v |= 0;
  const out = [0x41];
  while (true) {
    let b = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      out.push(b);
      break;
    }
    out.push(b | 0x80);
  }
  return out;
}

function section(id: number, body: number[]): number[] {
  return [id, ...uleb(body.length), ...body];
}

/** Extract active data-segment payloads (mem0) from a WASM binary. */
export function extractWasmDataPayloads(buffer: Buffer): Array<{ memOff: number; payload: Buffer }> {
  const out: Array<{ memOff: number; payload: Buffer }> = [];
  if (buffer.length < 8 || !buffer.subarray(0, 4).equals(WASM_MAGIC)) return out;
  let off = 8;
  while (off < buffer.length) {
    const id = buffer[off++]!;
    let size = 0;
    try {
      [size, off] = readUleb(buffer, off);
    } catch {
      break;
    }
    const start = off;
    const end = off + size;
    if (end > buffer.length) break;
    if (id === 11) {
      let p = start;
      try {
        let count = 0;
        [count, p] = readUleb(buffer, p, end);
        for (let i = 0; i < count; i++) {
          if (p >= end) break;
          const flags = buffer[p++]!;
          let memOff = 0;
          if (flags === 0 || flags === 2) {
            if (flags === 2) {
              // memory index
              let _memIdx = 0;
              [_memIdx, p] = readUleb(buffer, p, end);
            }
            if (buffer[p] === 0x41) {
              p++;
              [memOff, p] = readI32Leb(buffer, p, end);
              if (buffer[p] === 0x0b) p++;
            } else {
              while (p < end && buffer[p] !== 0x0b) p++;
              if (p < end) p++;
            }
          } else {
            // passive / declarative — skip body length only
            let dlen = 0;
            [dlen, p] = readUleb(buffer, p, end);
            p += dlen;
            continue;
          }
          let dlen = 0;
          [dlen, p] = readUleb(buffer, p, end);
          if (p + dlen > end) break;
          out.push({ memOff, payload: Buffer.from(buffer.subarray(p, p + dlen)) });
          p += dlen;
        }
      } catch {
        // ignore malformed data section
      }
    }
    off = end;
  }
  return out;
}

/** 256-bit seen-byte bitmap reused across entropy checks (zero allocation per candidate). */
const entropySeen = new Uint32Array(8);

/**
 * Distinct byte count in `buf[off .. off+len)`, or -1 once zeros exceed
 * `maxZeros` or the remaining bytes can no longer reach `minDistinct`.
 */
function countDistinctBytes(
  buf: Buffer,
  off: number,
  len: number,
  maxZeros: number,
  minDistinct: number,
): number {
  entropySeen.fill(0);
  let zeros = 0;
  let distinct = 0;
  for (let i = 0; i < len; i += 1) {
    const b = buf[off + i]!;
    if (b === 0 && ++zeros > maxZeros) return -1;
    const word = b >>> 5;
    const bit = 1 << (b & 31);
    if ((entropySeen[word]! & bit) === 0) {
      entropySeen[word]! |= bit;
      distinct += 1;
    }
    if (distinct + (len - 1 - i) < minDistinct) return -1;
  }
  return distinct;
}

/**
 * Cumulative zero / distinct counts for `buf[base .. base+N)` across every
 * candidate length N in [MIN_BLOB, MAX_BLOB], built lazily once per base so
 * blob entropy is O(1) per (base, N) instead of rescanning N bytes 81 times.
 */
const blobZerosPrefix = new Uint8Array(MAX_BLOB + 1);
const blobDistinctPrefix = new Uint8Array(MAX_BLOB + 1);

function fillBlobEntropyPrefix(buf: Buffer, base: number, maxN: number): void {
  entropySeen.fill(0);
  let zeros = 0;
  let distinct = 0;
  for (let i = 0; i < maxN; i += 1) {
    const b = buf[base + i]!;
    if (b === 0) zeros += 1;
    const word = b >>> 5;
    const bit = 1 << (b & 31);
    if ((entropySeen[word]! & bit) === 0) {
      entropySeen[word]! |= bit;
      distinct += 1;
    }
    blobZerosPrefix[i + 1] = zeros;
    blobDistinctPrefix[i + 1] = distinct;
  }
}

const BAD_MASK_CACHE_SIZE = 16384;
const BAD_MASK_CACHE_MIN_PAYLOAD = 4096;

/**
 * A real XOR mask is 32 key bytes: ~30 distinct values and essentially no
 * zeros. The old `>= 8 distinct` bar also accepted a table of small
 * little-endian integers (`28 00 00 00 39 00 00 00 …`), and with a zero-filled
 * region in front of it the "unmasked" blob IS that table — which satisfies the
 * pack layout by construction. Stock Go / Rust runtimes are full of such
 * tables, so every `GOOS=wasip1` hello-world was refused as an entitlement pack.
 *
 * `badMaskCache` is an optional per-payload direct-mapped set of rejected
 * `off + 1` entries: across 16-byte bases each `maskOff` is revisited ~5 times,
 * so zero-filled or periodic data segments would otherwise rescan the same
 * failing window on every base.
 */
function maskEntropyOkAt(buf: Buffer, off: number, badMaskCache?: Int32Array): boolean {
  if (off + MASK_LEN > buf.length) return false;
  const slot = Math.imul(off, 2654435761) >>> 18;
  if (badMaskCache !== undefined && badMaskCache[slot] === off + 1) return false;
  const ok = countDistinctBytes(buf, off, MASK_LEN, 6, 16) >= 16;
  if (!ok && badMaskCache !== undefined) badMaskCache[slot] = off + 1;
  return ok;
}

/**
 * The stored blob is plaintext XOR key bytes, so it looks random too. A run of
 * zeros or padding in front of a table is not a masked pack.
 */
function maskedBlobEntropyOkFromPrefix(len: number): boolean {
  return blobZerosPrefix[len]! <= len >> 3 && blobDistinctPrefix[len]! >= len >> 1;
}

/**
 * True when `payload[base .. base+N) XOR payload[base+N .. base+N+32)` looks like
 * the round-3..6 entitlement pack: salt_i32le || rounds_u8 || pad3 || 4×i32 || clen_u16le || cipher.
 */
export function looksLikeXorMaskedEntitlementPack(
  payload: Buffer,
  base = 0,
  badMaskCache?: Int32Array,
): { ok: true; blobLen: number; rounds: number; clen: number; salt: number } | { ok: false } {
  const maxN = Math.min(MAX_BLOB, payload.length - base - MASK_LEN);
  if (maxN < MIN_BLOB) return { ok: false };
  // Every candidate blob is at most MAX_BLOB (120) bytes, so 16 leading zero
  // bytes always exceed its floor(N / 8) <= 15 zero budget.
  let leadingZeros = 0;
  while (leadingZeros < 16 && payload[base + leadingZeros] === 0) leadingZeros += 1;
  if (leadingZeros >= 16) return { ok: false };
  // Hoist the fixed header bytes so the 81-length inner loop only reads mask
  // bytes. Beyond the zero pad at plain[5..7], a valid pack requires
  // plain[4] = rounds in [8, 200] and plain[24..25] = clen = N - 26 (14..94,
  // so plain[25] === 0). Checking those scalars before maskEntropyOkAt /
  // Buffer.alloc keeps constant-filled and periodic data segments cheap even
  // under coverage instrumentation, where per-candidate calls dominate.
  // maxN <= payload.length - base - MASK_LEN guarantees maskOff + 8 <=
  // payload.length - 24, so the 4-byte read at maskOff + 4 is always in bounds.
  const b4 = payload[base + 4]!;
  const header3 =
    payload[base + 5]! | (payload[base + 6]! << 8) | (payload[base + 7]! << 16);
  const b24 = payload[base + 24]!;
  const b25 = payload[base + 25]!;
  let prefixReady = false;
  for (let N = MIN_BLOB; N <= maxN; N++) {
    const maskOff = base + N;
    // plain[4] = rounds must be in [8, 200], so mask[4] === b4 (rounds === 0)
    // is always invalid; this single byte check rejects constant-filled data
    // before the wider header read.
    if (payload[maskOff + 4] === b4) continue;
    const w4 = payload.readUInt32LE(maskOff + 4);
    if (w4 >>> 8 !== header3) continue;
    const rounds = b4 ^ (w4 & 0xff);
    if (rounds < 8 || rounds > 200) continue;
    if (payload[maskOff + 25] !== b25) continue;
    const clen = b24 ^ payload[maskOff + 24]!;
    if (26 + clen !== N) continue;
    if (!maskEntropyOkAt(payload, maskOff, badMaskCache)) continue;
    if (!prefixReady) {
      fillBlobEntropyPrefix(payload, base, maxN);
      prefixReady = true;
    }
    if (!maskedBlobEntropyOkFromPrefix(N)) continue;
    const plain = Buffer.alloc(N);
    for (let i = 0; i < N; i++) plain[i] = payload[base + i]! ^ payload[maskOff + (i % MASK_LEN)]!;
    if (plain[5] || plain[6] || plain[7]) continue;
    const words = [8, 12, 16, 20].map((o) => plain.readInt32LE(o));
    const nonzero = words.filter((w) => w !== 0).length;
    if (nonzero < 2) continue;
    const salt = plain.readInt32LE(0);
    // cipher should look binary-ish
    let nonPrint = 0;
    for (let i = 26; i < N; i++) {
      const b = plain[i]!;
      if (b < 0x20 || b > 0x7e) nonPrint++;
    }
    if (nonPrint < Math.max(2, Math.floor(clen * 0.25))) continue;
    return { ok: true, blobLen: N, rounds, clen, salt };
  }
  return { ok: false };
}

export function lintWasmXorMaskSidecarBuffer(
  buffer: Buffer,
  options: { readonly path?: string; readonly truncated?: boolean } = {},
): WasmXorMaskSidecarReport {
  const pathLabel = options.path ?? "<memory>";
  const sha256Prefix = createHash("sha256").update(buffer).digest("hex").slice(0, 12);
  if (buffer.length < 8 || !buffer.subarray(0, 4).equals(WASM_MAGIC)) {
    return emptyReport(pathLabel, sha256Prefix, "Not a WASM module — XOR-mask sidecar lint skipped.");
  }
  // An oversized module is still linted over the window instead of skipped, so
  // a caller that already holds the bytes never gets an empty report that reads
  // like a clean scan.
  const truncated = options.truncated === true || buffer.length > MAX_SCAN_BYTES;
  const scanned = truncated ? buffer.subarray(0, MAX_SCAN_BYTES) : buffer;

  const findings: WasmXorMaskSidecarFinding[] = [];
  const payloads = extractWasmDataPayloads(scanned);
  for (const { memOff, payload } of payloads) {
    // Step every 16 bytes across the payload (the seal-XOR sibling lint's
    // coverage rule; the old [0,64,128,256] list missed offset 96). The
    // recognizer's byte pre-filter keeps high-entropy data cheap, and the
    // per-payload bad-mask cache keeps zero-filled or periodic segments cheap.
    const badMaskCache =
      payload.length >= BAD_MASK_CACHE_MIN_PAYLOAD ? new Int32Array(BAD_MASK_CACHE_SIZE) : undefined;
    for (let base = 0; base === 0 || base + MIN_BLOB + MASK_LEN <= payload.length; base += 16) {
      const hit = looksLikeXorMaskedEntitlementPack(payload, base, badMaskCache);
      if (!hit.ok) continue;
      findings.push(
        finding(
          "wasm-xor-mask-entitlement-pack",
          "error",
          "WASM data section looks like XOR-masked entitlement pack with adjacent plaintext 32-byte mask — static unmask recovers salt/rounds/expected-words/cipher without a key.",
          `memOff=${memOff}+${base} blobLen=${hit.blobLen} rounds=${hit.rounds} clen=${hit.clen} salt=${hit.salt}`,
          memOff + base,
          hit.blobLen,
          MASK_LEN,
        ),
      );
      break;
    }
  }

  const looksExposed = findings.length > 0;
  const shouldRefuseBankrupt = findings.some((f) => f.severity === "error");
  const advice = shouldRefuseBankrupt
    ? "ERROR: Prefer key-dependent unmask / omit plaintext XOR masks from WASM data; use one-way commitments instead of reversible expected words. Harden refuses unless allowWasmXorMaskSidecar / --allow-wasm-xor-mask-sidecar / allow_wasm_xor_mask_sidecar."
    : "No XOR-mask-beside-blob entitlement pack detected in WASM data sections (heuristic).";
  const oneLineAdvice = truncated
    ? `${advice} The scan window was truncated at ${MAX_SCAN_BYTES} bytes; the rest of the module was not linted.`
    : advice;

  return {
    schema: WASM_XOR_MASK_SIDECAR_SCHEMA,
    path: pathLabel,
    sha256Prefix,
    findings,
    looksExposed,
    shouldRefuseBankrupt,
    ...(truncated ? { truncated: true } : {}),
    oneLineAdvice,
  };
}

export function lintWasmXorMaskSidecarFile(filePath: string): WasmXorMaskSidecarReport {
  const abs = resolve(filePath);
  const stats = statSync(abs, { throwIfNoEntry: false });
  if (stats === undefined) {
    throw new Error(`wasm-xor-mask-sidecar target not found: ${abs}`);
  }
  if (!stats.isFile()) {
    throw new Error(`wasm-xor-mask-sidecar target is not a regular file: ${abs}`);
  }
  const { buf, truncated } = readWasmScanPrefix(abs);
  return lintWasmXorMaskSidecarBuffer(buf, {
    path: abs,
    ...(truncated ? { truncated: true } : {}),
  });
}

export function intensityEnforcesWasmXorMaskSidecarRefusal(
  intensity: string | undefined,
): boolean {
  return intensity === "bankrupt" || intensity === "maximum";
}

export function wasmXorMaskSidecarRefuseMessage(
  report: WasmXorMaskSidecarReport,
  pathLabel?: string,
): string {
  const p = pathLabel ?? report.path;
  const ids = report.findings.map((f) => f.id).join(",");
  return `BLA refused bankrupt/maximum protect of ${p}: WASM XOR-mask sidecar entitlement pack (${ids || "exposed"}). Pass allowWasmXorMaskSidecar / --allow-wasm-xor-mask-sidecar / allow_wasm_xor_mask_sidecar to override. Prefer key-dependent unmask and one-way commitments (red/blue round-6).`;
}

function noteOnce(notes: string[], note: string): void {
  if (!notes.includes(note)) notes.push(note);
}

/**
 * Discovery must stay honest about its own bounds. A file-count cap, a depth
 * cap, an oversized module or an unreadable directory each mean the inventory
 * is incomplete, and an empty finding list must not read as a clean scan.
 */
function walkWasmFiles(root: string, notes: string[]): string[] {
  const walked = walkBounded(root, {
    maxDepth: MAX_WALK_DEPTH,
    maxFiles: MAX_WASM_FILES + 1,
    skipDirs: SKIP_DIR_NAMES,
    skipHiddenDirs: true,
    sortEntries: true,
    onError: (path, error) => {
      const code = (error as NodeJS.ErrnoException).code;
      noteOnce(
        notes,
        code === "EMAXDEPTH"
          ? `walk stopped at the depth limit (${MAX_WALK_DEPTH}) under ${path}`
          : `cannot read ${path}: ${error.message}`,
      );
    },
    accept: (full, name) => {
      if (name.startsWith(".") || SKIP_DIR_NAMES.has(name)) return false;
      if (!/\.wasm$/i.test(name)) return false;
      // BLA's own hardened modules (often >32 MiB, or promoted outside
      // `.bla-hardened/`) are outputs, not candidates: never count them as a
      // discovery cutoff or toward the file cap.
      if (isKnownBlaOutput(full)) return false;
      try {
        if (statSync(full).size > MAX_SCAN_BYTES) {
          noteOnce(notes, `${name} is larger than ${MAX_SCAN_BYTES} bytes and was not linted`);
          return false;
        }
      } catch (error) {
        noteOnce(notes, `cannot stat ${full}: ${(error as Error).message}`);
        return false;
      }
      return true;
    },
  });
  if (walked.length > MAX_WASM_FILES) {
    noteOnce(notes, `walk stopped at the file limit (${MAX_WASM_FILES})`);
    return walked.slice(0, MAX_WASM_FILES);
  }
  return walked;
}

function buildDiscoveryGapReport(
  root: string,
  notes: readonly string[],
): WasmXorMaskSidecarReport {
  return {
    schema: WASM_XOR_MASK_SIDECAR_SCHEMA,
    path: root,
    sha256Prefix: "",
    findings: [
      {
        id: "wasm-xor-mask-discovery-truncated",
        severity: "warning",
        summary:
          `WASM XOR-mask sidecar discovery did not lint every .wasm candidate under ${root}; ` +
          "the inventory is incomplete, so an empty result is not a clean scan.",
        evidence: notes.join("; ").slice(0, 400),
        offset: 0,
        blobLen: 0,
        maskLen: 0,
      },
    ],
    looksExposed: false,
    shouldRefuseBankrupt: false,
    oneLineAdvice:
      `WARNING: WASM XOR-mask sidecar discovery is incomplete (${notes.length} cut-off(s)); ` +
      "raise the walk limits or lint the remaining modules directly before treating the artifact as clean.",
  };
}

export function discoverAndLintWasmXorMaskSidecars(directory: string): WasmXorMaskSidecarReport[] {
  const abs = resolve(directory);
  const files: string[] = [];
  const notes: string[] = [];
  if (existsSync(abs) && statSync(abs).isFile() && /\.wasm$/i.test(abs)) files.push(abs);
  else if (existsSync(abs) && statSync(abs).isDirectory()) {
    // Hardened output is decoys by design; lint what it was built from.
    files.push(...withoutKnownBlaOutputs(walkWasmFiles(abs, notes)));
  }
  // A candidate that disappears or cannot be opened between the walk and this
  // call must become a named gap, not an exception that kills the whole scan —
  // the sibling gates (plaintext-secret, lane-independence, js-aes-unwrap) all
  // wrap the per-file call, and an empty finding list must never stand in for a
  // scan that did not finish.
  const reports: WasmXorMaskSidecarReport[] = [];
  for (const f of files) {
    try {
      reports.push(lintWasmXorMaskSidecarFile(f));
    } catch (error) {
      noteOnce(notes, `cannot lint ${relative(abs, f) || f}: ${(error as Error).message}`);
    }
  }
  if (notes.length > 0) reports.push(buildDiscoveryGapReport(abs, notes));
  return reports;
}

/**
 * Minimal WASM footgun fixture: data section = masked entitlement pack || 32-byte mask.
 * Used by unit / harden-gate tests (not a customer sample).
 */
export function buildTestWasmWithXorMaskSidecar(
  options: {
    readonly salt?: number;
    readonly rounds?: number;
    readonly words?: readonly [number, number, number, number];
    readonly cipher?: Buffer;
    readonly mask?: Buffer;
    /** Round-7 style: store masked blob only (key-dependent unmask) — must NOT refuse. */
    readonly omitMaskSidecar?: boolean;
  } = {},
): Buffer {
  const salt = options.salt ?? 0x12345678;
  const rounds = options.rounds ?? 40;
  const words = options.words ?? [0x11111111, 0x22222222, 0x33333333, 0x44444444];
  const cipher = options.cipher ?? randomBytes(31);
  const mask = options.mask ?? randomBytes(32);
  if (mask.length !== 32) throw new Error("mask must be 32 bytes");
  const N = 26 + cipher.length;
  const plain = Buffer.alloc(N);
  plain.writeInt32LE(salt | 0, 0);
  plain[4] = rounds & 0xff;
  plain.writeInt32LE(words[0]!, 8);
  plain.writeInt32LE(words[1]!, 12);
  plain.writeInt32LE(words[2]!, 16);
  plain.writeInt32LE(words[3]!, 20);
  plain.writeUInt16LE(cipher.length, 24);
  cipher.copy(plain, 26);
  const masked = Buffer.alloc(N);
  for (let i = 0; i < N; i++) masked[i] = plain[i]! ^ mask[i % 32]!;
  const dataPayload = options.omitMaskSidecar ? masked : Buffer.concat([masked, mask]);

  const typeSec = section(1, [1, 0x60, 0, 0]);
  const funcSec = section(3, [1, 0]);
  const memSec = section(5, [1, 0, 1]);
  const exportSec = section(7, [1, ...uleb(3), 0x6e, 0x6f, 0x70, 0x00, 0]); // "nop"
  const codeSec = section(10, [1, 2, 0, 0x0b]); // empty function
  const dataSec = section(11, [
    1,
    0x00,
    ...iconst(0),
    0x0b,
    ...uleb(dataPayload.length),
    ...dataPayload,
  ]);
  const bytes = Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...codeSec,
    ...dataSec,
  ]);
  if (!WebAssembly.validate(bytes)) throw new Error("test wasm invalid");
  return bytes;
}
