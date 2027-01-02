/**
 * WASM + seal.json XOR known-plaintext lint (red-blue round-7 residual).
 *
 * Detects entitlement packs XOR-masked with a repeating 32-byte mask where the
 * embedded 32-byte commitment equals the public `seal.json` `revision` digest.
 * An attacker XORs `masked[8..40)` with `revision` to recover the full mask,
 * unmasks salt/rounds/cipher, then (with a weak algebraic key-dependent mask
 * KDF) recovers the key — no adjacent plaintext mask sidecar required.
 *
 * Bankrupt harden/protect refuses error findings unless
 * `allowWasmSealXorKnownPlaintext` / `--allow-wasm-seal-xor-known-plaintext` /
 * `allow_wasm_seal_xor_known_plaintext`.
 *
 * DEFENSIVE ONLY — do not embed publicly known seal digests under XOR masks;
 * derive masks with a one-way KDF (e.g. SHA-256(key||i)); keep commitments
 * out of the masked plaintext prefix (or bind revision differently).
 */

import { createHash, randomBytes } from "node:crypto";
import { closeSync, existsSync, fstatSync, openSync, readFileSync, readSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { walkBounded } from "../core/walk.js";
import { findSiblingSealSidecars } from "./seal-commitment-lint.js";
import { extractWasmDataPayloads } from "./wasm-xor-mask-sidecar-lint.js";
import { withoutKnownBlaOutputs } from "../core/output-registry.js";

export const WASM_SEAL_XOR_KNOWN_PLAINTEXT_SCHEMA =
  "bla-wasm-seal-xor-known-plaintext-lint/v1" as const;

export type WasmSealXorKnownPlaintextFindingId =
  | "wasm-seal-xor-known-plaintext"
  | "wasm-seal-revision-mask-oracle"
  | "wasm-seal-xor-discovery-truncated";

export type WasmSealXorKnownPlaintextSeverity = "warning" | "error";

export interface WasmSealXorKnownPlaintextFinding {
  readonly id: WasmSealXorKnownPlaintextFindingId;
  readonly severity: WasmSealXorKnownPlaintextSeverity;
  readonly summary: string;
  readonly evidence: string;
  readonly offset: number;
  readonly rounds: number;
  readonly clen: number;
}

export interface WasmSealXorKnownPlaintextReport {
  readonly schema: typeof WASM_SEAL_XOR_KNOWN_PLAINTEXT_SCHEMA;
  readonly path: string;
  readonly sealPath: string | null;
  readonly sha256Prefix: string;
  readonly revisionPrefix: string | null;
  readonly findings: readonly WasmSealXorKnownPlaintextFinding[];
  readonly looksExposed: boolean;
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
 * Bounded read for the explicit-file path. The discovery walk already caps at
 * `MAX_SCAN_BYTES`, but `lintWasmSealXorKnownPlaintextFile` read the whole file
 * first, so naming a multi-GB `.wasm` in an MCP call forced the allocation the
 * scan window was meant to avoid.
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
const COMMIT_OFF = 8;
const CLEN_OFF = 40;
const HEADER = 42;

function finding(
  id: WasmSealXorKnownPlaintextFindingId,
  severity: WasmSealXorKnownPlaintextSeverity,
  summary: string,
  evidence: string,
  offset: number,
  rounds: number,
  clen: number,
): WasmSealXorKnownPlaintextFinding {
  return {
    id,
    severity,
    summary,
    evidence: evidence.slice(0, 240),
    offset,
    rounds,
    clen,
  };
}

function emptyReport(
  pathLabel: string,
  sealPath: string | null,
  sha256Prefix: string,
  advice: string,
  revisionPrefix: string | null = null,
): WasmSealXorKnownPlaintextReport {
  return {
    schema: WASM_SEAL_XOR_KNOWN_PLAINTEXT_SCHEMA,
    path: pathLabel,
    sealPath,
    sha256Prefix,
    revisionPrefix,
    findings: [],
    looksExposed: false,
    shouldRefuseBankrupt: false,
    oneLineAdvice: advice,
  };
}

function parseRevision(sealRaw: string): Buffer | null {
  let obj: unknown;
  try {
    obj = JSON.parse(sealRaw);
  } catch {
    return null;
  }
  if (!obj || typeof obj !== "object") return null;
  const rev = (obj as { revision?: unknown }).revision;
  if (typeof rev !== "string" || !/^[0-9a-fA-F]{64}$/.test(rev)) return null;
  return Buffer.from(rev, "hex");
}

/** Recover repeating mask from commit known-plaintext at base+8; validate pack. */
export function looksLikeSealRevisionKnownPlaintextPack(
  payload: Buffer,
  commit: Buffer,
  base = 0,
): { ok: true; rounds: number; clen: number; salt: number } | { ok: false } {
  if (commit.length !== 32) return { ok: false };
  if (payload.length < base + HEADER + 8) return { ok: false };
  const mask = Buffer.alloc(MASK_LEN);
  for (let i = COMMIT_OFF; i < COMMIT_OFF + 32; i++) {
    mask[i % MASK_LEN] = payload[base + i]! ^ commit[i - COMMIT_OFF]!;
  }
  // Consistency: unmask must reproduce commit
  for (let i = COMMIT_OFF; i < COMMIT_OFF + 32; i++) {
    if ((payload[base + i]! ^ mask[i % MASK_LEN]!) !== commit[i - COMMIT_OFF]!) return { ok: false };
  }
  const plainHdr = Buffer.alloc(HEADER);
  for (let i = 0; i < HEADER; i++) plainHdr[i] = payload[base + i]! ^ mask[i % MASK_LEN]!;
  if (plainHdr[5] || plainHdr[6] || plainHdr[7]) return { ok: false };
  const rounds = plainHdr[4]!;
  if (rounds < 8 || rounds > 200) return { ok: false };
  const clen = plainHdr.readUInt16LE(CLEN_OFF);
  if (clen < 8 || clen > 200) return { ok: false };
  if (payload.length < base + HEADER + clen) return { ok: false };
  // cipher entropy
  let nonPrint = 0;
  for (let i = 0; i < clen; i++) {
    const b = payload[base + HEADER + i]! ^ mask[(HEADER + i) % MASK_LEN]!;
    if (b < 0x20 || b > 0x7e) nonPrint++;
  }
  if (nonPrint < Math.max(2, Math.floor(clen * 0.2))) return { ok: false };
  const salt = plainHdr.readInt32LE(0);
  // mask should not be trivial
  if (mask.every((b) => b === mask[0])) return { ok: false };
  if (new Set(mask).size < 8) return { ok: false };
  return { ok: true, rounds, clen, salt };
}

/**
 * Every sibling seal the known-plaintext lint may use, in preference order.
 * A single preferred name can be shadowed by a decoy (or a seal without a
 * revision), so the file-level lint must try all of them instead of stopping
 * at the first existing path.
 */
function listSiblingSealCandidates(wasmPath: string, explicit?: string): string[] {
  const add = (out: string[], seen: Set<string>, p: string): void => {
    if (seen.has(p)) return;
    if (!existsSync(p) || !statSync(p).isFile()) return;
    seen.add(p);
    out.push(p);
  };
  const out: string[] = [];
  const seen = new Set<string>();
  if (explicit) {
    add(out, seen, resolve(explicit));
    return out;
  }
  // RF-02: use the seal-commitment gate's own discovery so the two lints can
  // never disagree about which sibling seals exist (`entitlement-seal.json`,
  // `license-seal.json`, `*.seal.json`, ...). Deterministic preference keeps
  // the historical order for the classic names, then falls back to sorted hits.
  const dir = dirname(resolve(wasmPath));
  for (const name of ["seal.json", "bla-seal.json", ".bla-seal.json"]) {
    add(out, seen, join(dir, name));
  }
  for (const sibling of [...findSiblingSealSidecars(dir)].sort()) {
    add(out, seen, sibling);
  }
  return out;
}

export function resolveSiblingSealPath(wasmPath: string, explicit?: string): string | null {
  return listSiblingSealCandidates(wasmPath, explicit)[0] ?? null;
}

export function lintWasmSealXorKnownPlaintextBuffer(
  buffer: Buffer,
  options: {
    readonly path?: string;
    readonly sealPath?: string | null;
    readonly sealRaw?: string | null;
    readonly truncated?: boolean;
  } = {},
): WasmSealXorKnownPlaintextReport {
  const pathLabel = options.path ?? "<memory>";
  const sha256Prefix = createHash("sha256").update(buffer).digest("hex").slice(0, 12);
  const sealPath = options.sealPath ?? null;
  let sealRaw = options.sealRaw ?? null;
  let sealOversized = false;
  let sealUnreadable = false;
  if (!sealRaw && sealPath) {
    try {
      const st = statSync(sealPath);
      if (st.isFile() && st.size <= MAX_SCAN_BYTES) {
        sealRaw = readFileSync(sealPath, "utf8");
      } else {
        sealOversized = true;
      }
    } catch (error) {
      // ENOENT is a missing seal (skip cleanly). Any other stat/read failure
      // (EACCES, ELOOP, I/O) means a requested seal was not inspected; report
      // it as truncated instead of returning the same clean skip as no seal.
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "ENOENT") sealUnreadable = true;
    }
  }
  if (sealOversized || sealUnreadable) {
    return {
      ...emptyReport(
        pathLabel,
        sealPath,
        sha256Prefix,
        sealUnreadable
          ? `seal.json could not be read; the seal XOR known-plaintext lint did not run.`
          : `seal.json is larger than ${MAX_SCAN_BYTES} bytes, so it was not read; the seal XOR known-plaintext lint did not run.`,
      ),
      truncated: true,
    };
  }
  if (!sealRaw) {
    return emptyReport(
      pathLabel,
      sealPath,
      sha256Prefix,
      "No seal.json revision available — seal XOR known-plaintext lint skipped.",
    );
  }
  const commit = parseRevision(sealRaw);
  if (!commit) {
    return emptyReport(
      pathLabel,
      sealPath,
      sha256Prefix,
      "seal.json has no 64-hex revision — seal XOR known-plaintext lint skipped.",
    );
  }
  const revisionPrefix = commit.toString("hex").slice(0, 12);
  if (buffer.length < 8 || !buffer.subarray(0, 4).equals(WASM_MAGIC)) {
    return emptyReport(
      pathLabel,
      sealPath,
      sha256Prefix,
      "Not a WASM module — seal XOR known-plaintext lint skipped.",
      revisionPrefix,
    );
  }
  // An oversized module is still linted over the window instead of skipped, so
  // a caller that already holds the bytes never gets an empty report that reads
  // like a clean scan.
  const truncated = options.truncated === true || buffer.length > MAX_SCAN_BYTES;
  const scanned = truncated ? buffer.subarray(0, MAX_SCAN_BYTES) : buffer;

  const findings: WasmSealXorKnownPlaintextFinding[] = [];
  const payloads = extractWasmDataPayloads(scanned);
  for (const { memOff, payload } of payloads) {
    // RF-02: stepped bases across the payload (same coverage rule as the
    // XOR-mask lint). The known-plaintext recognizer (mask consistency +
    // header shape) stays the precision gate.
    const bases: number[] = [0];
    for (let b = 16; b + HEADER < payload.length; b += 16) bases.push(b);
    for (const base of bases) {
      if (base + HEADER >= payload.length) continue;
      const hit = looksLikeSealRevisionKnownPlaintextPack(payload, commit, base);
      if (!hit.ok) continue;
      findings.push(
        finding(
          "wasm-seal-revision-mask-oracle",
          "error",
          "WASM data XOR-masked entitlement pack embeds seal.revision as known plaintext — recovering the repeating mask needs no key; combined with a weak key-dependent mask KDF this yields key+FLAG (red/blue round-7).",
          `memOff=${memOff}+${base} rounds=${hit.rounds} clen=${hit.clen} salt=${hit.salt} seal=${sealPath ?? "<inline>"}`,
          memOff + base,
          hit.rounds,
          hit.clen,
        ),
      );
      break;
    }
  }

  const looksExposed = findings.length > 0;
  const shouldRefuseBankrupt = findings.some((f) => f.severity === "error");
  const advice = shouldRefuseBankrupt
    ? "ERROR: Do not place public seal.revision bytes under a repeating XOR mask in WASM data; use a one-way mask KDF (SHA-256) and keep public digests out of the masked plaintext prefix. Harden refuses unless allowWasmSealXorKnownPlaintext / --allow-wasm-seal-xor-known-plaintext / allow_wasm_seal_xor_known_plaintext."
    : "No seal.revision-as-XOR-known-plaintext entitlement pack detected (heuristic).";
  const oneLineAdvice = truncated
    ? `${advice} The scan window was truncated at ${MAX_SCAN_BYTES} bytes; the rest of the module was not linted.`
    : advice;

  return {
    schema: WASM_SEAL_XOR_KNOWN_PLAINTEXT_SCHEMA,
    path: pathLabel,
    sealPath,
    sha256Prefix,
    revisionPrefix,
    findings,
    looksExposed,
    shouldRefuseBankrupt,
    ...(truncated ? { truncated: true } : {}),
    oneLineAdvice,
  };
}

export function lintWasmSealXorKnownPlaintextFile(
  wasmPath: string,
  sealPathExplicit?: string,
): WasmSealXorKnownPlaintextReport {
  const abs = resolve(wasmPath);
  const stats = statSync(abs, { throwIfNoEntry: false });
  if (stats === undefined) {
    throw new Error(`wasm-seal-xor-known-plaintext target not found: ${abs}`);
  }
  if (!stats.isFile()) {
    throw new Error(`wasm-seal-xor-known-plaintext target is not a regular file: ${abs}`);
  }
  const { buf, truncated } = readWasmScanPrefix(abs);
  const sealPaths = listSiblingSealCandidates(abs, sealPathExplicit);
  if (sealPaths.length === 0) {
    if (sealPathExplicit) {
      // An explicit `seal_path` that is missing or not a regular file means
      // the requested scan could not run; say so with `truncated` instead of
      // returning the same clean-looking skip as a module with no seal.json.
      const explicitAbs = resolve(sealPathExplicit);
      const advice = !existsSync(explicitAbs)
        ? `Explicit seal file not found: ${explicitAbs} — seal XOR known-plaintext lint did not run.`
        : `Explicit seal path is not a regular file: ${explicitAbs} — seal XOR known-plaintext lint did not run.`;
      return {
        ...emptyReport(
          abs,
          explicitAbs,
          createHash("sha256").update(buf).digest("hex").slice(0, 12),
          advice,
        ),
        truncated: true,
      };
    }
    return lintWasmSealXorKnownPlaintextBuffer(buf, {
      path: abs,
      sealPath: null,
      ...(truncated ? { truncated: true } : {}),
    });
  }
  const reports = sealPaths.map((sealPath) =>
    lintWasmSealXorKnownPlaintextBuffer(buf, {
      path: abs,
      sealPath,
      ...(truncated ? { truncated: true } : {}),
    }),
  );
  // A finding on any sibling seal is the result. Otherwise keep a scan gap or
  // a seal that actually carried a revision over a decoy with no revision.
  return (
    reports.find((report) => report.findings.length > 0) ??
    reports.find((report) => report.truncated === true) ??
    reports.find((report) => report.revisionPrefix !== null) ??
    reports[0]!
  );
}

export function intensityEnforcesWasmSealXorKnownPlaintextRefusal(
  intensity: string | undefined,
): boolean {
  return intensity === "bankrupt" || intensity === "maximum";
}

export function wasmSealXorKnownPlaintextRefuseMessage(
  report: WasmSealXorKnownPlaintextReport,
  pathLabel?: string,
): string {
  const p = pathLabel ?? report.path;
  const ids = report.findings.map((f) => f.id).join(",");
  return `BLA refused bankrupt/maximum protect of ${p}: WASM seal.revision XOR known-plaintext entitlement pack (${ids || "exposed"}). Pass allowWasmSealXorKnownPlaintext / --allow-wasm-seal-xor-known-plaintext / allow_wasm_seal_xor_known_plaintext to override. Prefer one-way mask KDFs and keep public digests out of masked plaintext (red/blue round-7).`;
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
      // Hidden files and the sibling skip-list stay out of the lint, exactly
      // like the previous custom walker.
      if (name.startsWith(".") || SKIP_DIR_NAMES.has(name)) return false;
      if (!/\.wasm$/i.test(name)) return false;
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
): WasmSealXorKnownPlaintextReport {
  return {
    schema: WASM_SEAL_XOR_KNOWN_PLAINTEXT_SCHEMA,
    path: root,
    sealPath: null,
    sha256Prefix: "",
    revisionPrefix: null,
    findings: [
      {
        id: "wasm-seal-xor-discovery-truncated",
        severity: "warning",
        summary:
          `WASM seal-XOR discovery did not lint every .wasm candidate under ${root}; ` +
          "the inventory is incomplete, so an empty result is not a clean scan.",
        evidence: notes.join("; ").slice(0, 400),
        offset: 0,
        rounds: 0,
        clen: 0,
      },
    ],
    looksExposed: false,
    shouldRefuseBankrupt: false,
    oneLineAdvice:
      `WARNING: WASM seal-XOR discovery is incomplete (${notes.length} cut-off(s)); ` +
      "raise the walk limits or lint the remaining modules directly before treating the artifact as clean.",
  };
}

export function discoverAndLintWasmSealXorKnownPlaintext(
  directory: string,
): WasmSealXorKnownPlaintextReport[] {
  const abs = resolve(directory);
  const files: string[] = [];
  const notes: string[] = [];
  if (existsSync(abs) && statSync(abs).isFile() && /\.wasm$/i.test(abs)) files.push(abs);
  else if (existsSync(abs) && statSync(abs).isDirectory()) {
    // Hardened output is decoys by design; lint what it was built from.
    files.push(...withoutKnownBlaOutputs(walkWasmFiles(abs, notes)));
  }
  // Same containment as the sibling gates: one unreadable candidate becomes a
  // named gap instead of aborting the scan before the gap report is reached.
  const reports: WasmSealXorKnownPlaintextReport[] = [];
  for (const f of files) {
    try {
      reports.push(lintWasmSealXorKnownPlaintextFile(f));
    } catch (error) {
      noteOnce(notes, `cannot lint ${relative(abs, f) || f}: ${(error as Error).message}`);
    }
  }
  if (notes.length > 0) reports.push(buildDiscoveryGapReport(abs, notes));
  return reports;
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

/**
 * Minimal R7 footgun fixture: masked pack with commit===seal.revision under repeating XOR mask.
 */
export function buildTestWasmWithSealXorKnownPlaintext(
  options: {
    readonly salt?: number;
    readonly rounds?: number;
    readonly commit?: Buffer;
    readonly cipher?: Buffer;
    readonly mask?: Buffer;
    /** When true, commit in pack differs from provided sealCommit — must NOT refuse. */
    readonly mismatchCommit?: boolean;
  } = {},
): { wasm: Buffer; seal: Record<string, unknown>; commit: Buffer } {
  const salt = options.salt ?? 0x12345678;
  const rounds = options.rounds ?? 40;
  const commit = options.commit ?? randomBytes(32);
  const packCommit = options.mismatchCommit ? randomBytes(32) : commit;
  const cipher = options.cipher ?? randomBytes(33);
  const mask = options.mask ?? randomBytes(32);
  if (mask.length !== 32) throw new Error("mask must be 32 bytes");
  const N = HEADER + cipher.length;
  const plain = Buffer.alloc(N);
  plain.writeInt32LE(salt | 0, 0);
  plain[4] = rounds & 0xff;
  packCommit.copy(plain, COMMIT_OFF);
  plain.writeUInt16LE(cipher.length, CLEN_OFF);
  cipher.copy(plain, HEADER);
  const masked = Buffer.alloc(N);
  for (let i = 0; i < N; i++) masked[i] = plain[i]! ^ mask[i % 32]!;

  const typeSec = section(1, [1, 0x60, 0, 0]);
  const funcSec = section(3, [1, 0]);
  const memSec = section(5, [1, 0, 1]);
  const exportSec = section(7, [1, ...uleb(3), 0x6e, 0x6f, 0x70, 0x00, 0]);
  const codeSec = section(10, [1, 2, 0, 0x0b]);
  const dataSec = section(11, [1, 0x00, ...iconst(0), 0x0b, ...uleb(masked.length), ...masked]);
  const wasm = Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...codeSec,
    ...dataSec,
  ]);
  if (!WebAssembly.validate(wasm)) throw new Error("test wasm invalid");
  const seal = {
    schema: "bla-test-seal/v1",
    algorithm: "sha256",
    revision: commit.toString("hex"),
    certificateSha256: createHash("sha256").update("FLAG{test}").digest("hex"),
  };
  return { wasm, seal, commit };
}
