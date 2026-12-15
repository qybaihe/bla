/**
 * JS AES wrap-key / sealed-blob unwrap lint (red-blue round-4 residual).
 *
 * Detects the footgun where entitlement params live in an AES-sealed WASM
 * (or similar) blob, but JS still holds hex/base64 wrap-key material and
 * calls Node `createDecipheriv` / `createCipheriv` against a fixed magic
 * header (e.g. `d17ea004`). Runtime instrumentation recovers the wrap key
 * in one wrong-key run — this is NOT white-box AES.
 *
 * Bankrupt harden/protect refuses error findings unless
 * `allowJsAesUnwrap` / `--allow-js-aes-unwrap` / `allow_js_aes_unwrap`.
 *
 * DEFENSIVE ONLY — no crack / key-recovery advice. Gate + honest leftover:
 * moving unwrap into WASM / true white-box remains a follow-up.
 */

import { createHash } from "node:crypto";
import { parse } from "@babel/parser";
import { closeSync, constants, existsSync, fstatSync, openSync, readdirSync, readSync, statSync } from "node:fs";
import { basename, join, relative, resolve } from "node:path";
import { withoutKnownBlaOutputs } from "../core/output-registry.js";

export const JS_AES_UNWRAP_SCHEMA = "bla-js-aes-unwrap-lint/v1" as const;

export type JsAesUnwrapFindingId =
  | "js-aes-wrap-key-material"
  | "js-aes-create-cipheriv"
  | "js-aes-fixed-sealed-hdr"
  | "js-aes-sealed-blob-unwrap"
  | "js-aes-walk-truncated";

export type JsAesUnwrapSeverity = "warning" | "error";

export interface JsAesUnwrapFinding {
  readonly id: JsAesUnwrapFindingId;
  readonly severity: JsAesUnwrapSeverity;
  readonly summary: string;
  readonly evidence: string;
}

export interface JsAesUnwrapReport {
  readonly schema: typeof JS_AES_UNWRAP_SCHEMA;
  readonly path: string;
  readonly sha256Prefix: string;
  readonly findings: readonly JsAesUnwrapFinding[];
  readonly looksExposed: boolean;
  /** True when bankrupt harden/protect should refuse (combo error). */
  readonly shouldRefuseBankrupt: boolean;
  readonly hasWrapKeyMaterial: boolean;
  readonly hasCreateCipherIv: boolean;
  readonly hasFixedSealedHdr: boolean;
  /** True when the source exceeded the scan window and only its head was linted. */
  readonly truncated?: boolean;
  readonly oneLineAdvice: string;
}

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
const MAX_JS_FILES = 48;
export const MAX_SCAN_CHARS = 800_000;

const CREATE_CIPHER_IV =
  /\bcreate(?:Decipher|Cipher)iv\b|\.create(?:Decipher|Cipher)iv\s*\(|\bsubtle\.(?:decrypt|encrypt|unwrapKey|wrapKey)\s*\(/;

/** Hex/base64 wrap-key material shapes (R4 WRAP_KEY_HEX + Buffer.from(..., "hex") + WebCrypto importKey("raw")). */
const WRAP_KEY_NAME =
  /\b(?:WRAP_KEY|AES_KEY|SEAL_KEY|UNWRAP_KEY|BLOB_KEY)(?:_HEX|_B64|_BASE64|_BYTES)?\b/;

const BUFFER_FROM_HEX_B64 =
  /Buffer\.from\s*\(\s*[^,)]+?\s*,\s*['"](?:hex|base64)['"]\s*\)|\bsubtle\.importKey\s*\(\s*['"]raw['"]/;

/** AES-256 key as a 64-hex string literal (or AES-128 32-hex). */
const HEX_KEY_LITERAL = /['"][0-9a-fA-F]{32}(?:[0-9a-fA-F]{32})?['"]/;

const AES_ALGO =
  /['"]aes-(?:(?:128|192|256)-(?:ctr|cbc|gcm)|ctr|cbc|gcm|kw)['"]/i;

/** Fixed 4-byte sealed hdr beacons (R4 D17EA004 and generic Buffer.from("........","hex")). */
const FIXED_HDR_HEX =
  /Buffer\.from\s*\(\s*['"][0-9a-fA-F]{8}['"]\s*,\s*['"]hex['"]\s*\)/;

const NAMED_HDR =
  /\b(?:SEALED_HDR|SEAL_HDR|WRAP_HDR|MAGIC_HDR|BLOB_HDR|PARAM_HDR)\b/;

const R4_BEACON = /['"]d17ea004['"]/i;

const JS_EXT = /\.(?:[cm]?js|tsx?|mts|cts)$/i;

function finding(
  id: JsAesUnwrapFindingId,
  severity: JsAesUnwrapSeverity,
  summary: string,
  evidence: string,
): JsAesUnwrapFinding {
  return {
    id,
    severity,
    summary,
    evidence: evidence.slice(0, 160),
  };
}

/**
 * SF-18: AST pass over real call expressions. Catches computed member access
 * (`crypto['createDecipheriv'](...)`, template-literal names) that raw regex
 * misses, and — when the source parses cleanly — proves invocation so
 * comment/string-only mentions can be downgraded. Returns null when the
 * source does not parse (regex heuristics then stand as before).
 */
function detectAstCipherCalls(text: string): { hasCreateCipherIv: boolean } | null {
  let ast: ReturnType<typeof parse>;
  try {
    ast = parse(text, {
      sourceType: "unambiguous",
      allowReturnOutsideFunction: true,
      errorRecovery: false,
      plugins: ["decorators-legacy"],
    });
  } catch {
    return null;
  }
  let found = false;
  const visit = (node: unknown): void => {
    if (found || node === null || typeof node !== "object") return;
    const rec = node as Record<string, unknown>;
    if (rec.type === "CallExpression") {
      const callee = rec.callee as Record<string, unknown> | undefined;
      if (callee?.type === "Identifier" && callee.name === "createDecipheriv" || callee?.name === "createCipheriv") {
        found = true;
        return;
      }
      if (callee?.type === "MemberExpression") {
        const prop = callee.property as Record<string, unknown> | undefined;
        const name =
          callee.computed === true && prop?.type === "StringLiteral" && typeof prop.value === "string"
            ? prop.value
            : callee.computed === true && prop?.type === "TemplateLiteral"
              ? ""
              : prop?.type === "Identifier" && typeof prop.name === "string"
                ? prop.name
                : "";
        if (name === "createDecipheriv" || name === "createCipheriv") {
          found = true;
          return;
        }
        const obj = callee.object as Record<string, unknown> | undefined;
        if (obj?.type === "Identifier" && obj.name === "subtle") {
          found = true;
          return;
        }
      }
    }
    for (const value of Object.values(rec)) {
      if (Array.isArray(value)) for (const child of value) visit(child);
      else if (value !== null && typeof value === "object") visit(value);
      if (found) return;
    }
  };
  visit(ast.program);
  return { hasCreateCipherIv: found };
}

function detectSignals(text: string): {
  hasCreateCipherIv: boolean;
  hasWrapKeyMaterial: boolean;
  hasFixedSealedHdr: boolean;
  evidence: {
    cipher?: string;
    key?: string;
    hdr?: string;
  };
} {
  const cipherMatch = text.match(CREATE_CIPHER_IV);
  const hasCreateCipherIv = Boolean(cipherMatch);
  const algoMatch = text.match(AES_ALGO);

  let keyEvidence: string | undefined;
  let hasWrapKeyMaterial = false;
  if (WRAP_KEY_NAME.test(text)) {
    hasWrapKeyMaterial = true;
    keyEvidence = "named WRAP_KEY/AES_KEY-style constant";
  } else if (BUFFER_FROM_HEX_B64.test(text) && (hasCreateCipherIv || algoMatch)) {
    hasWrapKeyMaterial = true;
    keyEvidence = "Buffer.from(..., hex|base64) near cipheriv";
  } else if (HEX_KEY_LITERAL.test(text) && hasCreateCipherIv) {
    hasWrapKeyMaterial = true;
    keyEvidence = "32/64-hex string literal near cipheriv";
  }

  let hdrEvidence: string | undefined;
  let hasFixedSealedHdr = false;
  if (R4_BEACON.test(text)) {
    hasFixedSealedHdr = true;
    hdrEvidence = "d17ea004 beacon";
  } else if (NAMED_HDR.test(text)) {
    hasFixedSealedHdr = true;
    hdrEvidence = "SEALED_HDR/WRAP_HDR-style name";
  } else if (FIXED_HDR_HEX.test(text) && (hasCreateCipherIv || hasWrapKeyMaterial)) {
    hasFixedSealedHdr = true;
    hdrEvidence = "Buffer.from(8-hex, \"hex\") sealed hdr";
  }

  return {
    hasCreateCipherIv,
    hasWrapKeyMaterial,
    hasFixedSealedHdr,
    evidence: {
      ...(cipherMatch ? { cipher: cipherMatch[0] } : {}),
      ...(algoMatch ? { cipher: `${cipherMatch?.[0] ?? "cipheriv"}+${algoMatch[0]}` } : {}),
      ...(keyEvidence ? { key: keyEvidence } : {}),
      ...(hdrEvidence ? { hdr: hdrEvidence } : {}),
    },
  };
}

/**
 * Lint a JS/TS (or HTML-inline-script) UTF-8 body for AES wrap-key unwrap footguns.
 */
export function lintJsAesUnwrapSource(
  source: string,
  options: { readonly path?: string } = {},
): JsAesUnwrapReport {
  const pathLabel = options.path ?? "<memory>";
  const truncated = source.length > MAX_SCAN_CHARS;
  const text = truncated ? source.slice(0, MAX_SCAN_CHARS) : source;
  const sha256Prefix = createHash("sha256").update(text, "utf8").digest("hex").slice(0, 12);
  const regexSignals = detectSignals(text);
  // SF-18: a clean parse is authoritative for invocation. AST-found calls
  // (including computed access) turn the cipher signal on; a clean parse
  // with no AST call turns a regex-only mention (comment/string) off.
  const astCipher = detectAstCipherCalls(text);
  const signals =
    astCipher === null
      ? regexSignals
      : {
          ...regexSignals,
          hasCreateCipherIv: astCipher.hasCreateCipherIv,
          evidence: {
            ...regexSignals.evidence,
            ...(astCipher.hasCreateCipherIv && !regexSignals.evidence.cipher
              ? { cipher: "createDecipheriv/createCipheriv (AST)" }
              : {}),
          },
        };
  const findings: JsAesUnwrapFinding[] = [];

  if (signals.hasWrapKeyMaterial) {
    findings.push(
      finding(
        "js-aes-wrap-key-material",
        signals.hasCreateCipherIv ? "error" : "warning",
        "JS appears to hold AES wrap-key material (hex/base64 Buffer.from or WRAP_KEY* constant) — recoverable under Node crypto instrumentation.",
        signals.evidence.key ?? "wrap-key",
      ),
    );
  }
  if (signals.hasCreateCipherIv) {
    findings.push(
      finding(
        "js-aes-create-cipheriv",
        signals.hasWrapKeyMaterial ? "error" : "warning",
        "JS calls createDecipheriv/createCipheriv — wrap keys passed here are RE-reachable at runtime (not white-box).",
        signals.evidence.cipher ?? "create*iv",
      ),
    );
  }
  if (signals.hasFixedSealedHdr) {
    findings.push(
      finding(
        "js-aes-fixed-sealed-hdr",
        signals.hasCreateCipherIv && signals.hasWrapKeyMaterial ? "error" : "warning",
        "Fixed sealed-blob header/magic in JS (stable beacon for AES-wrapped WASM/param blobs).",
        signals.evidence.hdr ?? "sealed-hdr",
      ),
    );
  }

  const combo =
    signals.hasCreateCipherIv &&
    signals.hasWrapKeyMaterial &&
    signals.hasFixedSealedHdr;
  // SF-18: an AST-proven call beside key material is already the footgun
  // (recoverable wrap key at the call site); the fixed header only raises
  // it to the named combo. Refusal follows either error pair.
  const callWithKey =
    signals.hasCreateCipherIv && signals.hasWrapKeyMaterial;
  if (combo) {
    findings.push(
      finding(
        "js-aes-sealed-blob-unwrap",
        "error",
        "JS AES sealed-blob unwrap footgun: wrap-key material + create*iv + fixed hdr — bankrupt harden refuses. Prefer unwrap inside WASM / avoid shipping recoverable wrap keys; this gate does not implement white-box AES.",
        [
          signals.evidence.key,
          signals.evidence.cipher,
          signals.evidence.hdr,
        ]
          .filter(Boolean)
          .join("; "),
      ),
    );
  }

  // Dedup by id (keep highest severity).
  const byId = new Map<JsAesUnwrapFindingId, JsAesUnwrapFinding>();
  for (const f of findings) {
    const prev = byId.get(f.id);
    if (!prev || (prev.severity === "warning" && f.severity === "error")) {
      byId.set(f.id, f);
    }
  }
  const deduped = [...byId.values()];
  const shouldRefuseBankrupt = combo || callWithKey;

  return {
    schema: JS_AES_UNWRAP_SCHEMA,
    path: pathLabel,
    sha256Prefix,
    findings: deduped,
    looksExposed: deduped.length > 0,
    shouldRefuseBankrupt,
    hasWrapKeyMaterial: signals.hasWrapKeyMaterial,
    hasCreateCipherIv: signals.hasCreateCipherIv,
    hasFixedSealedHdr: signals.hasFixedSealedHdr,
    ...(truncated ? { truncated: true } : {}),
    oneLineAdvice:
      deduped.length === 0
        ? truncated
          ? `No JS AES wrap-key + create*iv + fixed-hdr sealed-blob unwrap footgun detected in the first ${MAX_SCAN_CHARS} characters; the scan window was truncated and the rest of the source was not linted.`
          : "No JS AES wrap-key + create*iv + fixed-hdr sealed-blob unwrap footgun detected (heuristic)."
        : shouldRefuseBankrupt
          ? "ERROR: JS holds recoverable AES wrap key + createDecipheriv/createCipheriv + fixed sealed hdr. Move unwrap out of JS or stop shipping key material; bankrupt refuses unless allowJsAesUnwrap / --allow-js-aes-unwrap / allow_js_aes_unwrap. Not white-box AES — defensive gate only."
          : "WARNING: Partial JS AES unwrap signals — avoid hex wrap keys and fixed hdr beacons next to create*iv for entitlement params.",
  };
}

/**
 * Read at most the scan window instead of materialising the whole file. The
 * character window is applied by {@link lintJsAesUnwrapSource}, so read enough
 * bytes to always exceed it (UTF-8 is at most 4 bytes per code point) and let
 * that function set `truncated` — a multi-GB bundle named by an explicit path
 * would otherwise be loaded whole before the window applied.
 */
export function readJsAesScanPrefix(abs: string): string {
  const limit = MAX_SCAN_CHARS * 4 + 4;
  const fd = openSync(abs, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
  try {
    const stats = fstatSync(fd);
    if (!stats.isFile()) {
      throw new Error(`js-aes-unwrap target is not a regular file: ${abs}`);
    }
    const length = Math.min(stats.size, limit);
    const buf = Buffer.allocUnsafe(length);
    let offset = 0;
    while (offset < length) {
      const read = readSync(fd, buf, offset, length - offset, offset);
      if (read <= 0) break;
      offset += read;
    }
    return (offset === length ? buf : buf.subarray(0, offset)).toString("utf8");
  } finally {
    closeSync(fd);
  }
}

export function lintJsAesUnwrapFile(filePath: string): JsAesUnwrapReport {
  const abs = resolve(filePath);
  const stats = statSync(abs, { throwIfNoEntry: false });
  if (stats === undefined) {
    throw new Error(`js-aes-unwrap target not found: ${abs}`);
  }
  if (!stats.isFile()) {
    throw new Error(`js-aes-unwrap target is not a regular file: ${abs}`);
  }
  return lintJsAesUnwrapSource(readJsAesScanPrefix(abs), { path: abs });
}

function noteOnce(notes: string[], note: string): void {
  if (!notes.includes(note)) notes.push(note);
}

/**
 * Discovery must stay honest about its own bounds: a file cap, a depth cap or an
 * unreadable directory each mean the inventory is incomplete, and an empty
 * finding list must not read as a clean gate.
 */
function buildWalkGapReport(abs: string, notes: readonly string[]): JsAesUnwrapReport {
  return {
    schema: JS_AES_UNWRAP_SCHEMA,
    path: abs,
    sha256Prefix: "",
    findings: [
      {
        id: "js-aes-walk-truncated",
        severity: "warning",
        summary:
          `JS AES unwrap discovery did not lint every candidate under ${abs}; the inventory is incomplete, so an empty finding list is not a clean scan.`,
        evidence: notes.join("; ").slice(0, 400),
      },
    ],
    looksExposed: false,
    shouldRefuseBankrupt: false,
    hasWrapKeyMaterial: false,
    hasCreateCipherIv: false,
    hasFixedSealedHdr: false,
    truncated: true,
    oneLineAdvice:
      `WARNING: JS AES unwrap discovery is incomplete (${notes.length} cut-off(s)); raise the walk limits or ` +
      "lint the remaining files directly before treating the tree as clean.",
  };
}

function walkJsCandidates(
  dir: string,
  depth: number,
  out: string[],
  notes: string[],
): void {
  if (depth > MAX_WALK_DEPTH) {
    noteOnce(notes, `walk stopped at the depth limit (${MAX_WALK_DEPTH}) under ${dir}`);
    return;
  }
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch (error) {
    noteOnce(notes, `cannot read ${dir}: ${(error as Error).message}`);
    return;
  }
  for (const entry of entries) {
    // Collect one past the cap so the caller can prove more candidates existed.
    if (out.length > MAX_JS_FILES) return;
    if (entry.isDirectory()) {
      if (SKIP_DIR_NAMES.has(entry.name) || entry.name.startsWith(".")) continue;
      walkJsCandidates(join(dir, entry.name), depth + 1, out, notes);
      continue;
    }
    if (!entry.isFile()) continue;
    if (!JS_EXT.test(entry.name) && !/\.html?$/i.test(entry.name)) continue;
    out.push(join(dir, entry.name));
  }
}

/**
 * Discover JS/TS/HTML under a directory and lint each for AES unwrap footguns.
 */
export function discoverAndLintJsAesUnwrap(
  directory: string,
): readonly JsAesUnwrapReport[] {
  const abs = resolve(directory);
  if (!existsSync(abs)) {
    throw new Error(`Path not found: ${abs}`);
  }
  const st = statSync(abs);
  if (st.isFile()) {
    return [lintJsAesUnwrapFile(abs)];
  }
  const candidates: string[] = [];
  const notes: string[] = [];
  walkJsCandidates(abs, 0, candidates, notes);
  if (candidates.length > MAX_JS_FILES) {
    noteOnce(notes, `walk stopped at the file limit (${MAX_JS_FILES})`);
    candidates.length = MAX_JS_FILES;
  }
  // Hardened output is decoys by design; lint what it was built from. A single
  // unreadable candidate is a coverage gap to report, not a reason to abort the
  // whole scan (an empty result must not read as a clean gate).
  const reports: JsAesUnwrapReport[] = [];
  for (const p of withoutKnownBlaOutputs(candidates)) {
    try {
      reports.push(lintJsAesUnwrapFile(p));
    } catch (error) {
      noteOnce(notes, `cannot lint ${relative(abs, p) || p}: ${(error as Error).message}`);
    }
  }
  if (notes.length > 0) reports.push(buildWalkGapReport(abs, notes));
  return reports;
}

export function jsAesUnwrapRefuseMessage(
  report: JsAesUnwrapReport,
  filePath: string,
): string {
  return (
    `Refusing bankrupt harden/protect: JS AES sealed-blob unwrap footgun at ${filePath}` +
    ` (wrap-key material + create*iv + fixed hdr). ` +
    `Do not ship recoverable AES wrap keys in JS for entitlement params; prefer in-WASM unwrap. ` +
    `This gate does not provide white-box AES. ` +
    `To override (lab fixture only), pass allowJsAesUnwrap / --allow-js-aes-unwrap / allow_js_aes_unwrap:true.`
  );
}

export function intensityEnforcesJsAesUnwrapRefusal(intensity: string): boolean {
  return intensity === "bankrupt";
}

/** Minimal R4-shaped footgun source for tests. */
export function buildTestJsAesUnwrapFootgun(options: {
  readonly wrapKeyHex?: string;
  readonly hdrHex?: string;
  readonly omitKey?: boolean;
  readonly omitCipher?: boolean;
  readonly omitHdr?: boolean;
} = {}): string {
  const key = options.wrapKeyHex ?? "a".repeat(64);
  const hdr = options.hdrHex ?? "d17ea004";
  const parts: string[] = [
    'const crypto = require("crypto");',
    'const fs = require("fs");',
  ];
  if (!options.omitKey) {
    parts.push(`const WRAP_KEY_HEX = "${key}";`);
  }
  if (!options.omitHdr) {
    parts.push(`const SEALED_HDR = Buffer.from("${hdr}", "hex");`);
  }
  parts.push(`function unwrapSealed(buf) {`);
  if (!options.omitHdr) {
    parts.push(`  if (!buf.subarray(0, 4).equals(SEALED_HDR)) return null;`);
  }
  parts.push(`  const nonce = buf.subarray(4, 16);`);
  parts.push(`  const enc = buf.subarray(16);`);
  if (!options.omitKey) {
    parts.push(`  const key = Buffer.from(WRAP_KEY_HEX, "hex");`);
  } else {
    parts.push(`  const key = Buffer.alloc(32);`);
  }
  parts.push(`  const iv = Buffer.concat([nonce, Buffer.alloc(4)]);`);
  if (!options.omitCipher) {
    parts.push(`  const dec = crypto.createDecipheriv("aes-256-ctr", key, iv);`);
    parts.push(`  return Buffer.concat([dec.update(enc), dec.final()]);`);
  } else {
    parts.push(`  return key;`);
  }
  parts.push(`}`);
  parts.push(`module.exports = { unwrapSealed };`);
  return parts.join("\n") + "\n";
}
