/**
 * Seed-derived string encryption pass for panel.html / license.cjs (Direction-2).
 *
 * Honesty constraints (competitor-research landing design + js-aes-unwrap-lint):
 *   - Uses XOR keystream from SeededPrng.derive("string.encrypt") — NOT JS AES.
 *   - Never introduces JS-held AES wrap-key + createDecipheriv (lint footgun).
 *   - Runtime stub reconstructs the original UTF-8 string; equivalence is proven
 *     by tests / CrackMe v8 fixture runs — not by claiming "unbreakable".
 *
 * MCP: bla_encrypt_strings.
 */

import { parse } from "@babel/parser";
import _traverse from "@babel/traverse";
import { createHash } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  statSync,
} from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { SeededPrng } from "../core/prng.js";
import {
  type DecoderMix,
  LEGACY_DECODER_MIX,
  deriveDecoderMix,
  entryPadByte,
  renderDecoderFunction,
} from "./string-decoder-stub.js";
import { writeRawFileAtomicSync } from "./protector.js";
import { assertSafeOutDir } from "../core/output-path.js";
import {
  classifySensitiveLiteral,
  lintPlaintextSecretsSource,
} from "./plaintext-secret-lint.js";

type UnwrapDefault<T> = T extends { readonly default: infer D } ? D : T;
type TraverseFn = UnwrapDefault<typeof _traverse>;
const traverse: TraverseFn =
  typeof _traverse === "function"
    ? (_traverse as unknown as TraverseFn)
    : (_traverse as unknown as { readonly default: TraverseFn }).default;

export const ENCRYPT_STRINGS_SCHEMA = "bla-encrypt-strings/v1" as const;

export interface EncryptStringsOptions {
  readonly path: string;
  readonly seed: string;
  readonly outDir?: string;
  /** Also encrypt warning-class URL literals (default true). */
  readonly includeUrls?: boolean;
  /**
   * Lab/testing escape hatch: allow writing output even when the
   * post-transform plaintext-secret lint still finds a sensitive literal.
   * Default false so a normal run fails closed.
   */
  readonly allowPlaintextSurvivors?: boolean;
  readonly dryRun?: boolean;
}

export interface EncryptStringsFileResult {
  readonly path: string;
  readonly relativeName: string;
  readonly encryptedCount: number;
  readonly skippedCount: number;
  readonly literals: readonly string[];
  readonly written: boolean;
  readonly outPath: string;
  /** False when this file's transformed output still trips the plaintext-secret lint. */
  readonly postLintClean?: boolean;
  /** Set when this file was not rewritten at all, and why. */
  readonly blocked?: string;
}

export interface EncryptStringsReport {
  readonly schema: typeof ENCRYPT_STRINGS_SCHEMA;
  readonly seedTag: string;
  readonly files: readonly EncryptStringsFileResult[];
  readonly totalEncrypted: number;
  readonly postLintClean: boolean;
  /** True when the target walk hit its depth/file cap (or a directory was unreadable). */
  readonly truncated?: boolean;
  readonly honestyNote: string;
  readonly status: "ok" | "noop" | "partial" | "refused" | "error";
  readonly error?: string;
}

/**
 * A fingerprint of one encrypted literal: stable across runs, useless to an
 * agent that wants the value back.
 */
export interface EncryptedLiteralFingerprint {
  readonly chars: number;
  readonly sha256: string;
}

/** `EncryptStringsFileResult` without the cleartext `literals`. */
export interface RedactedEncryptStringsFileResult
  extends Omit<EncryptStringsFileResult, "literals"> {
  readonly literalFingerprints: readonly EncryptedLiteralFingerprint[];
}

export interface RedactedEncryptStringsReport extends Omit<EncryptStringsReport, "files"> {
  readonly files: readonly RedactedEncryptStringsFileResult[];
}

/**
 * The report as the MCP tool should return it. `literals` carries the cleartext
 * values the pass removed — useful to a local operator, but the MCP caller is
 * the agent being blinded, so its copy keeps the counts and a stable digest per
 * literal instead of the value itself.
 */
export function redactEncryptStringsReport(
  report: EncryptStringsReport,
): RedactedEncryptStringsReport {
  return {
    ...report,
    files: report.files.map(({ literals, ...file }) => ({
      ...file,
      literalFingerprints: literals.map((literal) => ({
        chars: literal.length,
        sha256: createHash("sha256").update(literal, "utf8").digest("hex").slice(0, 16),
      })),
    })),
  };
}

const TARGET_NAMES = new Set([
  "panel.html",
  "panel.htm",
  "license.cjs",
  "license.js",
  "vault.cjs",
  "gate.cjs",
]);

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

const SCAN_EXT = /\.(?:html?|[cm]?js|tsx?|mts|cts)$/i;

function walkEncryptTargets(root: string, depth: number, out: string[]): boolean {
  if (depth > 6 || out.length >= 48) return true;
  let entries;
  try {
    entries = readdirSync(root, { withFileTypes: true });
  } catch {
    return true;
  }
  let truncated = false;
  for (const ent of entries) {
    if (out.length >= 48) {
      truncated = true;
      break;
    }
    if (ent.name.startsWith(".") && ent.name !== ".fixture") continue;
    const full = join(root, ent.name);
    if (ent.isDirectory()) {
      if (SKIP_DIR_NAMES.has(ent.name)) continue;
      if (walkEncryptTargets(full, depth + 1, out)) truncated = true;
    } else if (ent.isFile() && SCAN_EXT.test(ent.name)) {
      if (
        /\.d\.ts$/i.test(ent.name) ||
        /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(ent.name) ||
        /\.(?:min|shielded)\.[cm]?js$/i.test(ent.name)
      ) {
        continue;
      }
      out.push(full);
    }
  }
  return truncated;
}

function listTargets(pathIn: string): { targets: string[]; truncated: boolean } {
  const abs = resolve(pathIn);
  if (!existsSync(abs)) return { targets: [], truncated: false };
  const st = statSync(abs);
  if (st.isFile()) return { targets: [abs], truncated: false };
  const out: string[] = [];
  for (const name of TARGET_NAMES) {
    const p = join(abs, name);
    // Only a regular top-level file is a target. A symlink here (for example a
    // planted `license.cjs` pointing outside the project) must not be rewritten
    // in place, because the in-place writer allows link write-through.
    let entry;
    try {
      entry = lstatSync(p);
    } catch {
      continue;
    }
    if (entry.isFile()) out.push(p);
  }
  const truncated = walkEncryptTargets(abs, 0, out);
  return { targets: [...new Set(out)], truncated };
}

const HONESTY =
  "XOR string hiding raises static grepping cost only. " +
  "It is NOT white-box AES and does not claim resistance to runtime dump / REA. " +
  "Run BEFORE --self-seal (mutating a sealed sibling invalidates integrity hashes). " +
  "Prove equivalence with verify / CrackMe fixture / REA — never with collision luck.";

function seedTag(seed: string): string {
  return createHash("sha256")
    .update(`string.encrypt|${seed}`)
    .digest("hex")
    .slice(0, 12);
}

/** Deterministic keystream byte for index i under a string.encrypt PRNG. */
export function keystreamByte(prng: SeededPrng, i: number): number {
  const lane = new SeededPrng(
    createHash("sha256")
      .update(prng.seedString)
      .update(`ks:${i >> 2}`)
      .digest("hex"),
  );
  const word = lane.nextUint32();
  return (word >>> ((i & 3) * 8)) & 0xff;
}

export function buildKeystream(prng: SeededPrng, length: number): Buffer {
  const buf = Buffer.alloc(length);
  for (let i = 0; i < length; i++) buf[i] = keystreamByte(prng, i);
  return buf;
}

export function xorEncodeToBytes(plain: string, keystream: Buffer): number[] {
  const buf = Buffer.from(plain, "utf8");
  const out: number[] = new Array(buf.length);
  for (let i = 0; i < buf.length; i++) {
    out[i] = buf[i]! ^ keystream[i % keystream.length]!;
  }
  return out;
}

export function xorDecodeBytes(bytes: readonly number[], keystream: Buffer): string {
  const out = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    out[i] = (bytes[i]! ^ keystream[i % keystream.length]!) & 0xff;
  }
  return out.toString("utf8");
}

/**
 * Derive a per-entry keystream slice from the master keystream so a table row
 * does not repeat the byte-0 XOR pad of a row one keystream-length earlier
 * (eliminating many-time-pad cross-row plaintext recovery when a benign SQL/URL
 * row is known). Both keystream lookups repeat with the keystream length, so only
 * the additive `i * a` term separates such rows: an odd `a` keeps it non-zero for
 * every distance below 256 rows, so a pad can only repeat across that 256-row
 * wrap.
 */
export function deriveEntryKeystream(
  keystream: Buffer,
  entryIndex: number,
  byteLength: number,
  mix: DecoderMix = LEGACY_DECODER_MIX,
): Buffer {
  const len = Math.max(1, byteLength);
  const out = Buffer.alloc(len);
  for (let j = 0; j < len; j++) {
    out[j] = entryPadByte(keystream, entryIndex, j, mix);
  }
  return out;
}

function encodeByteCsv(bytes: readonly number[]): string {
  // Comma-separated decimals — avoids lane-independence "[n,n,n,n]" tables and
  // plaintext-secret hex/base64/high-entropy string classifiers.
  return bytes.join(",");
}

function buildRuntimeStub(
  table: readonly (readonly number[])[],
  keystream: Buffer,
  fnName: string,
  tableName: string,
  ksName: string,
  mix: DecoderMix,
): string {
  const parse = 'split(",").map(Number)';
  const tableLit =
    "[" +
    table.map((row) => JSON.stringify(encodeByteCsv(row)) + "." + parse).join(",") +
    "]";
  const ksLit = JSON.stringify(encodeByteCsv(Array.from(keystream))) + "." + parse;
  return (
    `var ${tableName}=${tableLit};` +
    `var ${ksName}=${ksLit};` +
    renderDecoderFunction({ fnName, tableName, ksName }, mix) +
    `var _blaS=${fnName};var _blaT=${tableName};`
  );
}

function shouldEncrypt(lit: string, includeUrls: boolean): boolean {
  const id = classifySensitiveLiteral(lit);
  if (!id) return false;
  if (id === "plaintext-url-endpoint" && !includeUrls) return false;
  return true;
}

interface LiteralSpan {
  readonly start: number;
  readonly end: number;
  readonly value: string;
  readonly wrapJsxExpr?: boolean;
}

function isNonReplaceableStringPosition(path: {
  readonly node: unknown;
  readonly parent: unknown;
  readonly parentPath?: { readonly node?: unknown; readonly parent: unknown; readonly parentPath?: unknown } | null;
}): boolean {
  const node = path.node as Record<string, unknown>;
  const parent = path.parent as Record<string, unknown> | null | undefined;
  if (!parent) return false;
  const pType = parent.type;

  // Ambient TypeScript declarations (`declare const`, `declare enum`, `declare module`, etc.)
  let cur: { readonly node?: unknown; readonly parentPath?: unknown } | null | undefined = path;
  while (cur) {
    const curNode = cur.node as Record<string, unknown> | undefined;
    if (curNode?.declare === true) return true;
    cur = cur.parentPath as { readonly node?: unknown; readonly parentPath?: unknown } | null | undefined;
  }

  // Module specifiers in import / export declarations
  if (
    (pType === "ImportDeclaration" ||
      pType === "ExportAllDeclaration" ||
      pType === "ExportNamedDeclaration" ||
      pType === "ImportExpression") &&
    parent.source === node
  ) {
    return true;
  }
  if (
    pType === "ImportSpecifier" || pType === "ExportSpecifier" ||
    pType === "ExportNamespaceSpecifier" || pType === "ImportAttribute" ||
    pType === "Directive"
  ) {
    return true;
  }
  // TypeScript literal types, enum member identifiers, or module references
  if (
    pType === "TSLiteralType" ||
    pType === "TSExternalModuleReference" ||
    pType === "TSImportType" ||
    (pType === "TSEnumMember" && parent.id === node)
  ) {
    return true;
  }
  // Non-computed object / class keys or destructuring pattern keys
  if (
    (pType === "ObjectProperty" ||
      pType === "ObjectMethod" ||
      pType === "ClassProperty" ||
      pType === "ClassMethod" ||
      pType === "TSPropertySignature" ||
      pType === "TSMethodSignature") &&
    parent.key === node &&
    parent.computed !== true
  ) {
    return true;
  }
  if (pType === "ObjectProperty" && path.parentPath?.parent) {
    const grand = path.parentPath.parent as Record<string, unknown>;
    if (grand.type === "ObjectPattern") return true;
  }
  // CommonJS require("...") or dynamic import("...")
  if (pType === "CallExpression") {
    const callee = parent.callee as Record<string, unknown> | undefined;
    const args = parent.arguments as unknown[] | undefined;
    if (
      args?.[0] === node &&
      (callee?.type === "Import" ||
        (callee?.type === "Identifier" && callee.name === "require"))
    ) {
      return true;
    }
  }
  return false;
}

function collectJsLiteralSpans(source: string): {
  spans: LiteralSpan[];
  prologueEnd: number;
  /** Names the program itself declares at top level: the decoder stub lands there too. */
  programNames: Set<string>;
} {
  try {
    const ast = parse(source, {
      sourceType: "unambiguous",
      allowReturnOutsideFunction: true,
      allowImportExportEverywhere: true,
      allowSuperOutsideMethod: true,
      plugins: ["typescript", "jsx", "decorators-legacy"],
    });
    const spans: LiteralSpan[] = [];
    // The stub is spliced at program scope, before the customer statements.
    // Babel's Program binding table covers every top-level var/let/const/
    // function/class/import/destructuring binding while excluding block and
    // nested-function locals.
    const programNames = new Set<string>();
    traverse(ast, {
      Program(path) {
        for (const name of Object.keys(path.scope.bindings)) programNames.add(name);
      },
      StringLiteral(path) {
        if (isNonReplaceableStringPosition(path)) return;
        const { start, end, value } = path.node;
        if (typeof start === "number" && typeof end === "number") {
          const wrapJsxExpr =
            path.parent.type === "JSXAttribute" && path.parent.value === path.node;
          spans.push({
            start,
            end,
            value,
            ...(wrapJsxExpr ? { wrapJsxExpr: true } : {}),
          });
        }
      },
      TemplateLiteral(path) {
        if (
          path.parent.type === "TaggedTemplateExpression" ||
          path.node.expressions.length > 0 ||
          path.node.quasis.length !== 1 ||
          isNonReplaceableStringPosition(path)
        ) {
          return;
        }
        const quasi = path.node.quasis[0];
        const { start, end } = path.node;
        const value = quasi?.value.cooked ?? quasi?.value.raw ?? "";
        if (typeof start === "number" && typeof end === "number") {
          spans.push({ start, end, value });
        }
      },
    });
    spans.sort((a, b) => a.start - b.start);
    const prologueEnd = ast.program.directives.at(-1)?.end ?? ast.program.interpreter?.end ?? 0;
    return { spans, prologueEnd, programNames };
  } catch {
    // Without a parse, string positions and directive boundaries cannot be
    // determined safely. The original still goes through the post-lint.
    return { spans: [], prologueEnd: 0, programNames: new Set<string>() };
  }
}

/**
 * True only when the source actually declares the generated `_blaS` / `_blaT`
 * decrypt helpers. A bare substring — a string literal, a comment, an unrelated
 * identifier — must not disable the whole pass: that shipped cleartext while the
 * report stayed silent about it.
 */
function hasBlaDecryptStub(source: string): boolean {
  let ast;
  try {
    ast = parse(source, {
      sourceType: "unambiguous",
      allowReturnOutsideFunction: true,
      allowImportExportEverywhere: true,
      allowSuperOutsideMethod: true,
      plugins: ["typescript", "jsx", "decorators-legacy"],
    });
  } catch {
    return false;
  }
  const declared = new Set<string>();
  traverse(ast, {
    VariableDeclarator(path) {
      const id = path.node.id;
      if (id.type === "Identifier" && (id.name === "_blaS" || id.name === "_blaT")) {
        declared.add(id.name);
      }
    },
  });
  return declared.has("_blaS") && declared.has("_blaT");
}

function transformJsSource(
  source: string,
  prng: SeededPrng,
  includeUrls: boolean,
): {
  readonly code: string;
  readonly encrypted: string[];
  readonly skipped: number;
  /** Set when the file must not be rewritten at all; the caller reports it. */
  readonly blocked?: string;
} {
  // Never re-encrypt a file that already carries the _blaS decrypt stub. The
  // substring check is only a fast pre-filter; the AST decides, so a program
  // that merely mentions the names in a string or comment is still encrypted.
  if (
    source.includes("var _blaS=") &&
    source.includes("var _blaT=") &&
    hasBlaDecryptStub(source)
  ) {
    return { code: source, encrypted: [], skipped: 0 };
  }

  const { spans, prologueEnd, programNames } = collectJsLiteralSpans(source);
  const replaceable: LiteralSpan[] = [];
  const unique: string[] = [];
  const seen = new Set<string>();
  let skipped = 0;
  for (const span of spans) {
    if (!shouldEncrypt(span.value, includeUrls)) {
      skipped += 1;
      continue;
    }
    replaceable.push(span);
    if (!seen.has(span.value)) {
      seen.add(span.value);
      unique.push(span.value);
    }
  }
  if (unique.length === 0 || replaceable.length === 0) {
    return { code: source, encrypted: [], skipped };
  }

  // The stub declares `_blaS` / `_blaT` at program scope. Injecting it over a
  // top-level binding of either name is a load-time SyntaxError, so the pass
  // refuses the file instead of shipping code that cannot run.
  for (const reserved of ["_blaS", "_blaT"] as const) {
    if (programNames.has(reserved)) {
      return {
        code: source,
        encrypted: [],
        skipped,
        blocked:
          `the target declares ${reserved} at program scope, the name the BLA decoder stub also declares; ` +
          `rename it or encrypt after the build step`,
      };
    }
  }

  const maxLen = Math.max(
    ...unique.map((u) => Buffer.byteLength(u, "utf8")),
    32,
  );
  // Seed-derived mixing constants + decoder shape (drawn from an independent
  // substream so the keystream bytes and decoy identifiers below stay
  // reproducible). This removes the build-invariant arithmetic signature a
  // structural de-blinding tool would key on.
  const mix = deriveDecoderMix(prng);
  const keystream = buildKeystream(prng, Math.max(64, maxLen));
  const table = unique.map((u, idx) =>
    xorEncodeToBytes(
      u,
      deriveEntryKeystream(keystream, idx, Buffer.byteLength(u, "utf8"), mix),
    ),
  );
  const usedStubNames = new Set<string>([...programNames, "_blaS", "_blaT"]);
  const drawStubName = (hint: string): string => {
    for (let attempt = 0; attempt < 32; attempt++) {
      const candidate = prng.identifier({ style: "camel", hint, entropy: 3 });
      if (!usedStubNames.has(candidate)) {
        usedStubNames.add(candidate);
        return candidate;
      }
    }
    let suffix = 0;
    while (usedStubNames.has(`_${hint}${suffix}`)) suffix++;
    const fallback = `_${hint}${suffix}`;
    usedStubNames.add(fallback);
    return fallback;
  };
  const fnName = drawStubName("resolveBundleSlot");
  const tableName = drawStubName("catalogFrameTable");
  const ksName = drawStubName("sessionKeyMask");
  const stub = buildRuntimeStub(table, keystream, fnName, tableName, ksName, mix);

  const indexByLiteral = new Map<string, number>();
  unique.forEach((lit, i) => {
    indexByLiteral.set(lit, i);
  });

  // Splice AST spans in reverse order so earlier offsets stay valid.
  let body = source;
  const descending = [...replaceable].sort((a, b) => b.start - a.start);
  for (const span of descending) {
    const idx = indexByLiteral.get(span.value);
    if (idx === undefined) continue;
    const callExpr = span.wrapJsxExpr ? `{${fnName}(${idx})}` : `(${fnName}(${idx}))`;
    body = `${body.slice(0, span.start)}${callExpr}${body.slice(span.end)}`;
  }

  // Keep all directives and the shebang before the helper. The newline
  // terminates even a directive with no explicit semicolon.
  return {
    code: `${body.slice(0, prologueEnd)}\n${stub}\n${body.slice(prologueEnd)}`,
    encrypted: unique,
    skipped,
  };
}

function transformHtml(
  source: string,
  prng: SeededPrng,
  includeUrls: boolean,
): {
  readonly code: string;
  readonly encrypted: string[];
  readonly skipped: number;
  readonly blocked?: string;
} {
  const scriptRe = /(<script\b[^>]*>)([\s\S]*?)(<\/script>)/gi;
  const classifyScript = (openStr: string, body: string): { executable: boolean; isModule: boolean } => {
    if (/\bsrc\s*=/.test(openStr) && body.trim().length === 0) {
      return { executable: false, isModule: false };
    }
    const typeMatch = openStr.match(/\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
    const rawType = (typeMatch?.[1] ?? typeMatch?.[2] ?? typeMatch?.[3] ?? "")
      .trim()
      .toLowerCase();
    if (
      rawType.length > 0 &&
      rawType !== "module" &&
      rawType !== "text/javascript" &&
      rawType !== "application/javascript" &&
      rawType !== "text/ecmascript" &&
      rawType !== "application/ecmascript"
    ) {
      return { executable: false, isModule: false };
    }
    return { executable: true, isModule: rawType === "module" };
  };

  // Classic (non-module) inline scripts share the page's global scope: injecting
  // `var _blaS` / `var _blaT` into one collides with a top-level lexical binding
  // of the same name in any other classic script on the page.
  const classicOwners = new Map<number, Set<string>>();
  let preIndex = 0;
  for (const match of source.matchAll(scriptRe)) {
    const [, open, body] = match;
    const { executable, isModule } = classifyScript(String(open), String(body));
    if (!executable) continue;
    const idx = preIndex++;
    if (isModule) continue;
    const { programNames } = collectJsLiteralSpans(String(body));
    const owned = ["_blaS", "_blaT"].filter((name) => programNames.has(name));
    if (owned.length > 0) classicOwners.set(idx, new Set(owned));
  }

  const allEncrypted: string[] = [];
  const blockedReasons: string[] = [];
  let skipped = 0;
  let any = false;
  let scriptIndex = 0;
  const code = source.replace(scriptRe, (_m, open, body, close) => {
    const openStr = String(open);
    const bodyStr = String(body);
    const { executable, isModule } = classifyScript(openStr, bodyStr);
    if (!executable) return `${open}${body}${close}`;
    const currentScriptIdx = scriptIndex++;
    const result = transformJsSource(
      bodyStr,
      prng.derive(`html:${currentScriptIdx}`),
      includeUrls,
    );
    skipped += result.skipped;
    if (result.blocked !== undefined) {
      blockedReasons.push(`inline script ${currentScriptIdx + 1}: ${result.blocked}`);
      return `${open}${body}${close}`;
    }
    if (result.encrypted.length > 0 && !isModule) {
      const otherCollisions: string[] = [];
      for (const [ownerIdx, names] of classicOwners) {
        if (ownerIdx === currentScriptIdx) continue;
        for (const name of names) otherCollisions.push(`${name} (inline script ${ownerIdx + 1})`);
      }
      if (otherCollisions.length > 0) {
        blockedReasons.push(
          `inline script ${currentScriptIdx + 1}: the BLA decoder stub would collide with ${otherCollisions.join(", ")} in another classic <script> sharing the global scope`,
        );
        return `${open}${body}${close}`;
      }
    }
    if (result.encrypted.length > 0) {
      any = true;
      allEncrypted.push(...result.encrypted);
      return `${open}${result.code}${close}`;
    }
    return `${open}${body}${close}`;
  });
  if (blockedReasons.length > 0) {
    return { code: source, encrypted: [], skipped, blocked: blockedReasons.join("; ") };
  }
  if (!any) return { code: source, encrypted: [], skipped };
  return { code, encrypted: allEncrypted, skipped };
}

export function encryptStrings(options: EncryptStringsOptions): EncryptStringsReport {
  try {
    if (typeof options.seed !== "string" || options.seed.length === 0) {
      return {
        schema: ENCRYPT_STRINGS_SCHEMA,
        seedTag: "",
        files: [],
        totalEncrypted: 0,
        postLintClean: false,
        honestyNote: HONESTY,
        status: "error",
        error: "seed is required for reproducible string encryption",
      };
    }
    const { targets, truncated } = listTargets(options.path);
    if (targets.length === 0) {
      return {
        schema: ENCRYPT_STRINGS_SCHEMA,
        seedTag: seedTag(options.seed),
        files: [],
        totalEncrypted: 0,
        postLintClean: true,
        honestyNote: HONESTY,
        status: "noop",
        error: `no panel.html / license.cjs under ${options.path}`,
      };
    }

    const absPath = resolve(options.path);
    const isSingleFileInput = existsSync(absPath) && statSync(absPath).isFile();
    const baseRoot = isSingleFileInput ? dirname(absPath) : absPath;
    const rootPrng = new SeededPrng(options.seed).derive("string.encrypt");
    const includeUrls = options.includeUrls !== false;
    const allowPlaintextSurvivors = options.allowPlaintextSurvivors === true;
    const outDir = options.outDir ? resolve(options.outDir) : null;
    if (outDir) assertSafeOutDir(outDir);
    if (outDir && !options.dryRun) mkdirSync(outDir, { recursive: true });

    const files: EncryptStringsFileResult[] = [];
    let postLintClean = true;
    const blocked: string[] = [];
    let totalEncrypted = 0;

    for (const file of targets) {
      const source = readFileSync(file, "utf8");
      const isHtml = /\.html?$/i.test(file);
      const relFromRoot = isSingleFileInput
        ? basename(file)
        : relative(baseRoot, file) || basename(file);
      const normalizedRel = relFromRoot.replace(/\\/g, "/");
      const filePrng = rootPrng.derive(normalizedRel);
      const result = isHtml
        ? transformHtml(source, filePrng, includeUrls)
        : transformJsSource(source, filePrng, includeUrls);
      if (result.blocked !== undefined) {
        // The file is untouched: report it and move on so the caller can rename
        // the colliding binding and run again.
        files.push({
          path: file,
          relativeName: normalizedRel,
          encryptedCount: 0,
          skippedCount: 0,
          literals: [],
          written: false,
          outPath: outDir ? join(outDir, relFromRoot) : file,
          blocked: result.blocked,
        });
        blocked.push(`${normalizedRel}: ${result.blocked}`);
        continue;
      }

      const outPath = outDir ? join(outDir, relFromRoot) : file;
      const lint = lintPlaintextSecretsSource(result.code, { path: outPath });
      const refused = lint.shouldRefuseBankrupt;
      if (refused) postLintClean = false;
      let written = false;
      if ((!refused || allowPlaintextSurvivors) && result.encrypted.length > 0 && !options.dryRun) {
        if (outDir) mkdirSync(dirname(outPath), { recursive: true });
        // Same atomic, link-guarded writer the rest of the engine uses: an
        // outDir copy must not follow a planted symlink/hardlink, while the
        // in-place rewrite of the caller's own file keeps that opt-in.
        writeRawFileAtomicSync(outPath, result.code, "utf8", {
          allowLinkWriteThrough: outDir === null,
        });
        written = true;
      }

      if (
        result.encrypted.length === 0 &&
        !isSingleFileInput &&
        !TARGET_NAMES.has(basename(file).toLowerCase()) &&
        targets.length > 1
      ) {
        continue;
      }

      totalEncrypted += result.encrypted.length;
      files.push({
        path: file,
        relativeName: normalizedRel,
        encryptedCount: result.encrypted.length,
        skippedCount: result.skipped,
        literals: result.encrypted.map((s) =>
          s.length > 80 ? `${s.slice(0, 80)}…` : s,
        ),
        written,
        outPath,
        ...(refused ? { postLintClean: false } : {}),
      });
    }

    return {
      schema: ENCRYPT_STRINGS_SCHEMA,
      seedTag: seedTag(options.seed),
      files,
      totalEncrypted,
      postLintClean,
      ...(truncated ? { truncated: true } : {}),
      honestyNote: HONESTY,
      status:
        blocked.length > 0
          ? "refused"
          : postLintClean
            ? totalEncrypted === 0
              ? "noop"
              : "ok"
            : allowPlaintextSurvivors
              ? "partial"
              : "refused",
      ...(blocked.length > 0
        ? { error: blocked.join("; ") }
        : !postLintClean
          ? {
              error: allowPlaintextSurvivors
                ? "post-transform plaintext-secret lint found survivors; output was written only because allowPlaintextSurvivors=true"
                : "post-transform plaintext-secret lint refused the result; no refused output was written",
            }
          : {}),
    };
  } catch (err) {
    return {
      schema: ENCRYPT_STRINGS_SCHEMA,
      seedTag: "",
      files: [],
      totalEncrypted: 0,
      postLintClean: false,
      honestyNote: HONESTY,
      status: "error",
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
