/**
 * Stable panel-derive ABI lint + rewrite (red-blue round-3 / round-4 residual).
 *
 * Detects durable entitlement panel helpers such as `__vaultPanelDerive_r3`,
 * local `deriveLocal` entrypoints, classic FNV prime literals, and the
 * offline-oracle packaging of a callable derive beside plaintext
 * `panelTokenSha256` (seal digest or in-source compare target).
 *
 * At maximum/bankrupt, protect rewrites `__vaultPanelDerive*` and `deriveLocal`
 * to seed-stable `_blaPd_*` / `_blaPdLocal_*` names (same root seed → same
 * rename across JS + HTML). Round-4 oracle combo (deriveLocal + panelTokenSha256,
 * including sibling seal.json) is severity **error** and bankrupt refuses
 * unless `allowPanelOfflineOracle`.
 *
 * Lab fixtures that must keep the stable ABI / oracle packaging can pass
 * `allowStablePanelDeriveAbi` / `--allow-stable-panel-derive` and/or
 * `allowPanelOfflineOracle` / `--allow-panel-offline-oracle`.
 *
 * DEFENSIVE ONLY — rename is not a cryptographic fix for the oracle; honesty
 * bound: scrub digests / avoid shipping callable derive UI when possible.
 */

import { createHash } from "node:crypto";
import { parse } from "@babel/parser";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, basename, join, relative, resolve } from "node:path";
import { findSiblingSealSidecars } from "./seal-commitment-lint.js";
import { withoutKnownBlaOutputs } from "../core/output-registry.js";

export const PANEL_DERIVE_ABI_SCHEMA = "bla-panel-derive-abi-lint/v1" as const;

export type PanelDeriveFindingId =
  | "stable-panel-derive-global"
  | "stable-local-derive"
  | "classic-fnv-prime-literal"
  | "panel-token-sha-oracle"
  | "panel-derive-input-oversized"
  | "panel-derive-walk-truncated";

export type PanelDeriveSeverity = "warning" | "error";

export interface PanelDeriveFinding {
  readonly id: PanelDeriveFindingId;
  readonly severity: PanelDeriveSeverity;
  readonly summary: string;
  readonly evidence: string;
}

export interface PanelDeriveAbiReport {
  readonly schema: typeof PANEL_DERIVE_ABI_SCHEMA;
  readonly path: string;
  readonly findings: readonly PanelDeriveFinding[];
  readonly looksExposed: boolean;
  /** True when bankrupt/maximum should rewrite stable symbols. */
  readonly shouldRewriteOrRefuse: boolean;
  /**
   * True when bankrupt should refuse: callable local derive + plaintext
   * panelTokenSha256 offline-oracle packaging (same file or sibling seal).
   */
  readonly shouldRefuseBankrupt: boolean;
  readonly oneLineAdvice: string;
  readonly stableSymbols: readonly string[];
  readonly localDeriveSymbols: readonly string[];
  /** True when the source exceeded the scan window and only its head was linted. */
  readonly truncated?: boolean;
}

const STABLE_PANEL_DERIVE = /__vaultPanelDerive(?:_[A-Za-z0-9]+)?/g;

/** Stable local panel derive name that survived R3 global rewrite. */
const LOCAL_DERIVE_DECL =
  /\bfunction\s+deriveLocal\b|\b(?:const|let|var)\s+deriveLocal\s*=/;

const PANEL_TOKEN_SHA = /\bpanelTokenSha256\b/;

const CLASSIC_FNV =
  /\b0x811c9dc5\b|\b2166136261\b|\b0x01000193\b|\b16777619\b/gi;

function finding(
  id: PanelDeriveFindingId,
  severity: PanelDeriveSeverity,
  summary: string,
  evidence: string,
): PanelDeriveFinding {
  return {
    id,
    severity,
    summary,
    evidence: evidence.slice(0, 160),
  };
}

/**
 * Strip protect-internal seed suffixes so JS + HTML inline scripts share
 * the same panel-derive rename under one harden/protect seed.
 */
export function panelDeriveSeedRoot(seed: string): string {
  return seed
    .replace(/:html-script-\d+$/i, "")
    .replace(/:html-bootstrap$/i, "");
}

export function panelDeriveReplacementName(seedRoot: string, original: string): string {
  const hex = createHash("sha256")
    .update(seedRoot, "utf8")
    .update("\0", "utf8")
    .update(original, "utf8")
    .digest("hex")
    .slice(0, 10);
  return `_blaPd_${hex}`;
}

export function panelLocalDeriveReplacementName(seedRoot: string, original: string): string {
  const hex = createHash("sha256")
    .update(seedRoot, "utf8")
    .update("\0local\0", "utf8")
    .update(original, "utf8")
    .digest("hex")
    .slice(0, 10);
  return `_blaPdLocal_${hex}`;
}

/** Sibling seal sidecars are small JSON files; never allocate one whole. */
const MAX_SIBLING_SEAL_BYTES = 1024 * 1024;

function siblingSealHasPanelTokenSha(
  filePath: string | undefined,
  notes?: string[],
): boolean {
  if (!filePath || filePath === "<memory>") return false;
  try {
    const dir = dirname(resolve(filePath));
    for (const sealPath of findSiblingSealSidecars(dir)) {
      const st = statSync(sealPath, { throwIfNoEntry: false });
      if (!st?.isFile()) continue;
      if (st.size > MAX_SIBLING_SEAL_BYTES) {
        noteOnce(notes ?? [], `sibling seal ${basename(sealPath)} is larger than ${MAX_SIBLING_SEAL_BYTES} bytes and was not read`);
        continue;
      }
      const body = readFileSync(sealPath, "utf8");
      if (PANEL_TOKEN_SHA.test(body)) return true;
    }
  } catch {
    return false;
  }
  return false;
}

export function lintPanelDeriveAbiSource(
  source: string,
  options: { readonly path?: string } = {},
  notes?: string[],
): PanelDeriveAbiReport {
  const pathLabel = options.path ?? "<memory>";
  const truncated = source.length > 500_000;
  const text = truncated ? source.slice(0, 500_000) : source;
  const findings: PanelDeriveFinding[] = [];
  const symbols = new Set<string>();
  const localSymbols = new Set<string>();

  STABLE_PANEL_DERIVE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = STABLE_PANEL_DERIVE.exec(text)) !== null) {
    symbols.add(m[0]!);
  }
  if (symbols.size > 0) {
    const list = [...symbols].sort();
    findings.push(
      finding(
        "stable-panel-derive-global",
        "error",
        "Stable panel derive global/ABI survived — rename or let bankrupt protect rewrite to _blaPd_*.",
        list.join(","),
      ),
    );
  }

  const hasLocalDecl = /\bfunction\s+deriveLocal\b/.test(text) || LOCAL_DERIVE_DECL.test(text);
  if (hasLocalDecl) {
    localSymbols.add("deriveLocal");
    findings.push(
      finding(
        "stable-local-derive",
        "error",
        "Stable local deriveLocal panel entrypoint — rename or let maximum/bankrupt protect rewrite to _blaPdLocal_*.",
        "deriveLocal",
      ),
    );
  }

  CLASSIC_FNV.lastIndex = 0;
  const fnvHit = text.match(CLASSIC_FNV);
  if (fnvHit && fnvHit.length > 0) {
    findings.push(
      finding(
        "classic-fnv-prime-literal",
        "warning",
        "Classic FNV prime literal(s) near panel/token code — prefer opaque/split constants when they back entitlement tokens.",
        [...new Set(fnvHit.map((s) => s.toLowerCase()))].join(","),
      ),
    );
  }

  const hasPanelTokenSha = PANEL_TOKEN_SHA.test(text);
  const siblingOracle = siblingSealHasPanelTokenSha(
    pathLabel.includes("#") ? pathLabel.replace(/#.*$/, "") : pathLabel,
    notes,
  );
  const hasLocalDerive = localSymbols.size > 0;
  if ((hasPanelTokenSha && hasLocalDerive) || (hasLocalDerive && siblingOracle)) {
    findings.push(
      finding(
        "panel-token-sha-oracle",
        "error",
        "Panel offline oracle: callable deriveLocal (or local derive) beside plaintext panelTokenSha256 (in-source or sibling seal.json) — scrub digest, avoid shipping derive UI, or refuse bankrupt.",
        hasPanelTokenSha
          ? "deriveLocal+panelTokenSha256(same-file)"
          : "deriveLocal+sibling seal.json panelTokenSha256",
      ),
    );
  } else if (hasPanelTokenSha) {
    findings.push(
      finding(
        "panel-token-sha-oracle",
        "warning",
        "Plaintext panelTokenSha256 compare target in source — offline oracle if a callable derive UI ships nearby.",
        "panelTokenSha256",
      ),
    );
  }

  const shouldRewriteOrRefuse = findings.some(
    (f) =>
      (f.id === "stable-panel-derive-global" || f.id === "stable-local-derive") &&
      f.severity === "error",
  );
  const shouldRefuseBankrupt = findings.some(
    (f) => f.id === "panel-token-sha-oracle" && f.severity === "error",
  );

  return {
    schema: PANEL_DERIVE_ABI_SCHEMA,
    path: pathLabel,
    findings,
    looksExposed: findings.length > 0,
    shouldRewriteOrRefuse,
    shouldRefuseBankrupt,
    stableSymbols: [...symbols].sort(),
    localDeriveSymbols: [...localSymbols].sort(),
    ...(truncated ? { truncated: true } : {}),
    oneLineAdvice:
      findings.length === 0
        ? truncated
          ? "No stable panel-derive ABI / local deriveLocal / panelTokenSha256 oracle footgun detected in the first 500,000 characters; the scan window was truncated and the rest of the panel was not linted."
          : "No stable panel-derive ABI / local deriveLocal / panelTokenSha256 oracle footgun detected (heuristic)."
        : shouldRefuseBankrupt
          ? "ERROR: Panel offline oracle (deriveLocal + panelTokenSha256). Bankrupt refuses unless allowPanelOfflineOracle / --allow-panel-offline-oracle. Rename alone is not a crypto fix — scrub digests / avoid derive UI. Defensive guidance only."
          : shouldRewriteOrRefuse
            ? "ERROR: Stable __vaultPanelDerive_* / deriveLocal ABI. Maximum/bankrupt protect rewrites to _blaPd_* / _blaPdLocal_*; pass allowStablePanelDeriveAbi / --allow-stable-panel-derive to keep. Defensive guidance only."
            : "WARNING: Classic FNV primes and/or panelTokenSha256 remain as readable literals — scrub or split when feasible.",
  };
}

/**
 * A file past this ceiling is not read at all: the gate must never materialise a
 * multi-GB bundle just to lint a 500k-character window.
 */
const MAX_PANEL_INPUT_BYTES = 8 * 1024 * 1024;

/**
 * A file past the read ceiling was never inspected. The gate cannot clear it,
 * so it says so instead of reading the whole file to lint its window.
 */
function buildOversizedInputReport(abs: string, bytes: number): PanelDeriveAbiReport {
  return {
    schema: PANEL_DERIVE_ABI_SCHEMA,
    path: abs,
    findings: [
      {
        id: "panel-derive-input-oversized",
        severity: "warning",
        summary:
          `Panel-derive lint did not inspect ${abs}: it is ${bytes} bytes, past the ` +
          `${MAX_PANEL_INPUT_BYTES}-byte read ceiling, so no derive oracle was examined.`,
        evidence: `${bytes} bytes > ${MAX_PANEL_INPUT_BYTES} bytes`,
      },
    ],
    looksExposed: false,
    shouldRewriteOrRefuse: false,
    shouldRefuseBankrupt: false,
    oneLineAdvice:
      `WARNING: panel-derive-abi lint did not inspect this file (${bytes} bytes is past the ` +
      `${MAX_PANEL_INPUT_BYTES}-byte read ceiling); split it or lint it directly before treating the artifact as clean.`,
    stableSymbols: [],
    localDeriveSymbols: [],
    truncated: true,
  };
}

export function lintPanelDeriveAbiFile(
  filePath: string,
  notes?: string[],
): PanelDeriveAbiReport {
  const abs = resolve(filePath);
  const stats = statSync(abs, { throwIfNoEntry: false });
  if (stats === undefined) {
    throw new Error(`panel-derive-abi target not found: ${abs}`);
  }
  if (!stats.isFile()) {
    throw new Error(`panel-derive-abi target is not a regular file: ${abs}`);
  }
  if (stats.size > MAX_PANEL_INPUT_BYTES) {
    return buildOversizedInputReport(abs, stats.size);
  }
  return lintPanelDeriveAbiSource(readFileSync(abs, "utf8"), { path: abs }, notes);
}

export interface PanelDeriveRewriteResult {
  readonly code: string;
  readonly rewrote: boolean;
  readonly renames: ReadonlyArray<{ readonly from: string; readonly to: string }>;
}

/**
 * Rewrite stable `__vaultPanelDerive*` and `deriveLocal` tokens to seed-stable
 * `_blaPd_<hex>` / `_blaPdLocal_<hex>`. Same seedRoot + original → same
 * replacement (cross JS/HTML under one protect seed).
 */
export function rewriteStablePanelDeriveSymbols(
  source: string,
  seed: string,
): PanelDeriveRewriteResult {
  const seedRoot = panelDeriveSeedRoot(seed);
  const symbols = new Set<string>();
  STABLE_PANEL_DERIVE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = STABLE_PANEL_DERIVE.exec(source)) !== null) {
    symbols.add(m[0]!);
  }
  const hasLocal = LOCAL_DERIVE_DECL.test(source) || /\bfunction\s+deriveLocal\b/.test(source);
  if (symbols.size === 0 && !hasLocal) {
    return { code: source, rewrote: false, renames: [] };
  }
  const renames = [...symbols]
    .sort()
    .map((from) => ({ from, to: panelDeriveReplacementName(seedRoot, from) }));
  if (hasLocal) {
    renames.push({
      from: "deriveLocal",
      to: panelLocalDeriveReplacementName(seedRoot, "deriveLocal"),
    });
  }
  // SF-18: rewrite identifiers only, at exact Babel token offsets, applied
  // back-to-front so earlier offsets stay valid. String literals and comments
  // carrying the same spelling are data, not ABI, and survive byte-exact.
  // `deriveLocal` keeps its extra guard: a preceding dot is a property access
  // on some other object and must never be renamed.
  const byFrom = new Map(renames.map((r) => [r.from, r.to]));
  let code = source;
  try {
    const ast = parse(source, {
      sourceType: "unambiguous",
      allowReturnOutsideFunction: true,
      errorRecovery: true,
      plugins: ["decorators-legacy"],
    });
    const edits: { readonly start: number; readonly end: number; readonly to: string }[] = [];
    const seenSpans = new Set<string>();
    const isNonComputedKey = (type: unknown, parent: Record<string, unknown> | null, key: string | null): boolean =>
      parent !== null &&
      key === "key" &&
      parent.computed !== true &&
      (type === "ObjectProperty" ||
        type === "ObjectMethod" ||
        type === "ClassProperty" ||
        type === "ClassMethod" ||
        type === "TSPropertySignature" ||
        type === "TSMethodSignature");
    const visit = (
      node: unknown,
      parent: Record<string, unknown> | null,
      key: string | null,
      grandparent: Record<string, unknown> | null,
    ): void => {
      if (node === null || typeof node !== "object") return;
      const rec = node as Record<string, unknown>;
      if (rec.type === "Identifier" && typeof rec.name === "string" && typeof rec.start === "number" && typeof rec.end === "number") {
        const to = byFrom.get(rec.name);
        if (to !== undefined) {
          const start = rec.start;
          const before = start > 0 ? source[start - 1] : "";
          const isPropertyAccess = before === ".";
          let replacement: string | null = to;
          if (isNonComputedKey(parent?.type, parent, key)) {
            replacement = null;
          } else if (parent?.type === "ObjectProperty" && parent.shorthand === true && key === "value") {
            // `{ deriveLocal }` -> `{ deriveLocal: <renamed> }`: keep the
            // external property key, rename the local binding.
            replacement = `${rec.name}: ${to}`;
          } else if (
            parent?.type === "AssignmentPattern" &&
            key === "left" &&
            grandparent?.type === "ObjectProperty" &&
            grandparent.shorthand === true &&
            grandparent.value === parent
          ) {
            // `const { deriveLocal = fallback } = api` -> keep the key.
            replacement = `${rec.name}: ${to}`;
          } else if (rec.name === "deriveLocal" && isPropertyAccess) {
            replacement = null;
          }
          const span = `${start}:${rec.end}`;
          if (replacement !== null && !seenSpans.has(span)) {
            seenSpans.add(span);
            edits.push({ start, end: rec.end, to: replacement });
          }
        }
      }
      for (const [childKey, value] of Object.entries(rec)) {
        if (value === null || typeof value !== "object") continue;
        if (Array.isArray(value)) {
          for (const child of value) visit(child, rec, null, parent);
        } else {
          visit(value, rec, childKey, parent);
        }
      }
    };
    visit(ast.program ?? ast, null, null, null);
    edits.sort((a, b) => b.start - a.start);
    for (const edit of edits) {
      code = code.slice(0, edit.start) + edit.to + code.slice(edit.end);
    }
    if (edits.length === 0) return { code: source, rewrote: false, renames: [] };
  } catch {
    // Unparseable source: fall back to no rewrite (fail-visible via lint) rather
    // than corrupting text with a blind textual replace.
    return { code: source, rewrote: false, renames: [] };
  }
  return { code, rewrote: true, renames };
}

export function panelDeriveRefuseMessage(
  report: PanelDeriveAbiReport,
  filePath: string,
): string {
  if (report.shouldRefuseBankrupt) {
    return (
      `Refusing bankrupt harden/protect: panel offline oracle at ${filePath}` +
      ` [deriveLocal + panelTokenSha256]. ` +
      `Scrub plaintext panel token digests and avoid shipping a callable derive UI beside them. ` +
      `Rename alone is not a cryptographic fix. ` +
      `To override (lab fixture only), pass allowPanelOfflineOracle / --allow-panel-offline-oracle / allow_panel_offline_oracle:true.`
    );
  }
  const syms = [...report.stableSymbols, ...report.localDeriveSymbols].join(", ");
  return (
    `Bankrupt protect rewrites stable panel-derive ABI at ${filePath}` +
    (syms ? ` [${syms}]` : "") +
    `. Rename the helper or let protect rewrite it. ` +
    `To keep the stable ABI (lab only), pass allowStablePanelDeriveAbi / --allow-stable-panel-derive / allow_stable_panel_derive:true.`
  );
}

export function intensityRewritesPanelDerive(intensity: string): boolean {
  return intensity === "maximum" || intensity === "bankrupt";
}

export function intensityEnforcesPanelOracleRefusal(intensity: string): boolean {
  return intensity === "bankrupt";
}

const PANEL_SKIP_DIRS = new Set([
  "node_modules",
  ".git",
  ".hg",
  ".svn",
  ".bla-hardened",
  "coverage",
  ".turbo",
  ".cache",
  "__pycache__",
  ".venv",
  "venv",
]);

const PANEL_JS_EXT = /\.(?:[cm]?[jt]s|tsx?|html?)$/i;
const PANEL_MAX_FILES = 64;
const PANEL_MAX_DEPTH = 8;

function noteOnce(notes: string[], note: string): void {
  if (!notes.includes(note)) notes.push(note);
}

/**
 * Discovery must stay honest about its own bounds: a file cap, a depth cap or an
 * unreadable directory each mean the inventory is incomplete, and an empty
 * finding list must not read as a clean gate.
 */
function buildWalkGapReport(abs: string, notes: readonly string[]): PanelDeriveAbiReport {
  return {
    schema: PANEL_DERIVE_ABI_SCHEMA,
    path: abs,
    findings: [
      {
        id: "panel-derive-walk-truncated",
        severity: "warning",
        summary:
          `Panel-derive discovery did not lint every candidate under ${abs}; the inventory is incomplete, so an empty finding list is not a clean scan.`,
        evidence: notes.join("; ").slice(0, 400),
      },
    ],
    looksExposed: false,
    shouldRewriteOrRefuse: false,
    shouldRefuseBankrupt: false,
    stableSymbols: [],
    localDeriveSymbols: [],
    truncated: true,
    oneLineAdvice:
      `WARNING: panel-derive discovery is incomplete (${notes.length} cut-off(s)); raise the walk limits or ` +
      "lint the remaining files directly before treating the tree as clean.",
  };
}

function walkPanelCandidates(
  dir: string,
  depth: number,
  out: string[],
  notes: string[],
): void {
  if (depth > PANEL_MAX_DEPTH) {
    noteOnce(notes, `walk stopped at the depth limit (${PANEL_MAX_DEPTH}) under ${dir}`);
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
    if (out.length > PANEL_MAX_FILES) return;
    if (entry.isDirectory()) {
      if (PANEL_SKIP_DIRS.has(entry.name) || entry.name.startsWith(".")) continue;
      walkPanelCandidates(join(dir, entry.name), depth + 1, out, notes);
      continue;
    }
    if (!entry.isFile()) continue;
    if (!PANEL_JS_EXT.test(entry.name)) continue;
    out.push(join(dir, entry.name));
  }
}

/**
 * Discover JS/TS/HTML under a directory and lint each for panel-derive footguns.
 * Used by unified `bla lint` / packaging-gates.
 */
export function discoverAndLintPanelDerive(
  directory: string,
): readonly PanelDeriveAbiReport[] {
  const abs = resolve(directory);
  if (!existsSync(abs)) {
    throw new Error(`Path not found: ${abs}`);
  }
  const st = statSync(abs);
  if (st.isFile()) {
    return [lintPanelDeriveAbiFile(abs)];
  }
  const candidates: string[] = [];
  const notes: string[] = [];
  walkPanelCandidates(abs, 0, candidates, notes);
  if (candidates.length > PANEL_MAX_FILES) {
    noteOnce(notes, `walk stopped at the file limit (${PANEL_MAX_FILES})`);
    candidates.length = PANEL_MAX_FILES;
  }
  // Hardened output is decoys by design; lint what it was built from. A single
  // unreadable candidate is a coverage gap to report, not a reason to abort the
  // whole scan (an empty result must not read as a clean gate).
  const reports: PanelDeriveAbiReport[] = [];
  for (const p of withoutKnownBlaOutputs(candidates)) {
    try {
      reports.push(lintPanelDeriveAbiFile(p, notes));
    } catch (error) {
      noteOnce(notes, `cannot lint ${relative(abs, p) || p}: ${(error as Error).message}`);
    }
  }
  if (notes.length > 0) reports.push(buildWalkGapReport(abs, notes));
  return reports;
}
