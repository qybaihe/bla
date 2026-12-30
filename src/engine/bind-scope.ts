/**
 * Honest code-lock / bind-scope (competitor absorption Direction-4).
 *
 * Public domain/date binding written as an auditable contract — never a
 * covert backdoor. Default OFF: only runs when bla_bind_scope is invoked.
 *
 * Schema: bla-bind-scope/v1
 * MCP: bla_bind_scope, bla_lint_bind_scope
 */

import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
} from "node:fs";
import { basename, dirname, extname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { parse } from "@babel/parser";
import { readBoundedRegularFile } from "../core/bounded-read.js";
import { assertSafeOutDir } from "../core/output-path.js";
import { writeFileAtomicSync } from "./protector.js";

export const BIND_SCOPE_SCHEMA = "bla-bind-scope/v1" as const;
export const BIND_SCOPE_FILE_NAME = "bind-scope.json" as const;
/** The contract is a small JSON document; anything larger is not one we should parse. */
const MAX_BIND_SCOPE_BYTES = 1024 * 1024;
/** The paired entry is source code, but the offline scan never needs more than this. */
const MAX_BIND_SCOPE_ENTRY_BYTES = 8 * 1024 * 1024;
/** The bind-scope runtime check is injected into a JavaScript/TypeScript entry. */
const BIND_SCOPE_ENTRY_EXTENSIONS = new Set([
  ".js",
  ".cjs",
  ".mjs",
  ".jsx",
  ".ts",
  ".cts",
  ".mts",
  ".tsx",
]);
const MAX_WALK_DEPTH = 6;
const MAX_WALK_FILES = 200;
const MAX_WALK_NOTES = 16;
/** Greppable runtime marker — lint looks for this exact token. */
export const BIND_SCOPE_RUNTIME_MARKER = "BLA_BIND_SCOPE_CHECK" as const;

export interface BindScopeContract {
  readonly schema: typeof BIND_SCOPE_SCHEMA;
  /** MUST be true. Hidden / non-public locks are refused. */
  readonly public: true;
  /** Allowed hostnames (exact) or suffix globs like "*.example.com". */
  readonly domains?: readonly string[];
  /** Inclusive start: ISO date (UTC midnight) or timestamp with an explicit zone. */
  readonly validFrom?: string;
  /** Inclusive end: ISO date (UTC midnight) or timestamp with an explicit zone. */
  readonly validUntil?: string;
  readonly honestyNote: string;
}

export type BindScopeRefuseReason =
  | "not-public"
  | "empty-constraints"
  | "invalid-domain"
  | "invalid-date"
  | "date-order"
  | "hidden-field"
  | "missing-runtime-check"
  | "schema-mismatch"
  | "oversized-contract"
  | "oversized-entry"
  | "parse-error"
  | "walk-truncated";

export interface BindScopeLintReport {
  readonly schema: typeof BIND_SCOPE_SCHEMA;
  readonly path: string;
  readonly ok: boolean;
  readonly shouldRefuseBankrupt: boolean;
  readonly reasons: readonly BindScopeRefuseReason[];
  readonly contract?: BindScopeContract;
  readonly runtimeCheckPresent: boolean;
  /** True when discovery stopped at its walk limits; the inventory is incomplete. */
  readonly truncated?: boolean;
  readonly oneLineAdvice: string;
  readonly honestyNote: string;
}

export interface BindScopeApplyOptions {
  readonly directory: string;
  readonly domains?: readonly string[];
  readonly validFrom?: string;
  readonly validUntil?: string;
  /** Entry JS/CJS to inject the runtime check into (auto-detect license.cjs if omitted). */
  readonly entryPath?: string;
  readonly outDir?: string;
  readonly dryRun?: boolean;
}

export interface BindScopeApplyReport {
  readonly schema: typeof BIND_SCOPE_SCHEMA;
  readonly status: "ok" | "noop" | "error";
  readonly contract: BindScopeContract;
  readonly contractPath: string;
  readonly entryPath?: string;
  readonly written: boolean;
  readonly runtimeInjected: boolean;
  readonly lint: BindScopeLintReport;
  readonly honestyNote: string;
  readonly error?: string;
}

const HONESTY =
  "Bind-scope is a PUBLIC license/environment contract (domains + validity window). " +
  "It is NOT a covert DRM/backdoor. Conditions must be auditable in bind-scope.json; " +
  "runtime refusal is deterministic. Default OFF — only applied when bla_bind_scope runs. " +
  "Prove in-scope behaviour with verify / fixture unlock; out-of-scope must hard-fail.";

const ALLOWED_KEYS = new Set([
  "schema",
  "public",
  "domains",
  "validFrom",
  "validUntil",
  "honestyNote",
]);

const HIDDEN_KEY_HINTS = [
  "secret",
  "covert",
  "hidden",
  "backdoor",
  "stealth",
  "privateDomains",
  "internalOnly",
];

function isIsoDate(value: string): boolean {
  if (typeof value !== "string") return false;
  const match = /^(\d{4})-(\d{2})-(\d{2})(?:T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))?$/i.exec(value);
  if (!match || !Number.isFinite(Date.parse(value))) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  // Date.parse normalizes February 30 and accepts locale-dependent date strings.
  return month >= 1 && month <= 12 && day >= 1 && day <= days[month - 1]! &&
    (match[4] === undefined || (Number(match[4]) < 24 && Number(match[5]) < 60 && Number(match[6]) < 60));
}

function isValidDomainPattern(d: string): boolean {
  if (typeof d !== "string") return false;
  const s = d.trim().toLowerCase();
  if (s.length < 1 || s.length > 253) return false;
  if (s.includes("/") || s.includes(":") || s.includes(" ")) return false;
  // exact hostname or *.suffix (single leading wildcard label only)
  if (s.startsWith("*.")) {
    const rest = s.slice(2);
    if (!rest || rest.includes("*")) return false;
    return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(
      rest,
    );
  }
  if (s.includes("*")) return false;
  return /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/.test(
    s,
  );
}

/**
 * Hostname match for public bind-scope domains.
 * Exported for unit tests / host hooks.
 */
export function hostMatchesBindDomain(
  host: string,
  pattern: string,
): boolean {
  const h = host.trim().toLowerCase().replace(/\.$/, "");
  const p = pattern.trim().toLowerCase();
  if (!h || !p) return false;
  if (p.startsWith("*.")) {
    const suffix = p.slice(1); // ".example.com"
    return h.endsWith(suffix) && h.length > suffix.length;
  }
  return h === p;
}

export function evaluateBindHost(
  host: string,
  domains: readonly string[],
): boolean {
  if (domains.length === 0) return true;
  return domains.some((d) => hostMatchesBindDomain(host, d));
}

export function evaluateBindTime(
  nowMs: number,
  validFrom?: string,
  validUntil?: string,
): boolean {
  if (!Number.isFinite(nowMs)) return false;
  if (validFrom) {
    const from = Date.parse(validFrom);
    if (!isIsoDate(validFrom) || nowMs < from) return false;
  }
  if (validUntil) {
    const until = Date.parse(validUntil);
    if (!isIsoDate(validUntil) || nowMs > until) return false;
  }
  return true;
}

export function buildBindScopeContract(input: {
  readonly domains?: readonly string[];
  readonly validFrom?: string;
  readonly validUntil?: string;
}): BindScopeContract {
  const domains = (input.domains ?? [])
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean);
  return {
    schema: BIND_SCOPE_SCHEMA,
    public: true,
    ...(domains.length > 0 ? { domains } : {}),
    ...(input.validFrom ? { validFrom: input.validFrom } : {}),
    ...(input.validUntil ? { validUntil: input.validUntil } : {}),
    honestyNote: HONESTY,
  };
}

/**
 * Validate a parsed JSON value as bla-bind-scope/v1.
 * Does not check runtime injection — use lintBindScopeTree for that.
 */
export function validateBindScopeContract(
  raw: unknown,
): {
  readonly ok: boolean;
  readonly reasons: BindScopeRefuseReason[];
  readonly contract?: BindScopeContract;
} {
  const reasons: BindScopeRefuseReason[] = [];
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    return { ok: false, reasons: ["parse-error"] };
  }
  const obj = raw as Record<string, unknown>;

  for (const key of Object.keys(obj)) {
    if (!ALLOWED_KEYS.has(key)) {
      reasons.push("hidden-field");
      break;
    }
    const lower = key.toLowerCase();
    if (HIDDEN_KEY_HINTS.some((h) => lower.includes(h.toLowerCase()))) {
      reasons.push("hidden-field");
      break;
    }
  }

  if (obj.schema !== BIND_SCOPE_SCHEMA) {
    reasons.push("schema-mismatch");
  }
  if (obj.public !== true) {
    reasons.push("not-public");
  }

  // Supplied constraints must not disappear during normalization: doing so
  // would silently widen the caller's public domain or validity contract.
  if (obj.domains !== undefined &&
      (!Array.isArray(obj.domains) || !obj.domains.every((domain) => typeof domain === "string"))) {
    reasons.push("invalid-domain");
  }
  for (const key of ["validFrom", "validUntil"] as const) {
    if (obj[key] !== undefined && typeof obj[key] !== "string") reasons.push("invalid-date");
  }

  const domains = Array.isArray(obj.domains)
    ? obj.domains.filter((d): d is string => typeof d === "string")
    : undefined;
  if (domains) {
    for (const d of domains) {
      if (!isValidDomainPattern(d)) {
        reasons.push("invalid-domain");
        break;
      }
    }
  }

  const validFrom =
    typeof obj.validFrom === "string" ? obj.validFrom : undefined;
  const validUntil =
    typeof obj.validUntil === "string" ? obj.validUntil : undefined;
  if (validFrom !== undefined && !isIsoDate(validFrom)) {
    reasons.push("invalid-date");
  }
  if (validUntil !== undefined && !isIsoDate(validUntil)) {
    reasons.push("invalid-date");
  }
  if (
    validFrom &&
    validUntil &&
    isIsoDate(validFrom) &&
    isIsoDate(validUntil) &&
    Date.parse(validFrom) > Date.parse(validUntil)
  ) {
    reasons.push("date-order");
  }

  const hasDomains = (domains?.length ?? 0) > 0;
  const hasDates = Boolean(validFrom || validUntil);
  if (!hasDomains && !hasDates) {
    reasons.push("empty-constraints");
  }

  if (reasons.length > 0) {
    return { ok: false, reasons: [...new Set(reasons)] };
  }

  return {
    ok: true,
    reasons: [],
    contract: buildBindScopeContract({
      domains,
      validFrom,
      validUntil,
    }),
  };
}

/** Runtime check snippet — marker token required for lint. */
export function buildBindScopeRuntimeSnippet(
  contract: BindScopeContract,
): string {
  const payload = {
    schema: contract.schema,
    public: true as const,
    domains: contract.domains ?? [],
    validFrom: contract.validFrom ?? null,
    validUntil: contract.validUntil ?? null,
  };
  const json = JSON.stringify(payload);
  // Keep readable: public contract inlined on purpose (honesty).
  return (
    `/* ${BIND_SCOPE_RUNTIME_MARKER} — public bind-scope; not a covert lock */\n` +
    `(function ${BIND_SCOPE_RUNTIME_MARKER}(){\n` +
    `  var S = ${json};\n` +
    `  var now = Date.now();\n` +
    `  if (S.validFrom && now < Date.parse(S.validFrom)) {\n` +
    `    throw new Error("BLA bind-scope: before validFrom (" + S.validFrom + ")");\n` +
    `  }\n` +
    `  if (S.validUntil && now > Date.parse(S.validUntil)) {\n` +
    `    throw new Error("BLA bind-scope: after validUntil (" + S.validUntil + ")");\n` +
    `  }\n` +
    `  var domains = S.domains || [];\n` +
    `  if (domains.length) {\n` +
    `    var host = "";\n` +
    `    if (typeof location !== "undefined" && location && location.hostname) {\n` +
    `      host = String(location.hostname);\n` +
    `    } else if (typeof process !== "undefined" && process.env && process.env.BLA_BIND_HOST) {\n` +
    `      host = String(process.env.BLA_BIND_HOST);\n` +
    `    }\n` +
    `    host = host.trim().toLowerCase().replace(/\\.$/, "");\n` +
    `    var ok = false;\n` +
    `    for (var i = 0; i < domains.length; i++) {\n` +
    `      var p = String(domains[i] || "").trim().toLowerCase();\n` +
    `      if (!p) continue;\n` +
    `      if (p.charAt(0) === "*" && p.charAt(1) === ".") {\n` +
    `        var suf = p.slice(1);\n` +
    `        if (host.length > suf.length && host.slice(host.length - suf.length) === suf) { ok = true; break; }\n` +
    `      } else if (host === p) { ok = true; break; }\n` +
    `    }\n` +
    `    if (!ok) {\n` +
    `      throw new Error("BLA bind-scope: host not in public domains (host=" + host + ")");\n` +
    `    }\n` +
    `  }\n` +
    `})();\n`
  );
}

function injectRuntimeIntoEntry(
  source: string,
  snippet: string,
): string {
  if (source.includes(BIND_SCOPE_RUNTIME_MARKER)) {
    const markerComment = "/* " + BIND_SCOPE_RUNTIME_MARKER;
    const startIdx = source.indexOf(markerComment);
    if (startIdx >= 0) {
      const iife = source.indexOf(
        "(function " + BIND_SCOPE_RUNTIME_MARKER + "()",
        startIdx,
      );
      if (iife >= 0) {
        const endIdx = source.indexOf("})();", iife);
        if (endIdx >= 0) {
          const after = endIdx + "})();".length;
          const cutEnd = source[after] === "\n" ? after + 1 : after;
          return source.slice(0, startIdx) + snippet + source.slice(cutEnd);
        }
      }
    }
  }
  let insertAt = 0;
  if (source.startsWith("#!")) {
    const nl = source.indexOf("\n");
    insertAt = nl < 0 ? source.length : nl + 1;
  }
  let directiveNeedsSemicolon = false;
  try {
    const ast = parse(source, {
      sourceType: "unambiguous",
      allowReturnOutsideFunction: true,
      plugins: ["jsx", "decorators-legacy"],
    });
    const directives = ast.program.directives;
    if (directives.length > 0) {
      let end = directives[directives.length - 1]!.end ?? insertAt;
      while (end < source.length && (source[end] === " " || source[end] === "\t")) end++;
      if (source[end] === ";") {
        end++;
      } else {
        directiveNeedsSemicolon = true;
      }
      insertAt = end;
    }
  } catch {
    // Unparseable input still gets the check right after any shebang.
  }
  const prefix =
    (directiveNeedsSemicolon ? ";" : "") +
    (insertAt > 0 && source[insertAt - 1] !== "\n" ? "\n" : "");
  return source.slice(0, insertAt) + prefix + snippet + source.slice(insertAt);
}

function isInsideDirectory(root: string, target: string): boolean {
  const rel = relative(root, target);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

/**
 * True when `target` is a descendant of one allowed root, both lexically and
 * after resolving symlinked parents (a path inside the tree can still escape
 * through a linked directory).
 */
function entryStaysInsideRoots(roots: readonly string[], target: string): boolean {
  return roots.some((root) => {
    if (!isInsideDirectory(root, target)) return false;
    try {
      return isInsideDirectory(realpathSync(root), realpathSync(target));
    } catch {
      return false;
    }
  });
}

function findDefaultEntry(dir: string): string | undefined {
  const candidates = [
    "license.cjs",
    "license.js",
    "vault.cjs",
    "index.cjs",
    "index.js",
    "main.js",
  ];
  for (const name of candidates) {
    const p = join(dir, name);
    if (existsSync(p) && statSync(p).isFile()) return p;
  }
  // Also look one level under dist/
  const dist = join(dir, "dist");
  if (existsSync(dist) && statSync(dist).isDirectory()) {
    for (const name of candidates) {
      const p = join(dist, name);
      if (existsSync(p) && statSync(p).isFile()) return p;
    }
  }
  return undefined;
}

function adviceFor(reasons: readonly BindScopeRefuseReason[]): string {
  if (reasons.length === 0) {
    return "Bind-scope contract OK (public + runtime check present).";
  }
  if (reasons.includes("not-public")) {
    return "ERROR: bind-scope must set public:true — hidden locks are refused.";
  }
  if (reasons.includes("hidden-field")) {
    return "ERROR: bind-scope has non-public/unknown fields — strip covert keys.";
  }
  if (reasons.includes("missing-runtime-check")) {
    return "ERROR: bind-scope.json present but entry lacks BLA_BIND_SCOPE_CHECK — run bla_bind_scope.";
  }
  if (reasons.includes("oversized-contract")) {
    return `ERROR: bind-scope.json exceeds the ${MAX_BIND_SCOPE_BYTES}-byte limit; refusing to parse it.`;
  }
  if (reasons.includes("oversized-entry")) {
    return `ERROR: bind-scope entry exceeds the ${MAX_BIND_SCOPE_ENTRY_BYTES}-byte limit; refusing to scan it.`;
  }
  if (reasons.includes("empty-constraints")) {
    return "ERROR: bind-scope needs domains and/or validFrom/validUntil.";
  }
  return `ERROR: bind-scope refused (${reasons.join(", ")}).`;
}

/**
 * Whether an entry actually runs the generated bind-scope check.
 *
 * The marker string alone is not evidence: a stray comment or a string literal
 * containing {@link BIND_SCOPE_RUNTIME_MARKER} satisfied the substring test and
 * the report then claimed a runtime check that never ran. The emitted snippet is
 * a known shape (see {@link buildBindScopeRuntimeSnippet}), and
 * `injectRuntimeIntoEntry` already recognises exactly that shape for
 * replacement, so the lint requires the IIFE opener and its `})();` closer.
 *
 * An emptied wrapper (`(function BLA_BIND_SCOPE_CHECK(){})()`) had both, so
 * the body between them must also carry the check itself: the contract payload
 * (`var S = …`) and a `BLA bind-scope:` throw.
 */
function entryRunsBindScopeCheck(source: string): boolean {
  const opener = "(function " + BIND_SCOPE_RUNTIME_MARKER + "(){";
  const start = source.indexOf(opener);
  if (start < 0) return false;
  const bodyStart = start + opener.length;
  const end = source.indexOf("})();", bodyStart);
  if (end < 0) return false;
  const body = source.slice(bodyStart, end);
  return body.includes("var S = ") && body.includes("BLA bind-scope:");
}

export function lintBindScopeFile(
  contractPath: string,
  entryPath?: string,
): BindScopeLintReport {
  const abs = resolve(contractPath);
  let contractRead: ReturnType<typeof readBoundedRegularFile>;
  try {
    contractRead = readBoundedRegularFile(abs, MAX_BIND_SCOPE_BYTES);
  } catch {
    contractRead = { kind: "missing" };
  }
  if (contractRead.kind === "too-large") {
    return {
      schema: BIND_SCOPE_SCHEMA,
      path: abs,
      ok: false,
      shouldRefuseBankrupt: true,
      reasons: ["oversized-contract"],
      runtimeCheckPresent: false,
      oneLineAdvice: adviceFor(["oversized-contract"]),
      honestyNote: HONESTY,
    };
  }
  if (contractRead.kind !== "ok") {
    return {
      schema: BIND_SCOPE_SCHEMA,
      path: abs,
      ok: false,
      shouldRefuseBankrupt: true,
      reasons: ["parse-error"],
      runtimeCheckPresent: false,
      oneLineAdvice:
        contractRead.kind === "not-regular"
          ? "ERROR: bind-scope.json is not a regular file; refusing to read a link, FIFO, device, or directory."
          : "ERROR: bind-scope.json is not valid JSON.",
      honestyNote: HONESTY,
    };
  }
  let raw: unknown;
  try {
    raw = JSON.parse(contractRead.bytes.toString("utf8"));
  } catch {
    return {
      schema: BIND_SCOPE_SCHEMA,
      path: abs,
      ok: false,
      shouldRefuseBankrupt: true,
      reasons: ["parse-error"],
      runtimeCheckPresent: false,
      oneLineAdvice: "ERROR: bind-scope.json is not valid JSON.",
      honestyNote: HONESTY,
    };
  }
  const validated = validateBindScopeContract(raw);
  let runtimeCheckPresent = false;
  const reasons = [...validated.reasons];
  if (entryPath) {
    let entryRead: ReturnType<typeof readBoundedRegularFile>;
    try {
      entryRead = readBoundedRegularFile(entryPath, MAX_BIND_SCOPE_ENTRY_BYTES);
    } catch {
      entryRead = { kind: "missing" };
    }
    if (entryRead.kind === "too-large") {
      reasons.push("oversized-entry");
    } else if (entryRead.kind === "ok") {
      runtimeCheckPresent = entryRunsBindScopeCheck(entryRead.bytes.toString("utf8"));
      if (!runtimeCheckPresent) {
        reasons.push("missing-runtime-check");
      }
    } else if (validated.ok) {
      reasons.push("missing-runtime-check");
    }
  } else if (validated.ok) {
    // Contract alone without an entry to check → still require caller to supply entry.
    // Discovery path pairs contract with a sibling entry when possible.
    reasons.push("missing-runtime-check");
  }
  const uniq = [...new Set(reasons)];
  const ok = uniq.length === 0;
  return {
    schema: BIND_SCOPE_SCHEMA,
    path: abs,
    ok,
    shouldRefuseBankrupt: !ok,
    reasons: uniq,
    ...(validated.contract ? { contract: validated.contract } : {}),
    runtimeCheckPresent,
    oneLineAdvice: adviceFor(uniq),
    honestyNote: HONESTY,
  };
}

function noteOnce(notes: string[], note: string): void {
  if (notes.length >= MAX_WALK_NOTES || notes.includes(note)) return;
  notes.push(note);
}

function walkFiles(
  dir: string,
  out: string[],
  depth = 0,
  notes: string[] = [],
): void {
  if (depth > MAX_WALK_DEPTH || out.length > MAX_WALK_FILES) {
    noteOnce(
      notes,
      depth > MAX_WALK_DEPTH
        ? `walk stopped at the depth limit (${MAX_WALK_DEPTH}) under ${dir}`
        : `walk stopped at the file limit (${MAX_WALK_FILES})`,
    );
    return;
  }
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch (error) {
    noteOnce(notes, `cannot read ${dir}: ${(error as Error).message}`);
    return;
  }
  for (const e of entries) {
    // Collect one past the cap so the caller can prove more contracts existed,
    // even when they all sit in a single directory.
    if (out.length > MAX_WALK_FILES) return;
    if (e.name === "node_modules" || e.name === ".git" || e.name === ".bla-hardened") {
      continue;
    }
    const full = join(dir, e.name);
    if (e.isDirectory()) {
      walkFiles(full, out, depth + 1, notes);
      continue;
    }
    // Contracts travel with the project being linted: a symlink, FIFO, or
    // other special entry must not enter the inventory or hang the lint.
    if (!e.isFile()) continue;
    if (e.name === BIND_SCOPE_FILE_NAME || e.name.endsWith(".bind-scope.json")) {
      out.push(full);
    }
  }
}

/**
 * Discover bind-scope.json under a tree and lint each (paired with sibling entry).
 */
export function discoverAndLintBindScope(
  directory: string,
): readonly BindScopeLintReport[] {
  const abs = resolve(directory);
  if (!existsSync(abs)) return [];
  const files: string[] = [];
  const notes: string[] = [];
  const st = statSync(abs);
  if (st.isFile()) {
    files.push(abs);
  } else {
    walkFiles(abs, files, 0, notes);
    if (files.length > MAX_WALK_FILES) {
      noteOnce(notes, `walk stopped at the file limit (${MAX_WALK_FILES})`);
      files.length = MAX_WALK_FILES;
    }
  }
  const reports = files.map((f) => {
    const entry = findDefaultEntry(dirname(f)) ?? findDefaultEntry(abs);
    return lintBindScopeFile(f, entry);
  });
  // A capped or unreadable walk means the inventory is incomplete: an empty
  // or short list must not read as a clean bind-scope scan. The gap report
  // carries `walk-truncated` so `gateCoverage` marks the gate truncated
  // (sibling lints name theirs `*-walk-truncated`); it does not refuse.
  if (notes.length > 0) {
    reports.push({
      schema: BIND_SCOPE_SCHEMA,
      path: abs,
      ok: false,
      shouldRefuseBankrupt: false,
      reasons: ["walk-truncated"],
      runtimeCheckPresent: false,
      truncated: true,
      oneLineAdvice:
        `WARNING: bind-scope discovery is incomplete (${notes.length} cut-off(s): ${notes.join("; ").slice(0, 400)}); ` +
        "raise the walk limits or lint the remaining contracts directly before treating the tree as clean.",
      honestyNote: HONESTY,
    });
  }
  return reports;
}

export function bindScopeRefuseMessage(
  report: BindScopeLintReport,
  path = report.path,
): string {
  return `Bind-scope refuse at ${path}: ${report.reasons.join(", ")}. ${report.oneLineAdvice}`;
}

export function intensityEnforcesBindScopeRefusal(
  intensity: string,
): boolean {
  return intensity === "bankrupt" || intensity === "maximum";
}

/**
 * Write public bind-scope.json and inject runtime check into entry.
 * Default OFF capability — only runs when explicitly invoked.
 */
export function applyBindScope(
  options: BindScopeApplyOptions,
): BindScopeApplyReport {
  const absDir = resolve(options.directory);
  const contract = buildBindScopeContract({
    domains: options.domains,
    validFrom: options.validFrom,
    validUntil: options.validUntil,
  });
  const validated = validateBindScopeContract(contract);
  if (!validated.ok || !validated.contract) {
    const lint: BindScopeLintReport = {
      schema: BIND_SCOPE_SCHEMA,
      path: join(absDir, BIND_SCOPE_FILE_NAME),
      ok: false,
      shouldRefuseBankrupt: true,
      reasons: validated.reasons,
      runtimeCheckPresent: false,
      oneLineAdvice: adviceFor(validated.reasons),
      honestyNote: HONESTY,
    };
    return {
      schema: BIND_SCOPE_SCHEMA,
      status: "error",
      contract,
      contractPath: lint.path,
      written: false,
      runtimeInjected: false,
      lint,
      honestyNote: HONESTY,
      error: lint.oneLineAdvice,
    };
  }

  const outRoot = options.outDir ? resolve(options.outDir) : absDir;
  if (options.outDir) assertSafeOutDir(outRoot);
  const contractPath = join(outRoot, BIND_SCOPE_FILE_NAME);
  const entrySrc =
    options.entryPath ??
    findDefaultEntry(absDir) ??
    findDefaultEntry(outRoot);

  if (!entrySrc || !existsSync(entrySrc)) {
    const lint: BindScopeLintReport = {
      schema: BIND_SCOPE_SCHEMA,
      path: contractPath,
      ok: false,
      shouldRefuseBankrupt: true,
      reasons: ["missing-runtime-check"],
      contract: validated.contract,
      runtimeCheckPresent: false,
      oneLineAdvice:
        "ERROR: no license.cjs/entry found to inject BLA_BIND_SCOPE_CHECK — pass entry_path.",
      honestyNote: HONESTY,
    };
    return {
      schema: BIND_SCOPE_SCHEMA,
      status: "error",
      contract: validated.contract,
      contractPath,
      written: false,
      runtimeInjected: false,
      lint,
      honestyNote: HONESTY,
      error: lint.oneLineAdvice,
    };
  }

  const entryAbs = resolve(entrySrc);
  const refuseEntry = (
    reason: "missing-runtime-check" | "oversized-entry",
    message: string,
  ): BindScopeApplyReport => {
    const lint: BindScopeLintReport = {
      schema: BIND_SCOPE_SCHEMA,
      path: contractPath,
      ok: false,
      shouldRefuseBankrupt: true,
      reasons: [reason],
      contract: validated.contract,
      runtimeCheckPresent: false,
      oneLineAdvice: message,
      honestyNote: HONESTY,
    };
    return {
      schema: BIND_SCOPE_SCHEMA,
      status: "error",
      contract: validated.contract!,
      contractPath,
      written: false,
      runtimeInjected: false,
      lint,
      honestyNote: HONESTY,
      error: message,
    };
  };
  const allowedEntryRoots = options.outDir ? [absDir, outRoot] : [absDir];
  if (!entryStaysInsideRoots(allowedEntryRoots, entryAbs)) {
    return refuseEntry(
      "missing-runtime-check",
      `ERROR: entry_path must resolve inside the target directory (${absDir}): ${entryAbs}`,
    );
  }
  if (!BIND_SCOPE_ENTRY_EXTENSIONS.has(extname(entryAbs).toLowerCase())) {
    return refuseEntry(
      "missing-runtime-check",
      `ERROR: entry_path is not a JavaScript/CJS entry: ${entryAbs} (expected .js, .cjs, .mjs, .jsx, .ts, .cts, .mts, or .tsx).`,
    );
  }
  let entryRead: ReturnType<typeof readBoundedRegularFile>;
  try {
    entryRead = readBoundedRegularFile(entryAbs, MAX_BIND_SCOPE_ENTRY_BYTES);
  } catch (error) {
    return refuseEntry(
      "missing-runtime-check",
      `ERROR: entry_path could not be read: ${(error as Error).message}`,
    );
  }
  if (entryRead.kind === "too-large") {
    return refuseEntry("oversized-entry", adviceFor(["oversized-entry"]));
  }
  if (entryRead.kind !== "ok") {
    return refuseEntry(
      "missing-runtime-check",
      entryRead.kind === "not-regular"
        ? `ERROR: entry_path is not a regular file inside the target directory: ${entryAbs}`
        : "ERROR: no license.cjs/entry found to inject BLA_BIND_SCOPE_CHECK — pass entry_path.",
    );
  }
  const entryOut = options.outDir
    ? join(outRoot, basename(entryAbs))
    : entryAbs;
  const snippet = buildBindScopeRuntimeSnippet(validated.contract);
  const original = entryRead.bytes.toString("utf8");
  const rewritten = injectRuntimeIntoEntry(original, snippet);

  if (!options.dryRun) {
    // Same atomic, link-guarded writer the rest of the engine uses: a crash must
    // not leave a truncated contract or entry copy behind.
    writeFileAtomicSync(
      contractPath,
      JSON.stringify(validated.contract, null, 2) + "\n",
      "utf8",
    );
    writeFileAtomicSync(entryOut, rewritten, "utf8");
  }

  const runtimeCheckInRewrite = entryRunsBindScopeCheck(rewritten);

  // Dry-run synthesizes lint against the in-memory rewrite (no disk read).
  const finalLint: BindScopeLintReport = options.dryRun
    ? {
        schema: BIND_SCOPE_SCHEMA,
        path: contractPath,
        ok: runtimeCheckInRewrite,
        shouldRefuseBankrupt: !runtimeCheckInRewrite,
        reasons: runtimeCheckInRewrite ? [] : ["missing-runtime-check"],
        contract: validated.contract,
        runtimeCheckPresent: runtimeCheckInRewrite,
        oneLineAdvice: "Dry-run: bind-scope would write public contract + runtime check.",
        honestyNote: HONESTY,
      }
    : lintBindScopeFile(contractPath, entryOut);

  return {
    schema: BIND_SCOPE_SCHEMA,
    status: "ok",
    contract: validated.contract,
    contractPath,
    entryPath: entryOut,
    written: !options.dryRun,
    runtimeInjected: runtimeCheckInRewrite,
    lint: finalLint,
    honestyNote: HONESTY,
  };
}

export function relBindPath(absDir: string, filePath: string): string {
  return (relative(absDir, filePath) || basename(filePath)).split(sep).join("/");
}
