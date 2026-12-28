/**
 * Lane-independence footgun lint (issue #40.1 / red-blue round-1).
 *
 * Heuristic, defensive-only gate when customer gate code looks like
 * independent per-lane checks (e.g. an array of single-byte compares combined
 * with a shallow AND/OR reduction, or per-byte charCodeAt → wasm mix/seal).
 * Meridian / good designs use chained whole-key mixing so no per-lane oracle exists.
 *
 * Findings are severity **"error"** — CLI `bla lint-lanes` exits 2, and
 * harden/defend refuse the artifact unless `allowLaneIndependentGates` is set.
 * This does NOT give reverse-engineering advice.
 */


import { parse } from "@babel/parser";
import * as t from "@babel/types";
import { existsSync, readFileSync, statSync } from "node:fs";
import { relative, resolve } from "node:path";
import { walkBounded } from "../core/walk.js";
import { withoutKnownBlaOutputs } from "../core/output-registry.js";

export const LANE_INDEPENDENCE_SCHEMA = "bla-lane-independence-lint/v1" as const;

export type LaneIndependenceFindingId =
  | "per-lane-byte-compare-array"
  | "independent-lane-and-reduce"
  | "indexed-lane-oracle-loop"
  | "per-byte-wasm-lane-oracle"
  | "chained-per-index-compare"
  | "split-segment-lane-compare"
  | "lane-scan-truncated"
  | "lane-table-scan-truncated"
  | "lane-walk-truncated"
  | "lane-input-oversized";

export type LaneIndependenceSeverity = "error" | "warning";

export interface LaneIndependenceFinding {
  readonly id: LaneIndependenceFindingId;
  readonly severity: LaneIndependenceSeverity;
  readonly summary: string;
  readonly evidence: string;
}

/**
 * Characters inspected per file. The lint is a refuse gate, so a gate past this
 * offset cannot be claimed either way; the report names the window instead of
 * hiding it (same contract as `plaintext-scan-truncated`).
 */
export const MAX_SCAN_CHARS = 400_000;

/**
 * Bytes admitted for a single lint target. The character window bounds what the
 * matcher inspects, not what the process allocates, so a file past this ceiling
 * is refused before the read and reported instead of materialised whole (the
 * same contract as `bind-scope.json`'s `oversized-contract`).
 */
export const MAX_LANE_INPUT_BYTES = 8 * 1024 * 1024;

export interface LaneIndependenceReport {
  readonly schema: typeof LANE_INDEPENDENCE_SCHEMA;
  readonly findings: readonly LaneIndependenceFinding[];
  readonly looksLaneIndependent: boolean;
  /** Characters actually inspected. */
  readonly scannedChars: number;
  /** Characters in the source handed to the lint. */
  readonly sourceChars: number;
  /** `true` when the tail past `MAX_SCAN_CHARS` was not inspected. */
  readonly truncated: boolean;
  readonly oneLineAdvice: string;
}

/**
 * Precision note. This lint REFUSES an artifact, so a false positive stops the
 * product from doing its job. The first version fired on "an array of four
 * integers anywhere + the letters `key` anywhere" — that is every real bundle
 * (`Object.keys`, a days-per-month table). Each rule below therefore needs the
 * *shape* of a per-lane check: the table has to be compared element by element
 * against something read from the secret, not merely exist in the same file.
 */

const INT_LIST = String.raw`\[\s*(?:0x[0-9a-fA-F]+|\d+)\s*(?:,\s*(?:0x[0-9a-fA-F]+|\d+)\s*){3,},?\s*\]`;

/** `const lanes = [0x41, …]` / `lanes: [0x41, …]` / `lanes = [0x41, …]`. */
const NAMED_INT_TABLE = new RegExp(
  String.raw`(?:\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=|\b([A-Za-z_$][\w$]*)\s*[:=])\s*(${INT_LIST})`,
  "g",
);

/** `[0x41, …].every(` / `[0x41, …][i]` — a table used where it is written. */
const INLINE_INT_TABLE = new RegExp(
  String.raw`(${INT_LIST})\s*(?:\[|\.\s*(?:every|some|forEach|map|reduce|findIndex)\s*\()`,
  "g",
);

const MAX_TABLES_EXAMINED = 256;
const MAX_TABLE_USES_EXAMINED = 64;
const LANE_WINDOW = 240;

/** Reads one character / byte of a string — what a per-lane probe does. */
const PER_CHAR_READ = /\b(?:charCodeAt|codePointAt)\s*\(/;
const EQUALITY_OR_XOR = /===?|!==?|\^/;

/** Words that name the secret a gate checks. */
const SECRET_WORDS: ReadonlySet<string> = new Set([
  "guess",
  "serial",
  "license",
  "licence",
  "password",
  "passcode",
  "passphrase",
  "secret",
  "unlock",
  "activation",
  "voucher",
]);
/** `mapPin`, `pinTop`, `locationPin` … are UI/geo pins, not PIN codes. */
const PIN_BENIGN_NEIGHBOR: ReadonlySet<string> = new Set([
  "map", "geo", "location", "marker", "drop", "scroll", "sticky",
  "top", "bottom", "left", "right", "pos", "position", "icon", "coords", "lat", "lng",
]);
/** `keyCode`, `keyDown`, `keyFrames` … are not secrets. */
const KEY_BENIGN_NEXT: ReadonlySet<string> = new Set([
  "code", "codes", "down", "up", "press", "pressed", "board", "boards", "frame", "frames",
  "name", "names", "path", "paths", "of", "by", "word", "words", "stroke", "strokes",
  "map", "binding", "bindings", "event", "events",
]);
/** `cacheKey`, `sortKey`, `zoneKey`, `tierKey` … are lookup keys, not secrets. */
const KEY_BENIGN_PREV: ReadonlySet<string> = new Set([
  "hot", "cache", "map", "sort", "primary", "foreign", "storage", "object", "prop", "property",
  "row", "column", "group", "partition", "env", "config", "json", "query", "i18n", "locale",
  "translation", "zone", "tier", "rate", "shipping", "weight", "item", "product", "country",
  "currency", "plan", "state", "route", "field", "option", "metric", "region", "bucket",
  "service", "category", "order", "quote", "carrier", "postal", "theme", "tab", "page",
  "view", "form", "filter", "label", "tag", "cell", "grid",
]);

function identifierWords(identifier: string): string[] {
  return identifier
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .split(/[^A-Za-z]+/)
    .filter((w) => w.length > 0)
    .map((w) => w.toLowerCase());
}

/** `key`, `licenseKey`, `userSerial`, `guess` — but not `keys`, `keyCode`, `cacheKey`, `zoneKey`, `mapPin`. */
export function isSecretLikeIdentifier(identifier: string): boolean {
  const words = identifierWords(identifier);
  for (let i = 0; i < words.length; i += 1) {
    const word = words[i]!;
    if (SECRET_WORDS.has(word)) return true;
    if (
      word === "pin" &&
      !PIN_BENIGN_NEIGHBOR.has(words[i - 1] ?? "") &&
      !PIN_BENIGN_NEIGHBOR.has(words[i + 1] ?? "")
    ) {
      return true;
    }
    if (
      word === "key" &&
      !KEY_BENIGN_NEXT.has(words[i + 1] ?? "") &&
      !KEY_BENIGN_PREV.has(words[i - 1] ?? "")
    ) {
      return true;
    }
  }
  return false;
}

function mentionsSecretLikeIdentifier(window: string): boolean {
  for (const match of window.matchAll(/[A-Za-z_$][\w$]*/g)) {
    if (isSecretLikeIdentifier(match[0])) return true;
  }
  return false;
}

/** The window reads a character of something, or names the secret outright. */
function looksLikePerLaneProbe(window: string): boolean {
  return PER_CHAR_READ.test(window) || mentionsSecretLikeIdentifier(window);
}

function isAllZeroTable(literal: string): boolean {
  return /^\[\s*0\s*(?:,\s*0\s*)*,?\s*\]$/.test(literal);
}

function escapeForRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * The table/use caps are a second scan window on top of the character window.
 * A cap hit means later tables were not inspected, so the report must name it
 * instead of leaving `truncated: false` on a gate that refuses artifacts.
 */
interface TableWindowState {
  tablesTruncated: boolean;
  usesTruncated: boolean;
}

/**
 * An integer table that is compared element by element (`=== T[i]`, `T[i] ^`,
 * `T.every(…)`) next to a per-character read or a secret-named identifier.
 * Returns the table literal, or undefined.
 */
function findPerLaneCompareTable(
  text: string,
  state: TableWindowState,
): string | undefined {
  let examined = 0;
  for (const match of text.matchAll(NAMED_INT_TABLE)) {
    if (examined >= MAX_TABLES_EXAMINED) {
      state.tablesTruncated = true;
      break;
    }
    examined += 1;
    const name = match[1] ?? match[2];
    const literal = match[3] ?? "";
    if (name === undefined || isAllZeroTable(literal)) continue;
    const id = escapeForRegExp(name);
    const uses = new RegExp(
      String.raw`(?:===?|!==?|\^)\s*\(?\s*${id}\s*\[|(?<![\w$.])${id}\s*\[[^\]\n]{1,40}\]\s*\)?\s*(?:===?|!==?|\^)|(?<![\w$.])${id}\s*\.\s*(?:every|some|forEach|map|reduce|findIndex)\s*\(`,
      "g",
    );
    let seen = 0;
    for (const use of text.matchAll(uses)) {
      if (seen >= MAX_TABLE_USES_EXAMINED) {
        state.usesTruncated = true;
        break;
      }
      seen += 1;
      const at = use.index ?? 0;
      const matched = use[0];
      // Method calls (`.findIndex(`, `.reduce(`, `.map(`, `.every(`, …) must
      // perform an equality or XOR comparison inside the callback window, just
      // like INLINE_INT_TABLE — ordinary lookups such as `weights.findIndex(w => weight <= w)`
      // or `weights.reduce((a, b) => a + b, 0)` are not per-lane byte compares.
      if (matched.endsWith("(")) {
        const cbWindow = text.slice(at + matched.length, at + matched.length + LANE_WINDOW);
        if (!EQUALITY_OR_XOR.test(cbWindow)) continue;
      }
      const window = text.slice(Math.max(0, at - LANE_WINDOW), at + matched.length + LANE_WINDOW);
      // The table's own name does not count as naming the secret.
      if (looksLikePerLaneProbe(window.split(name).join(" "))) return literal;
    }
  }
  examined = 0;
  for (const match of text.matchAll(INLINE_INT_TABLE)) {
    if (examined >= MAX_TABLES_EXAMINED) {
      state.tablesTruncated = true;
      break;
    }
    examined += 1;
    const literal = match[1] ?? "";
    if (isAllZeroTable(literal)) continue;
    const at = (match.index ?? 0) + match[0].length;
    const window = text.slice(at, at + LANE_WINDOW);
    if (EQUALITY_OR_XOR.test(window) && looksLikePerLaneProbe(window)) return literal;
  }
  return undefined;
}

/** `lanes.every(` — the lint's own vocabulary, no further evidence needed. */
const LANE_AND_REDUCE =
  /\blanes?\s*(?:\.every\s*\(|\.all\s*\(|\.reduce\s*\([^)]*(?:&&|\band\b))/i;

/** `.every` / `.all` with a `lanes[i]` compare inside. */
const EVERY_INDEXED_LANE = /\.every\s*\([\s\S]{0,200}\blanes?\s*\[\s*[\w$]+\s*\]/i;

/**
 * `.every(… === targets[i])` on a generically named collection. `a.every((v, i)
 * => v === b[i])` is how ordinary code compares two arrays, so this needs a
 * per-character read or a secret-named identifier beside it.
 */
const EVERY_INDEXED_TARGET =
  /[\w$.)\]"'`]{0,60}\.\s*(?:every|all)\s*\([\s\S]{0,200}?(?:===?\s*[\w$.]*(?:targets?|expect\w*)\s*\[\s*[\w$]+\s*\]|(?:targets?|expect\w*)\s*\[\s*[\w$]+\s*\]\s*===?)/gi;
const GENERIC_COLLECTION_EVERY =
  /\b(?:bytes?|parts?|chunks?|segments?)\s*\.\s*(?:every|all)\s*\([\s\S]{0,200}?(?:===?\s*[\w$.]+\s*\[\s*[\w$]+\s*\]|\]\s*===?)/gi;

function findIndependentLaneReduce(
  text: string,
  state: TableWindowState,
): string | undefined {
  const direct = text.match(LANE_AND_REDUCE) ?? text.match(EVERY_INDEXED_LANE);
  if (direct) return direct[0];
  for (const pattern of [EVERY_INDEXED_TARGET, GENERIC_COLLECTION_EVERY]) {
    pattern.lastIndex = 0;
    let examined = 0;
    for (const match of text.matchAll(pattern)) {
      if (examined >= MAX_TABLE_USES_EXAMINED) {
        state.usesTruncated = true;
        break;
      }
      examined += 1;
      const at = match.index ?? 0;
      const window = text.slice(Math.max(0, at - 80), at + match[0].length + 80);
      if (looksLikePerLaneProbe(window)) return match[0];
    }
  }
  return undefined;
}

/** Secret-named identifier prefix shared by the per-index rules. */
const SECRET_ID = String.raw`\b(?:key|guess|serial|licen[sc]e|password|passcode|pin|secret)\w*`;

const INDEXED_ORACLE = new RegExp(
  String.raw`for\s*\(\s*(?:let|var|const)\s+\w+\s*=\s*0[^)]*\)\s*\{[^}]{0,200}${SECRET_ID}\s*\[\s*\w+\s*\][^}]{0,120}===\s*(?:target|expect|lane|ref)`,
  "i",
);

/**
 * Per-byte charCodeAt fed into mix/seal (or similar) with an indexed target
 * compare — CrackMe v6 / independent WASM-lane shape (XOR or !== fold OK).
 */
const PER_BYTE_WASM_LANE =
  /charCodeAt\s*\(\s*\w+\s*\)[\s\S]{0,240}(?:mix|seal)\s*\([\s\S]{0,320}(?:LANE_TARGETS|laneTargets|targets?|lanes?)\s*\[\s*\w+/i;

/** Indexed XOR/OR fold of per-lane results without whole-key mixing. */
const INDEXED_XOR_LANE_FOLD =
  /for\s*\(\s*(?:let|var|const)\s+\w+[^)]*\)\s*\{[\s\S]{0,400}charCodeAt[\s\S]{0,400}\^\s*\((?:LANE_TARGETS|laneTargets|targets?|lanes?)\s*\[/i;

/**
 * 3 or more constant-index charCodeAt / codePointAt / bracket comparisons on a
 * secret-named value chained with && / and (e.g. `key.charCodeAt(0) === 65 &&
 * key.charCodeAt(1) === 66 && key.charCodeAt(2) === 67`). Generic names
 * (`input`, `code`, `token`, `buf`) are left out: parsers sniff magic bytes and
 * quote characters exactly this way.
 */
const PER_INDEX_COMPARE = String.raw`${SECRET_ID}\s*(?:\.\s*(?:charCodeAt|codePointAt)\s*\(\s*\d+\s*\)|\[\s*\d+\s*\])\s*===?\s*(?:0x[0-9a-fA-F]+|\d+|['"][^'"]+['"])`;
const CHAINED_PER_INDEX_COMPARE = new RegExp(
  String.raw`(?:${PER_INDEX_COMPARE}\s*(?:&&|\band\b)\s*){2,}${PER_INDEX_COMPARE}`,
  "i",
);

/**
 * `.split(...)` followed by 2+ independent indexed segment equality checks
 * (e.g. `const parts = key.split("-"); return parts[0] === "AAAA" && parts[1] === "BBBB"`).
 * The value being split has to be secret-named: `version.split(".")` followed
 * by `parts[0] === "1" && parts[1] === "2"` is not a licence gate.
 *
 * The leading `(?<![\w$])` matters: without it the identifier alternative is
 * retried at every offset inside a long run of word characters and backtracks
 * to the end each time, which made the whole lint quadratic on minified code
 * (measured 23 s on an 80k-character run, minutes at the 400k scan window).
 */
const SPLIT_SEGMENT_LANE_COMPARE =
  /(?<![\w$])([A-Za-z_$][\w$]*)\s*(?:\)\s*)?\.\s*split\s*\(\s*['"][^'"]+['"]\s*\)[\s\S]{0,300}?\b(\w+)\s*\[\s*0\s*\]\s*===?\s*['"][^'"]+['"]\s*(?:&&|\band\b)[\s\S]{0,160}?\b\2\s*\[\s*1\s*\]\s*===?\s*['"][^'"]+['"]/gi;

function findSplitSegmentCompare(
  text: string,
  state: TableWindowState,
): string | undefined {
  SPLIT_SEGMENT_LANE_COMPARE.lastIndex = 0;
  let examined = 0;
  for (const match of text.matchAll(SPLIT_SEGMENT_LANE_COMPARE)) {
    if (examined >= MAX_TABLE_USES_EXAMINED) {
      state.usesTruncated = true;
      break;
    }
    examined += 1;
    if (isSecretLikeIdentifier(match[1] ?? "")) return match[0];
  }
  return undefined;
}

function finding(
  id: LaneIndependenceFindingId,
  summary: string,
  evidence: string,
): LaneIndependenceFinding {
  return {
    id,
    severity: "error",
    summary,
    evidence: evidence.slice(0, 120),
  };
}

/**
 * Scan UTF-8 source (JS/TS/Python-like) for lane-independence footguns.
 * Footgun findings are severity "error" — callers decide whether to refuse
 * (harden) or exit 2 (CLI). A source longer than `MAX_SCAN_CHARS` also yields a
 * "warning" finding that names the unscanned tail; a warning never refuses.
 */
/**
 * SF-18: AST pass for chained per-index compares through computed access
 * (`key["charCodeAt"](0) === 65`), which regex misses. Returns the chained
 * count on a clean parse (0 when comments/strings were the only evidence),
 * or null when the source does not parse (regex verdict stands).
 */
function detectAstChainedPerIndex(source: string): number | null {
  let ast: ReturnType<typeof parse>;
  try {
    ast = parse(source, {
      sourceType: "unambiguous",
      allowReturnOutsideFunction: true,
      errorRecovery: false,
      plugins: ["decorators-legacy"],
    });
  } catch {
    return null;
  }
  const isPerIndexCompare = (node: Record<string, unknown>): boolean => {
    if (node.type !== "BinaryExpression") return false;
    if (node.operator !== "===" && node.operator !== "==") return false;
    const side = (n: unknown): boolean => {
      if (n === null || typeof n !== "object") return false;
      const rec = n as Record<string, unknown>;
      // <secret>["charCodeAt"](<int>) / <secret>.charCodeAt(<int>) / <secret>[<int>]
      if (rec.type === "CallExpression") {
        const callee = rec.callee as Record<string, unknown> | undefined;
        if (callee?.type !== "MemberExpression") return false;
        const obj = callee.object as Record<string, unknown> | undefined;
        if (obj?.type !== "Identifier" || typeof obj.name !== "string") return false;
        if (!isSecretLikeIdentifier(obj.name)) return false;
        const prop = callee.property as Record<string, unknown> | undefined;
        const name =
          callee.computed === true && prop?.type === "StringLiteral" && typeof prop.value === "string"
            ? prop.value
            : prop?.type === "Identifier" && typeof prop.name === "string"
              ? prop.name
              : "";
        return name === "charCodeAt" || name === "codePointAt";
      }
      if (rec.type === "MemberExpression" && rec.computed === true) {
        const obj = rec.object as Record<string, unknown> | undefined;
        if (obj?.type !== "Identifier" || typeof obj.name !== "string") return false;
        if (!isSecretLikeIdentifier(obj.name)) return false;
        const prop = rec.property as Record<string, unknown> | undefined;
        return prop?.type === "NumericLiteral";
      }
      return false;
    };
    return side(node.left) || side(node.right);
  };
  let best = 0;
  // Part of a chain already counted from its top, which no sub-chain exceeds.
  const counted = new Set<unknown>();
  const countChain = (top: Record<string, unknown>): number => {
    let count = 0;
    const operands: unknown[] = [top];
    while (operands.length > 0) {
      const node = operands.pop() as Record<string, unknown>;
      if (node.type === "LogicalExpression" && node.operator === "&&") {
        counted.add(node);
        operands.push(node.left, node.right);
      } else if (isPerIndexCompare(node)) count += 1;
    }
    return count;
  };
  // The stack is explicit: bundled code nests deeper than the call stack allows.
  const pending: unknown[] = [ast.program];
  while (pending.length > 0) {
    const node = pending.pop() as t.Node | null | undefined;
    if (node == null) continue;
    const fields = node as unknown as Record<string, unknown>;
    if (node.type === "LogicalExpression" && !counted.has(node)) {
      best = Math.max(best, countChain(fields));
    }
    for (const key of t.VISITOR_KEYS[node.type] ?? []) {
      const child = fields[key];
      if (Array.isArray(child)) for (const item of child) pending.push(item);
      else pending.push(child);
    }
  }
  return best;
}

/**
 * One harden run lints the same text three times (the project gate, the weave
 * verifier, the per-artifact protector). The report depends on the text alone,
 * so recent ones are kept, up to a bound on the source characters held.
 */
const MAX_CACHED_SOURCE_CHARS = 8_000_000;
const reportCache = new Map<string, LaneIndependenceReport>();
let cachedSourceChars = 0;

/** Callers own what they get: editing a report must not change a later verdict. */
function copyReport(report: LaneIndependenceReport): LaneIndependenceReport {
  return { ...report, findings: report.findings.map((entry) => ({ ...entry })) };
}

export function lintLaneIndependence(source: string): LaneIndependenceReport {
  const cached = reportCache.get(source);
  if (cached !== undefined) return copyReport(cached);
  const report = scanLaneIndependence(source);
  if (source.length <= MAX_CACHED_SOURCE_CHARS) {
    for (const oldest of reportCache.keys()) {
      if (cachedSourceChars + source.length <= MAX_CACHED_SOURCE_CHARS) break;
      reportCache.delete(oldest);
      cachedSourceChars -= oldest.length;
    }
    reportCache.set(source, copyReport(report));
    cachedSourceChars += source.length;
  }
  return report;
}

function scanLaneIndependence(source: string): LaneIndependenceReport {
  const findings: LaneIndependenceFinding[] = [];
  const sourceChars = source.length;
  const truncated = sourceChars > MAX_SCAN_CHARS;
  const text = truncated ? source.slice(0, MAX_SCAN_CHARS) : source;

  // A tail nobody inspected is a blind spot on a refuse gate, so the report has
  // to name it rather than let the file look clean.
  if (truncated) {
    findings.push({
      id: "lane-scan-truncated",
      severity: "warning",
      summary: `Lane-independence scan truncated: only the first ${MAX_SCAN_CHARS} of ${sourceChars} characters were scanned; the tail was not inspected.`,
      evidence: `scanned 0..${MAX_SCAN_CHARS} of ${sourceChars} chars`,
    });
  }

  const tableWindow: TableWindowState = {
    tablesTruncated: false,
    usesTruncated: false,
  };
  const compareTable = findPerLaneCompareTable(text, tableWindow);
  if (compareTable !== undefined) {
    findings.push(
      finding(
        "per-lane-byte-compare-array",
        "Literal multi-byte table compared element by element against a per-character read of the key — allows independent per-lane probes.",
        compareTable,
      ),
    );
  }

  const laneReduce = findIndependentLaneReduce(text, tableWindow);
  if (laneReduce !== undefined) {
    findings.push(
      finding(
        "independent-lane-and-reduce",
        "Lane/byte collection reduced with every/all/AND — suggests independent lane checks without whole-key mixing.",
        laneReduce,
      ),
    );
  }

  if (INDEXED_ORACLE.test(text)) {
    const m = text.match(INDEXED_ORACLE);
    findings.push(
      finding(
        "indexed-lane-oracle-loop",
        "Indexed loop comparing key[i] to a per-lane target — classic independent-lane oracle shape.",
        m?.[0] ?? "",
      ),
    );
  }

  if (PER_BYTE_WASM_LANE.test(text) || INDEXED_XOR_LANE_FOLD.test(text)) {
    const m = text.match(PER_BYTE_WASM_LANE) ?? text.match(INDEXED_XOR_LANE_FOLD);
    findings.push(
      finding(
        "per-byte-wasm-lane-oracle",
        "Per-byte charCodeAt → mix/seal (or XOR fold) against indexed lane targets — independent 1-byte WASM lanes collapse under RE.",
        m?.[0] ?? "",
      ),
    );
  }

  // SF-18: on a clean parse the AST decides this rule (computed access counts,
  // comment-only text does not). Unparseable sources keep the regex verdict.
  const astChain = detectAstChainedPerIndex(text);
  const chainedHit =
    astChain === null ? CHAINED_PER_INDEX_COMPARE.test(text) : astChain >= 3;
  if (chainedHit) {
    const m = text.match(CHAINED_PER_INDEX_COMPARE);
    findings.push(
      finding(
        "chained-per-index-compare",
        "Chained per-index charCodeAt/bracket comparisons joined with &&/and — allows byte-by-byte key recovery without whole-key mixing.",
        m?.[0] ?? "AST chained per-index compares",
      ),
    );
  }

  const splitSegments = findSplitSegmentCompare(text, tableWindow);
  if (splitSegments !== undefined) {
    findings.push(
      finding(
        "split-segment-lane-compare",
        "Key split into segments compared independently (`parts[0] === ... && parts[1] === ...`) — allows segment-by-segment brute force.",
        splitSegments,
      ),
    );
  }

  const tableWindowTruncated = tableWindow.tablesTruncated || tableWindow.usesTruncated;
  if (tableWindowTruncated) {
    findings.push({
      id: "lane-table-scan-truncated",
      severity: "warning",
      summary: `Lane-independence table inspection stopped at its cap (${MAX_TABLES_EXAMINED} tables / ${MAX_TABLE_USES_EXAMINED} uses); later tables were not inspected.`,
      evidence: `tables=${MAX_TABLES_EXAMINED} uses=${MAX_TABLE_USES_EXAMINED}`,
    });
  }

  const errorFindings = findings.filter((f) => f.severity === "error");
  const baseAdvice =
    errorFindings.length === 0
      ? "No lane-independence footgun pattern detected (heuristic)."
      : "ERROR: Prefer whole-key chained mixing (no per-lane oracle). Harden refuses this gate unless allowLaneIndependentGates / --allow-lane-independent / allow_lane_independent. See issue #40.1 / Meridian DESIGN — defensive guidance only.";

  return {
    schema: LANE_INDEPENDENCE_SCHEMA,
    findings,
    // A truncation warning alone is not a finding of a footgun.
    looksLaneIndependent: errorFindings.length > 0,
    scannedChars: Math.min(sourceChars, MAX_SCAN_CHARS),
    sourceChars,
    truncated: truncated || tableWindowTruncated,
    oneLineAdvice:
      truncated || tableWindowTruncated
        ? `${baseAdvice} NOTE: ${truncated ? `only the first ${MAX_SCAN_CHARS} of ${sourceChars} characters were scanned; the tail was not inspected.` : `table inspection stopped at ${MAX_TABLES_EXAMINED} tables / ${MAX_TABLE_USES_EXAMINED} uses; later tables were not inspected.`}`
        : baseAdvice,
  };
}

/** Formats where lane-independence lint applies before protect/defend/harden. */
export function formatSupportsLaneIndependenceLint(
  format: string,
): boolean {
  return format === "javascript" || format === "typescript";
}

/**
 * Build a refuse message for harden/defend when lane-independent gates are detected.
 */
export function laneIndependenceRefuseMessage(
  report: LaneIndependenceReport,
  inputPath: string,
): string {
  const ids = report.findings
    .filter((f) => f.severity === "error")
    .map((f) => f.id)
    .join(", ");
  return (
    `Refusing lane-independent gate at ${inputPath} [${ids}]. ` +
    `Prefer whole-key chained mixing. To override (intentional footgun / teaching fixture), ` +
    `pass allowLaneIndependentGates / --allow-lane-independent / allow_lane_independent:true.`
  );
}

const SKIP_DIR_NAMES = new Set([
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

const JS_EXT = /\.(?:[cm]?[jt]s|tsx?)$/i;
/** Candidate-file cap for the discovery walk; past it the inventory is named, not hidden. */
export const MAX_JS_FILES = 64;
const MAX_WALK_DEPTH = 8;

function noteOnce(notes: string[], note: string): void {
  if (!notes.includes(note)) notes.push(note);
}

function walkJsGateCandidates(dir: string, notes: string[]): string[] {
  return walkBounded(dir, {
    maxDepth: MAX_WALK_DEPTH,
    maxFiles: MAX_JS_FILES,
    skipDirs: SKIP_DIR_NAMES,
    skipHiddenDirs: true,
    accept: (_full, name) => JS_EXT.test(name),
    onError: (path, error) => {
      const code = (error as NodeJS.ErrnoException).code;
      noteOnce(
        notes,
        code === "EMAXDEPTH"
          ? `walk stopped at the depth limit (${MAX_WALK_DEPTH}) under ${path}`
          : `cannot read ${path}: ${error.message}`,
      );
    },
    onTruncated: () => {
      noteOnce(notes, `walk stopped at the file limit (${MAX_JS_FILES})`);
    },
  });
}

/**
 * The discovery layer can stop at its walk caps or fail to lint a candidate.
 * A per-file report already names its own character window; an inventory that
 * was cut short must not look like a clean scan, so it gets its own entry.
 */
function buildWalkHonestyReport(
  root: string,
  notes: readonly string[],
): LaneIndependenceReport & { readonly path: string } {
  return {
    schema: LANE_INDEPENDENCE_SCHEMA,
    path: root,
    findings: [
      {
        id: "lane-walk-truncated",
        severity: "warning",
        summary:
          `Lane-independence discovery did not lint every JS/TS candidate under ${root}; ` +
          "the inventory is incomplete, so an empty result is not a clean scan.",
        evidence: notes.join("; ").slice(0, 400),
      },
    ],
    looksLaneIndependent: false,
    scannedChars: 0,
    sourceChars: 0,
    truncated: true,
    oneLineAdvice:
      `WARNING: lane-independence discovery is incomplete (${notes.length} cut-off(s)); ` +
      "raise the walk limits or lint the remaining files directly before treating the artifact as clean.",
  };
}

/**
 * A file past the read ceiling was never inspected. The gate cannot clear it,
 * so it says so rather than reading the whole file to lint a 400k window.
 */
function buildOversizedInputReport(
  file: string,
  bytes: number,
): LaneIndependenceReport & { readonly path: string } {
  return {
    schema: LANE_INDEPENDENCE_SCHEMA,
    path: file,
    findings: [
      {
        id: "lane-input-oversized",
        severity: "warning",
        summary:
          `Lane-independence lint did not inspect ${file}: it is ${bytes} bytes, past the ` +
          `${MAX_LANE_INPUT_BYTES}-byte read ceiling, so no lane was examined.`,
        evidence: `${bytes} bytes > ${MAX_LANE_INPUT_BYTES} bytes`,
      },
    ],
    looksLaneIndependent: false,
    scannedChars: 0,
    sourceChars: bytes,
    truncated: true,
    oneLineAdvice:
      `WARNING: lane-independence lint did not inspect this file (${bytes} bytes is past the ` +
      `${MAX_LANE_INPUT_BYTES}-byte read ceiling); split it or lint it directly before treating the artifact as clean.`,
  };
}

/** File wrapper matching other packaging lints. */
export function lintLaneIndependenceFile(filePath: string): LaneIndependenceReport & {
  readonly path: string;
} {
  const abs = resolve(filePath);
  const stats = statSync(abs, { throwIfNoEntry: false });
  if (stats === undefined) {
    throw new Error(`lane-independence target not found: ${abs}`);
  }
  if (!stats.isFile()) {
    throw new Error(`lane-independence target is not a regular file: ${abs}`);
  }
  if (stats.size > MAX_LANE_INPUT_BYTES) {
    return buildOversizedInputReport(abs, stats.size);
  }
  const report = lintLaneIndependence(readFileSync(abs, "utf8"));
  return { ...report, path: abs };
}

/**
 * Discover JS/TS under a directory and lint each for lane-independence footguns.
 * Used by unified `bla lint` / packaging-gates (protect still refuses per-file).
 */
export function discoverAndLintLaneIndependence(
  directory: string,
): ReadonlyArray<LaneIndependenceReport & { readonly path: string }> {
  const abs = resolve(directory);
  if (!existsSync(abs)) {
    throw new Error(`Path not found: ${abs}`);
  }
  const st = statSync(abs);
  if (st.isFile()) {
    return [lintLaneIndependenceFile(abs)];
  }
  // Hardened output is decoys by design; lint what it was built from.
  const notes: string[] = [];
  const candidates = withoutKnownBlaOutputs(walkJsGateCandidates(abs, notes));
  const reports: Array<LaneIndependenceReport & { readonly path: string }> = [];
  for (const p of candidates) {
    try {
      reports.push(lintLaneIndependenceFile(p));
    } catch (error) {
      noteOnce(notes, `cannot lint ${relative(abs, p) || p}: ${(error as Error).message}`);
    }
  }
  if (notes.length > 0) reports.push(buildWalkHonestyReport(abs, notes));
  return reports;
}
