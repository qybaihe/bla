/**
 * Plaintext sensitive-literal lint (Direction-2).
 *
 * Flags structural / high-entropy secrets that still sit as cleartext string
 * literals in panel.html / license.cjs (and sibling JS). Does **not** claim
 * encrypted strings are unrecoverable — only that cleartext footguns are gone.
 *
 * Sensitive (hit → finding):
 *   1. Shannon entropy ≥ 4.0 bit/char AND length ≥ 16 (key/token-shaped)
 *   2. FLAG{…}, http(s):// endpoints, -----BEGIN…, base64/hex ≥ 24
 *   3. Derive/unlock contract key-name literals outside a small allowlist
 *
 * Avoid false positives:
 *   - length < 8 → skip
 *   - pure UI copy (no high entropy, no structural markers) → skip
 *   - strings already behind the XOR decrypt stub (_blaS(i) / table) → skip
 *   - allowPlaintextString escapes bankrupt refuse
 *
 * DEFENSIVE ONLY.
 */

import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { basename, join, relative, resolve } from "node:path";
import { parse } from "@babel/parser";
import type { ProtectionIntensity } from "../core/types.js";
import { withoutKnownBlaOutputs } from "../core/output-registry.js";

export const PLAINTEXT_SECRET_SCHEMA = "bla-plaintext-secret-lint/v1" as const;

export type PlaintextSecretFindingId =
  | "plaintext-flag-literal"
  | "plaintext-high-entropy"
  | "plaintext-url-endpoint"
  | "plaintext-pem-header"
  | "plaintext-b64-or-hex"
  | "plaintext-derive-keyname"
  | "plaintext-scan-truncated"
  | "plaintext-walk-truncated"
  | "plaintext-input-oversized";

export type PlaintextSecretSeverity = "warning" | "error";

export interface PlaintextSecretFinding {
  readonly id: PlaintextSecretFindingId;
  readonly severity: PlaintextSecretSeverity;
  readonly summary: string;
  /** Redacted display evidence (`redacted:<class>:<chars>:<sha-prefix>`); safe to share. */
  readonly evidence: string;
  /**
   * Verbatim sensitive value — INTERNAL ONLY (harden's plaintext-survivor
   * needle scan), clipped to 200 characters + "…". Do not serialize this
   * field into shared reports; use `evidence` instead.
   */
  readonly literal: string;
  /**
   * Full character length of the sensitive value before `literal` was clipped,
   * so a consumer hashing the clipped needle can still report the real length
   * and say when its digest covers only the scanned prefix. Absent on scan
   * notices, which carry no literal.
   */
  readonly literalChars?: number;
  /** 1-based source line of the literal, when the extractor could place it. */
  readonly line?: number;
  /**
   * The value sits inside a regular-expression literal. No BLA tool encodes
   * those: build the pattern from a string literal, or move the value out.
   */
  readonly inRegex?: true;
}

export interface PlaintextSecretReport {
  readonly schema: typeof PLAINTEXT_SECRET_SCHEMA;
  readonly path: string;
  readonly sha256Prefix: string;
  readonly findings: readonly PlaintextSecretFinding[];
  readonly looksExposed: boolean;
  readonly shouldRefuseBankrupt: boolean;
  /** True when the input was not inspected at all (e.g. it exceeded the read ceiling). */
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
const MAX_FILES = 48;
const MAX_SCAN_CHARS = 800_000;
/**
 * Bytes admitted for a single lint target. The character window bounds what the
 * scanner inspects, not what the process allocates, so a file past this ceiling
 * is refused before the read and reported instead of materialised whole.
 */
export const MAX_PLAINTEXT_INPUT_BYTES = 8 * 1024 * 1024;
/**
 * How deep `${ ... }` may nest before the tolerant scanner stops descending.
 * The Babel path is iterative because bundled code nests far deeper than the JS
 * stack allows; the fallback scanner recurses once per level, so it needs a
 * budget of its own. Exceeding it is reported, never silently ignored.
 */
const MAX_TEMPLATE_NESTING = 64;

const TARGET_BASENAME =
  /^(?:panel\.html?|license\.cjs|license\.js|vault\.cjs|vault\.js|gate\.cjs|gate\.js|auth\.cjs|auth\.js|entitlement\.cjs|entitlement\.js|activate\.cjs|activate\.js)$/i;
const SCAN_EXT = /\.(?:html?|[cm]?js|tsx?|mts|cts)$/i;

/** Safe UI / ABI tokens that must stay greppable. */
const KEYNAME_ALLOWLIST = new Set([
  "exports",
  "module",
  "require",
  "default",
  "length",
  "message",
  "error",
  "name",
  "type",
  "value",
  "status",
  "ok",
  "sha256",
  "digest",
]);

const DERIVE_KEYNAME =
  /\b(?:deriveLocal|panelTokenSha256|unwrapKey|unlockFlag|secretKey|masterKey|licenseKey)\b/;

function sha256Prefix(buf: Buffer | string): string {
  return createHash("sha256").update(buf).digest("hex").slice(0, 16);
}

/** Shannon entropy in bits/char. */
export function shannonEntropy(s: string): number {
  if (s.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const c of counts.values()) {
    const p = c / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

function isHexish(s: string): boolean {
  return s.length >= 24 && /^[0-9a-fA-F]+$/.test(s) && s.length % 2 === 0;
}

function isBase64ish(s: string): boolean {
  if (s.length < 24) return false;
  if (!/^[A-Za-z0-9+/]+=*$/.test(s)) return false;
  // Reject mostly-alpha words that happen to match base64 charset.
  const digitOrPlus = (s.match(/[0-9+/=]/g) ?? []).join("").length;
  return digitOrPlus / s.length >= 0.15;
}

/**
 * An alphabet, not a secret: most neighbouring characters are consecutive code
 * points (`ABC…xyz0123…`, a Base58 table, the hex digits). A random token
 * almost never has two neighbours in sequence, let alone most of them — while
 * every Base64 / Base32 / Base58 / nanoid implementation ships such a table.
 */
export function isSequentialAlphabet(s: string): boolean {
  if (s.length < 8) return false;
  let ascending = 0;
  for (let i = 1; i < s.length; i++) {
    if (s.charCodeAt(i) - s.charCodeAt(i - 1) === 1) ascending += 1;
  }
  return ascending / (s.length - 1) >= 0.6;
}

/**
 * The hundred or so most frequent English letter pairs. Words, identifiers,
 * file names and sentences are built from them; a random token lands on one
 * only by chance (105 of the 676 possible pairs).
 */
const COMMON_BIGRAMS: ReadonlySet<string> = new Set(
  (
    "th he in er an re on at en nd ti es or te of ed is it al ar st to nt ng se ha as ou io le ve co me de hi ri ro ic ne ea ra ce li ch ll be ma si om ur " +
    "ca el ta la ns ge ec ct pe ol un il us ss ac em tr pr po fi ad lo ut id pa so mo wi no di ee ul et ai rs oo ex"
  ).split(" "),
);
const COMMON_BIGRAM_CHANCE = COMMON_BIGRAMS.size / 676;
/**
 * Standard deviations above chance at which a string counts as written rather
 * than generated. Calibrated, together with the charset and path tests below,
 * on ordinary library code and on generated tokens of 16–64 characters: at 3.5
 * the three clear 99.7% of what the entropy rule used to flag there (prose,
 * identifiers, file names) and still flag 99.9% of the tokens.
 */
const NATURAL_TEXT_Z = 3.5;

function isAsciiLetter(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

/**
 * Written text — a sentence, a camelCase identifier, a header name — rather
 * than a generated value. High Shannon entropy cannot tell the two apart
 * (English runs at about 4.2 bits per character); letter-pair statistics can.
 */
export function looksLikeNaturalText(s: string): boolean {
  let pairs = 0;
  let hits = 0;
  const lower = s.toLowerCase();
  for (let i = 1; i < s.length; i++) {
    const a = s.charCodeAt(i - 1);
    const b = s.charCodeAt(i);
    if (!isAsciiLetter(a) || !isAsciiLetter(b)) continue;
    pairs += 1;
    // Inside a word the case never rises ("ab", "Ab", "AB" — not "aB"), so a
    // rise is a word boundary, and in a mixed-case token it is half the pairs.
    if (a >= 97 && b <= 90) continue;
    if (COMMON_BIGRAMS.has(lower[i - 1]! + lower[i]!)) hits += 1;
  }
  if (pairs < 4) return false;
  const expected = COMMON_BIGRAM_CHANCE * pairs;
  const deviation = Math.sqrt(pairs * COMMON_BIGRAM_CHANCE * (1 - COMMON_BIGRAM_CHANCE));
  return (hits - expected) / deviation >= NATURAL_TEXT_Z;
}

/** What an API key, a token or an encoded blob is spelled with: no spaces, brackets or quotes. */
const TOKEN_CHARSET_RE = /^[A-Za-z0-9_\-+/=.~:@!#$%^&*]+$/;
/** A module specifier or file name. A hashed chunk name is random, and public. */
const PATH_LIKE_RE =
  /^(?:\.{1,2}\/|@[\w.-]+\/)|\.(?:[cm]?[jt]sx?|json|css|map|wasm|html?|node|svg|png|jpe?g|gif|woff2?|ttf|md|txt|ya?ml|toml|lock)$/i;

/**
 * A generated value: token-shaped, not a path, and not made of words. This is
 * what the entropy rule is for — on its own that rule fires on every error
 * message of sixteen characters or more.
 */
export function looksLikeRandomToken(s: string): boolean {
  // A token wrapped over lines (or written with a `\n` escape) is still a token.
  const compact = s.replace(/[\t\n\r]/g, "");
  return (
    TOKEN_CHARSET_RE.test(compact) && !PATH_LIKE_RE.test(compact) && !looksLikeNaturalText(compact)
  );
}

/** A string literal recovered from source, with where it starts when known. */
export interface ExtractedLiteral {
  readonly value: string;
  /** 1-based line of the literal's opening quote; absent when unknown. */
  readonly line?: number;
  /** Set when the value is a run inside a regular-expression literal. */
  readonly inRegex?: true;
  /**
   * Verbatim source slice the tolerant scanner read, before escape cooking. The
   * "literal is no longer in the source" suppression compares this, because a
   * cooked value (`\u0046LAG{…}` -> `FLAG{…}`) never appears verbatim.
   */
  readonly raw?: string;
  /**
   * True when this literal came from a real Babel parse (not the tolerant
   * scanner guess). An exact literal is the value the shipped code carries by
   * construction — a cooked escape or a joined `+` chain is real cleartext even
   * though its text never appears verbatim in the source, so the "absent from
   * source" suppression must not hide it. HTML documents mix exact inline-script
   * literals with raw attribute text, so exactness is tracked per literal.
   */
  readonly exact?: true;
}

interface LiteralExtraction {
  readonly literals: readonly ExtractedLiteral[];
  /**
   * True when every literal came from a real parse, so each one is verbatim
   * cleartext in the file by construction (no "is it still in the source?"
   * guesswork needed).
   */
  readonly exact: boolean;
}

/** The single-character escapes the hand scanner carried before escape cooking. */
const SIMPLE_ESCAPES: Readonly<Record<string, string | undefined>> = {
  n: "\n",
  r: "\r",
  t: "\t",
  b: "\b",
  f: "\f",
  v: "\v",
  "'": "'",
  '"': '"',
  "`": "`",
  "\\": "\\",
};

/**
 * Undo the escapes the hand scanner can meet, in one pass so an escaped
 * backslash cannot be re-cooked by a later rule. `\uXXXX`, `\u{…}`, `\xNN`,
 * octal escapes and line continuations produce the characters JavaScript
 * produces; an unknown escape stays verbatim.
 */
function unescapeCommon(inner: string): string {
  let out = "";
  for (let i = 0; i < inner.length; i += 1) {
    const ch = inner[i]!;
    if (ch !== "\\") {
      out += ch;
      continue;
    }
    const next = inner[i + 1];
    if (next === undefined) {
      out += ch;
      break;
    }
    if (next === "\n" || next === "\r" || next === "\u2028" || next === "\u2029") {
      // Line continuation: a backslash-newline pair inside a literal cooks to "".
      i += next === "\r" && inner[i + 2] === "\n" ? 2 : 1;
      continue;
    }
    const simple = SIMPLE_ESCAPES[next];
    if (simple !== undefined) {
      out += simple;
      i += 1;
      continue;
    }
    if (next === "x" || next === "u") {
      if (next === "u" && inner[i + 2] === "{") {
        const close = inner.indexOf("}", i + 3);
        const body = close < 0 ? "" : inner.slice(i + 3, close);
        const cp = /^[0-9a-fA-F]{1,6}$/.test(body) ? parseInt(body, 16) : NaN;
        if (Number.isFinite(cp) && cp <= 0x10ffff) {
          out += String.fromCodePoint(cp);
          i = close;
          continue;
        }
      } else {
        const len = next === "x" ? 2 : 4;
        const hex = inner.slice(i + 2, i + 2 + len);
        if (hex.length === len && /^[0-9a-fA-F]+$/.test(hex)) {
          out += String.fromCharCode(parseInt(hex, 16));
          i += 1 + len;
          continue;
        }
      }
      out += ch + next;
      i += 1;
      continue;
    }
    if (next >= "0" && next <= "7") {
      // LegacyOctalEscapeSequence takes three digits only when the first is
      // 0-3; with 4-7 it stops at two (`"\400"` is `"\40" + "0"`, not `"\0"`).
      const maxDigits = next <= "3" ? 3 : 2;
      let oct = next;
      while (oct.length < maxDigits) {
        const digit = inner[i + 1 + oct.length];
        if (digit === undefined || digit < "0" || digit > "7") break;
        oct += digit;
      }
      out += String.fromCharCode(parseInt(oct, 8));
      i += oct.length;
      continue;
    }
    out += ch + next;
    i += 1;
  }
  return out;
}

/**
 * Generated bundles concatenate thousands of string chunks; cap one joined
 * literal well past any secret `bla_encrypt_strings` encodes (4,096 chars) and
 * keep the collector iterative so a left-leaning chain cannot overflow the stack.
 */
const MAX_CONCAT_CHARS = 8192;
const MAX_CONCAT_OPERANDS = 2048;

interface ConcatBounds {
  readonly chars: number;
  readonly operands: number;
}

function literalOperandText(node: Record<string, unknown>): string | null {
  if (node.type === "StringLiteral" && typeof node.value === "string") return node.value;
  if (node.type === "TemplateElement") {
    const cooked = (node.value as { cooked?: unknown } | undefined)?.cooked;
    return typeof cooked === "string" ? cooked : null;
  }
  if (
    node.type === "TemplateLiteral" &&
    Array.isArray(node.expressions) &&
    node.expressions.length === 0 &&
    Array.isArray(node.quasis)
  ) {
    let text = "";
    for (const quasi of node.quasis) {
      const cooked = (quasi as { value?: { cooked?: unknown } } | null)?.value?.cooked;
      if (typeof cooked !== "string") return null;
      text += cooked;
    }
    return text;
  }
  return null;
}

/**
 * Size of a literal-only `+` subtree, or null when an operand is an expression
 * or the subtree exceeds the join budget. Memoized bottom-up so each `+` node
 * in the file is measured once, even inside a mixed expression chain.
 */
function concatSubtreeBounds(
  root: Record<string, unknown>,
  memo: Map<object, ConcatBounds | null>,
): ConcatBounds | null {
  const local = new Map<object, ConcatBounds | null>();
  const read = (child: unknown): ConcatBounds | null | undefined => {
    if (typeof child !== "object" || child === null) return null;
    return local.has(child) ? local.get(child) : memo.get(child) ?? null;
  };
  const frames: Array<{ node: Record<string, unknown>; expanded: boolean }> = [
    { node: root, expanded: false },
  ];
  while (frames.length > 0) {
    const frame = frames.pop()!;
    const current = frame.node;
    if (memo.has(current)) {
      local.set(current, memo.get(current)!);
      continue;
    }
    const text = literalOperandText(current);
    if (text !== null) {
      local.set(current, { chars: text.length, operands: 1 });
      continue;
    }
    if (current.type !== "BinaryExpression" || current.operator !== "+") {
      local.set(current, null);
      continue;
    }
    if (!frame.expanded) {
      frames.push({ node: current, expanded: true });
      if (typeof current.right === "object" && current.right !== null) {
        frames.push({ node: current.right as Record<string, unknown>, expanded: false });
      }
      if (typeof current.left === "object" && current.left !== null) {
        frames.push({ node: current.left as Record<string, unknown>, expanded: false });
      }
      continue;
    }
    const left = read(current.left);
    const right = read(current.right);
    const chars = (left?.chars ?? 0) + (right?.chars ?? 0);
    const operands = (left?.operands ?? 0) + (right?.operands ?? 0);
    const bounds =
      left != null && right != null && chars <= MAX_CONCAT_CHARS && operands <= MAX_CONCAT_OPERANDS
        ? { chars, operands }
        : null;
    local.set(current, bounds);
    memo.set(current, bounds);
  }
  return local.get(root) ?? memo.get(root) ?? null;
}

/**
 * The value `"FLAG" + "{" + …` actually carries at runtime. Returns null unless
 * every operand of the `+` chain is a literal within the join budget, so an
 * expression operand cannot invent a joined value that the shipped file does
 * not contain. Consumed `+` nodes are recorded in `joinedNodes` so the outer
 * walk joins each literal-only subtree only at its highest `+` node (O(N) over
 * the file, not O(N^2) over every suffix of a left-leaning chain).
 */
function joinLiteralConcatenation(
  node: Record<string, unknown>,
  memo: Map<object, ConcatBounds | null>,
  joinedNodes: Set<object>,
): string | null {
  if (concatSubtreeBounds(node, memo) === null) return null;
  const parts: string[] = [];
  const pending: unknown[] = [node];
  while (pending.length > 0) {
    const current = pending.pop();
    if (typeof current !== "object" || current === null) return null;
    const rec = current as Record<string, unknown>;
    const text = literalOperandText(rec);
    if (text !== null) {
      parts.push(text);
      continue;
    }
    if (rec.type === "BinaryExpression" && rec.operator === "+") {
      joinedNodes.add(rec);
      pending.push(rec.right, rec.left);
      continue;
    }
    return null;
  }
  return parts.length < 2 ? null : parts.join("");
}

const AST_PARSE_ATTEMPTS: ReadonlyArray<ReadonlyArray<"typescript" | "jsx">> = [
  ["typescript"],
  ["typescript", "jsx"],
  ["jsx"],
];

/**
 * Parse-accurate extraction for JavaScript / TypeScript. Returns null when the
 * text is not parseable (HTML, a truncated file, a fragment), so the caller can
 * fall back to the tolerant scanner.
 */
function extractLiteralsFromJsAst(source: string, allowJsx = true): ExtractedLiteral[] | null {
  let program: unknown;
  const attempts = allowJsx ? AST_PARSE_ATTEMPTS : AST_PARSE_ATTEMPTS.slice(0, 1);
  for (const plugins of attempts) {
    try {
      program = parse(source, {
        sourceType: "unambiguous",
        plugins: [...plugins],
        allowReturnOutsideFunction: true,
        allowAwaitOutsideFunction: true,
        allowImportExportEverywhere: true,
        allowSuperOutsideMethod: true,
        allowUndeclaredExports: true,
        errorRecovery: false,
      }).program;
      break;
    } catch {
      program = undefined;
    }
  }
  if (program === undefined) return null;

  const found: Array<ExtractedLiteral & { readonly start: number }> = [];
  const push = (value: unknown, node: Record<string, unknown>, inRegex = false): void => {
    if (typeof value !== "string") return;
    const loc = node.loc as { start?: { line?: number } } | null | undefined;
    const line = loc?.start?.line;
    found.push({
      value,
      start: typeof node.start === "number" ? node.start : found.length,
      ...(typeof line === "number" ? { line } : {}),
      ...(inRegex ? { inRegex: true as const } : {}),
    });
  };
  // Iterative walk: bundled code nests far deeper than the JS stack allows.
  const concatMemo = new Map<object, ConcatBounds | null>();
  const joinedConcatNodes = new Set<object>();
  const stack: unknown[] = [program];
  while (stack.length > 0) {
    const node = stack.pop();
    if (Array.isArray(node)) {
      for (const child of node) stack.push(child);
      continue;
    }
    if (typeof node !== "object" || node === null) continue;
    const rec = node as Record<string, unknown>;
    switch (rec.type) {
      case "StringLiteral":
        push(rec.value, rec);
        break;
      case "BinaryExpression": {
        if (rec.operator === "+" && !joinedConcatNodes.has(rec)) {
          const joined = joinLiteralConcatenation(rec, concatMemo, joinedConcatNodes);
          if (joined !== null) push(joined, rec);
        }
        break;
      }
      case "DirectiveLiteral":
        // Babel keeps a directive's text raw; cook it like the scanner would.
        if (typeof rec.value === "string") push(unescapeCommon(rec.value), rec);
        break;
      case "TemplateElement": {
        // Each static chunk of a template is cleartext on its own, whether or
        // not the template also interpolates expressions.
        const cooked = (rec.value as { cooked?: unknown } | undefined)?.cooked;
        if (typeof cooked === "string" && cooked.length > 0) push(cooked, rec);
        break;
      }
      case "RegExpLiteral": {
        // A pattern is cleartext too, and nothing encodes it. Its
        // metacharacters would trip the entropy rule on any ordinary
        // expression, so only a run that is unmistakably a digest or an
        // encoded blob is offered as a literal.
        if (typeof rec.pattern === "string") {
          for (const run of regexPatternSecretRuns(rec.pattern)) push(run, rec, true);
        }
        break;
      }
      default:
        break;
    }
    for (const [key, child] of Object.entries(rec)) {
      if (key === "loc" || key === "extra" || key === "leadingComments" ||
          key === "trailingComments" || key === "innerComments") {
        continue;
      }
      if (typeof child === "object" && child !== null) stack.push(child);
    }
  }
  found.sort((a, b) => a.start - b.start);
  return found.map(({ value, line, inRegex }) => ({
    value,
    ...(line !== undefined ? { line } : {}),
    ...(inRegex === true ? { inRegex: true as const } : {}),
    exact: true as const,
  }));
}

/** Characters after which a `/` starts a regex literal rather than a division. */
const REGEX_PRECEDER = new Set("(,=:[!&|?{};+-*%<>~^".split(""));
const REGEX_PRECEDING_KEYWORD =
  /(?:^|[^\w$])(?:return|typeof|instanceof|in|of|new|delete|void|throw|case|do|else|yield|await)$/;

/**
 * Tolerant fallback scanner for text Babel cannot parse. Unlike a flat regex it
 * tracks comments, regex literals, and `${…}` nesting, so the code *between*
 * two template literals is never mistaken for a string.
 */
function scanStringLiterals(
  source: string,
  baseLine = 1,
  state: { nestingTruncated: boolean } = { nestingTruncated: false },
): ExtractedLiteral[] {
  const out: ExtractedLiteral[] = [];
  const n = source.length;
  let line = baseLine;
  let lastSignificant = "";
  let tail = "";

  const note = (ch: string): void => {
    if (ch === "\n") line += 1;
  };

  /** Scans code until `stopAtBrace` depth closes (or EOF); returns the new index. */
  const scanCode = (from: number, stopAtBrace: boolean, nesting = 0): number => {
    if (nesting > MAX_TEMPLATE_NESTING) {
      state.nestingTruncated = true;
      return from;
    }
    let i = from;
    let depth = 0;
    while (i < n) {
      const c = source[i]!;
      const next = source[i + 1];
      if (c === "/" && next === "/") {
        while (i < n && source[i] !== "\n") i += 1;
        continue;
      }
      if (c === "/" && next === "*") {
        const end = source.indexOf("*/", i + 2);
        const stop = end < 0 ? n : end + 2;
        for (let k = i; k < stop; k++) note(source[k]!);
        i = stop;
        continue;
      }
      if (c === "'" || c === '"') {
        const startLine = line;
        let j = i + 1;
        let closed = false;
        while (j < n) {
          const d = source[j]!;
          if (d === "\\") {
            if (source[j + 1] === "\r" && source[j + 2] === "\n") {
              line += 1;
              j += 3;
            } else {
              if (source[j + 1] === "\n" || source[j + 1] === "\r") line += 1;
              j += 2;
            }
            continue;
          }
          // An unescaped newline means this quote was prose (don't), not a string.
          if (d === "\n" || d === "\r") break;
          if (d === c) {
            closed = true;
            break;
          }
          j += 1;
        }
        if (closed) {
          const inner = source.slice(i + 1, j);
          out.push({ value: unescapeCommon(inner), raw: inner, line: startLine });
          i = j + 1;
          lastSignificant = c;
          tail = "";
          continue;
        }
        i += 1;
        continue;
      }
      if (c === "`") {
        i = scanTemplate(i + 1, nesting + 1);
        lastSignificant = "`";
        tail = "";
        continue;
      }
      if (c === "/") {
        const looksRegex =
          lastSignificant === "" ||
          REGEX_PRECEDER.has(lastSignificant) ||
          REGEX_PRECEDING_KEYWORD.test(tail);
        if (looksRegex) {
          let j = i + 1;
          let inClass = false;
          let closed = false;
          while (j < n) {
            const d = source[j]!;
            if (d === "\\") {
              j += 2;
              continue;
            }
            if (d === "\n") break;
            if (d === "[") inClass = true;
            else if (d === "]") inClass = false;
            else if (d === "/" && !inClass) {
              closed = true;
              break;
            }
            j += 1;
          }
          if (closed) {
            i = j + 1;
            lastSignificant = "/";
            tail = "";
            continue;
          }
        }
      }
      if (stopAtBrace) {
        if (c === "{") depth += 1;
        else if (c === "}") {
          if (depth === 0) return i + 1;
          depth -= 1;
        }
      }
      note(c);
      if (!/\s/.test(c)) {
        lastSignificant = c;
        tail = (tail + c).slice(-12);
      } else if (tail.length > 0 && !tail.endsWith(" ")) {
        tail = (tail + " ").slice(-12).trimEnd();
      }
      i += 1;
    }
    return i;
  };

  /** Scans a template body starting just after the opening backtick. */
  const scanTemplate = (from: number, nesting = 0): number => {
    let i = from;
    let chunk = "";
    let chunkLine = line;
    const flush = (): void => {
      if (chunk.length > 0) out.push({ value: unescapeCommon(chunk), raw: chunk, line: chunkLine });
      chunk = "";
    };
    while (i < n) {
      const c = source[i]!;
      if (c === "\\") {
        chunk += source.slice(i, i + 2);
        if (source[i + 1] === "\n") line += 1;
        i += 2;
        continue;
      }
      if (c === "`") {
        flush();
        return i + 1;
      }
      if (c === "$" && source[i + 1] === "{") {
        flush();
        i = scanCode(i + 2, true, nesting + 1);
        chunkLine = line;
        continue;
      }
      note(c);
      chunk += c;
      i += 1;
    }
    flush();
    return i;
  };

  scanCode(0, false);
  return out;
}

const HTML_SNIFF_RE = /^﻿?\s*<(?:!doctype\b|html\b|head\b|body\b|script\b|!--)/i;
const HTML_SCRIPT_BLOCK_RE = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
const HTML_ATTRIBUTE_VALUE_RE = /=\s*(?:"([^"]*)"|'([^']*)')/g;

function lineOfOffset(source: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < source.length; i++) {
    if (source.charCodeAt(i) === 10) line += 1;
  }
  return line;
}

/**
 * HTML carries secrets in two places: inline `<script>` bodies (real JS, parsed
 * as such) and attribute values. Prose text between tags is not a literal.
 */
function extractLiteralsFromHtml(source: string): ExtractedLiteral[] {
  const out: ExtractedLiteral[] = [];
  let markup = "";
  let cursor = 0;
  for (const match of source.matchAll(HTML_SCRIPT_BLOCK_RE)) {
    const whole = match[0]!;
    const attrs = match[1] ?? "";
    const body = match[2] ?? "";
    const index = match.index ?? 0;
    const openTagLength = whole.indexOf(">") + 1;
    markup += source.slice(cursor, index + openTagLength);
    // Keep line numbers stable for everything after the script body.
    markup += body.replace(/[^\n]/g, " ");
    cursor = index + openTagLength + body.length;
    if (/\bsrc\s*=/i.test(attrs) || body.trim().length === 0) continue;
    const bodyLine = lineOfOffset(source, index + openTagLength);
    const viaAst = extractLiteralsFromJsAst(body);
    const scriptLiterals = viaAst ?? scanStringLiterals(body);
    for (const lit of scriptLiterals) {
      out.push({
        value: lit.value,
        ...(lit.raw !== undefined ? { raw: lit.raw } : {}),
        ...(lit.line !== undefined ? { line: bodyLine + lit.line - 1 } : {}),
        ...(lit.exact === true ? { exact: true as const } : {}),
      });
    }
  }
  markup += source.slice(cursor);
  for (const match of markup.matchAll(HTML_ATTRIBUTE_VALUE_RE)) {
    const value = match[1] ?? match[2] ?? "";
    out.push({ value, raw: value, line: lineOfOffset(markup, match.index ?? 0) });
  }
  return out;
}

function extractLiteralsDetailed(
  source: string,
  state?: { nestingTruncated: boolean },
): LiteralExtraction {
  if (HTML_SNIFF_RE.test(source)) {
    return { literals: extractLiteralsFromHtml(source), exact: false };
  }
  // Real JavaScript containing a "<script>" string is still JavaScript: parse it
  // before treating a <script marker as an HTML document, or the AST-only cases
  // (concatenations, escaped literals, regex patterns) are skipped. A source
  // that opens with markup and carries <script> is an HTML fragment (e.g.
  // `<div><script>…</script></div>`): JSX would parse it as inert JSXText and
  // swallow the inline script, so skip the JSX parse attempts and let it fall
  // through to HTML extraction.
  const hasScriptMarker = /<script\b/i.test(source);
  const looksLikeMarkupFragment = hasScriptMarker && /^\uFEFF?\s*</.test(source);
  const viaAst = extractLiteralsFromJsAst(source, !looksLikeMarkupFragment);
  if (viaAst !== null) return { literals: viaAst, exact: true };
  if (hasScriptMarker) {
    return { literals: extractLiteralsFromHtml(source), exact: false };
  }
  return { literals: scanStringLiterals(source, 1, state), exact: false };
}

/**
 * Extract the string literals of a JS / TS / HTML source. Parse-accurate for
 * valid JavaScript and TypeScript (template chunks, comments, and regex
 * literals are handled by the real grammar); a tolerant scanner covers
 * fragments, truncated files, and inline HTML scripts.
 */
export function extractStringLiterals(source: string): string[] {
  return extractLiteralsDetailed(source).literals.map((lit) => lit.value);
}

/**
 * Re-escape a literal the way `extractStringLiterals` unescapes it, so a
 * literal written with `\\n`-style escapes in the raw source can still be
 * recognized as present. Order matters: backslashes first.
 */
function escapeForSourceSearch(literal: string): string {
  return literal
    .replace(/\\/g, "\\\\")
    .replace(/\n/g, "\\n")
    .replace(/\r/g, "\\r")
    .replace(/\t/g, "\\t")
    .replace(/'/g, "\\'")
    .replace(/"/g, '\\"')
    .replace(/`/g, "\\`");
}

/**
 * True when a literal already lives inside the XOR encrypt-strings table
 * (opaque payload / index calls) — do not re-flag.
 *
 * `raw` is the verbatim source slice the tolerant scanner read. A cooked value
 * (`\u0046LAG{…}` -> `FLAG{…}`) never appears verbatim, so suppression must
 * compare the raw spelling too, or cooking an escape would hide the secret.
 */
export function looksAlreadyEncrypted(source: string, literal: string, raw?: string): boolean {
  const presentInSource =
    source.includes(literal) ||
    source.includes(escapeForSourceSearch(literal)) ||
    (raw !== undefined && raw.length > 0 && source.includes(raw));
  if (source.includes("_blaS(") && source.includes("_blaT")) {
    // After encrypt, cleartext literal should be absent from source.
    if (
      !presentInSource &&
      !source.includes(JSON.stringify(literal)) &&
      !source.includes(`'${literal}'`) &&
      !source.includes(`"${literal}"`)
    ) {
      return true;
    }
  }
  // Combinatorial AST leaves chunks but not the full literal as one piece ≥8.
  if (literal.length >= 8 && !presentInSource) {
    return true;
  }
  return false;
}

/**
 * Runs inside a regular-expression pattern that are unmistakably a digest or
 * an encoded blob (`/^5e88…42d8$/`). Character classes spell out alphabets and
 * ranges, not values, so they are skipped; a pattern's metacharacters would
 * trip the entropy rule on any ordinary expression, so only hex / Base64 runs
 * count.
 */
export function regexPatternSecretRuns(pattern: string): string[] {
  const outsideClasses = pattern.replace(/\[(?:\\[\s\S]|[^\]\\])*\]/g, " ");
  return outsideClasses
    .split(/[^A-Za-z0-9+/]+/)
    .filter((run) => (isHexish(run) || isBase64ish(run)) && !isSequentialAlphabet(run));
}

/**
 * `true` for a value this lint reports at `error` severity — the ones a harden
 * report lists as `plaintextSurvivors` when they are still readable.
 */
export function isShippedSecretLiteral(value: string): boolean {
  const id = classifySensitiveLiteral(value);
  return id !== null && severityFor(id) === "error";
}

/**
 * Public key material is not a secret. An SPKI / PKCS#1 DER envelope in base64
 * always begins with the algorithm header, and each supported key type has one
 * fixed prefix, so this narrows exactly one shape instead of loosening the
 * statistical rules. A PEM block carrying a public key or certificate is the
 * same material in another wrapping; a private key block is still reported.
 */
const PUBLIC_KEY_BASE64_PREFIXES: readonly string[] = [
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA", // RSA SPKI
  "MCowBQYDK2VwAyEA", // Ed25519 SPKI
  "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE", // EC P-256 SPKI
  "MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE", // EC P-384 SPKI
];
const PUBLIC_KEY_PEM_BLOCK =
  /-----BEGIN (?:PUBLIC KEY|RSA PUBLIC KEY|EC PUBLIC KEY|CERTIFICATE)-----/;
const PRIVATE_KEY_PEM_BLOCK = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;
const BASE64_LITERAL = /^[A-Za-z0-9+/]+={0,2}$/;

export function classifySensitiveLiteral(
  literal: string,
): PlaintextSecretFindingId | null {
  if (literal.length < 8) return null;

  if (/^FLAG\{[\s\S]*\}$/.test(literal) || /FLAG\{[A-Za-z0-9_\-]{8,}\}/.test(literal)) {
    return "plaintext-flag-literal";
  }
  // A bundle literal can carry a certificate or public key alongside a private
  // key; the public block must never clear the private one.
  if (PRIVATE_KEY_PEM_BLOCK.test(literal)) {
    return "plaintext-pem-header";
  }
  if (PUBLIC_KEY_PEM_BLOCK.test(literal)) return null;
  if (
    BASE64_LITERAL.test(literal) &&
    PUBLIC_KEY_BASE64_PREFIXES.some((prefix) => literal.startsWith(prefix))
  ) {
    return null;
  }
  if (/-----BEGIN [A-Z0-9 ]+-----/.test(literal)) {
    return "plaintext-pem-header";
  }
  if (/https?:\/\/[^\s"'<>]+/i.test(literal)) {
    return "plaintext-url-endpoint";
  }
  // The statistical rules below fire on any long, varied string — which is
  // exactly what an encoding alphabet is.
  const alphabet = isSequentialAlphabet(literal);
  // The Base64 alphabet includes "/", so a lowercase path such as
  // "/proc/sys/kernel/osrelease" passes the charset test; its words give it away.
  if (
    !alphabet &&
    (isHexish(literal) || (isBase64ish(literal) && !looksLikeNaturalText(literal)))
  ) {
    return "plaintext-b64-or-hex";
  }
  if (
    !alphabet &&
    literal.length >= 16 &&
    shannonEntropy(literal) >= 4.0 &&
    looksLikeRandomToken(literal)
  ) {
    return "plaintext-high-entropy";
  }
  if (DERIVE_KEYNAME.test(literal) && !KEYNAME_ALLOWLIST.has(literal)) {
    return "plaintext-derive-keyname";
  }
  return null;
}

function severityFor(id: PlaintextSecretFindingId): PlaintextSecretSeverity {
  switch (id) {
    case "plaintext-url-endpoint":
    case "plaintext-scan-truncated":
    case "plaintext-walk-truncated":
    case "plaintext-input-oversized":
      return "warning";
    default:
      return "error";
  }
}

export function lintPlaintextSecretsSource(
  source: string,
  options: { readonly path?: string; readonly allowPlaintextString?: boolean } = {},
): PlaintextSecretReport {
  const path = options.path ?? "<memory>";
  const scanTruncated = source.length > MAX_SCAN_CHARS;
  const truncated = scanTruncated ? source.slice(0, MAX_SCAN_CHARS) : source;
  const findings: PlaintextSecretFinding[] = [];
  const seen = new Set<string>();
  // The 800k cap is a silent blind spot on a large bundle unless the report
  // names it; the contract is that a report says what it did not do.
  if (scanTruncated) {
    findings.push({
      id: "plaintext-scan-truncated",
      severity: severityFor("plaintext-scan-truncated"),
      summary: `Plaintext-secret scan truncated: only the first ${MAX_SCAN_CHARS} of ${source.length} characters were scanned; the tail was not inspected.`,
      evidence: `scanned 0..${MAX_SCAN_CHARS} of ${source.length} chars`,
      literal: "",
    });
  }

  const scanState = { nestingTruncated: false };
  const extraction = extractLiteralsDetailed(truncated, scanState);
  if (scanState.nestingTruncated) {
    findings.push({
      id: "plaintext-scan-truncated",
      severity: severityFor("plaintext-scan-truncated"),
      summary: `Plaintext-secret scan truncated: the tolerant scanner stopped at ${MAX_TEMPLATE_NESTING} nested template levels, so code below that depth was not inspected.`,
      evidence: `template nesting exceeded ${MAX_TEMPLATE_NESTING} levels`,
      literal: "",
    });
  }
  for (const { value: lit, raw, line, inRegex, exact } of extraction.literals) {
    // A parsed literal is verbatim cleartext in the file; the "no longer in the
    // source" suppression only makes sense for the tolerant scanner's guesses.
    // HTML mixes exact inline-script literals with raw attribute text, so the
    // per-literal flag wins over the document-level `exact` (which is false
    // for every HTML document).
    if (!extraction.exact && exact !== true && looksAlreadyEncrypted(truncated, lit, raw)) continue;
    const id = classifySensitiveLiteral(lit);
    if (!id) continue;
    const key = `${id}:${lit}`;
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push({
      id,
      severity: severityFor(id),
      summary:
        inRegex === true
          ? `Cleartext sensitive value inside a regular expression (${id}) — bla_harden rebuilds such a regex from a split string at maximum / bankrupt only; bla_encrypt_strings and the lower intensities leave it readable: build it with new RegExp(<string literal>) or move the value out of the shipped file`
          : `Cleartext sensitive literal (${id})`,
      // Evidence goes into shareable reports (packaging gates, SARIF, CI
      // logs): never the secret bytes. Class + length + sha prefix is
      // enough to act on; the verbatim value lives only in `literal`,
      // which is internal (harden's survivor-scan needle, clipped to 200
      // characters here and hashed rather than echoed there).
      evidence: `redacted:${id}:${lit.length}:${sha256Prefix(lit)}`,
      literal: lit.length > 200 ? `${lit.slice(0, 200)}…` : lit,
      literalChars: lit.length,
      ...(line !== undefined ? { line } : {}),
      ...(inRegex === true ? { inRegex: true as const } : {}),
    });
  }

  const secretFindings = findings.filter((f) => f.id !== "plaintext-scan-truncated");
  const errorFindings = secretFindings.filter((f) => f.severity === "error");
  const looksExposed = secretFindings.length > 0;
  const shouldRefuseBankrupt =
    errorFindings.length > 0 && options.allowPlaintextString !== true;

  const baseAdvice = shouldRefuseBankrupt
    ? "ERROR: Cleartext sensitive literals remain — run bla_encrypt_strings (XOR/combinatorial; never JS AES) or pass allow_plaintext_string (lab only)."
    : looksExposed
      ? "WARNING: Non-refusing sensitive literals (e.g. URLs) still in cleartext — prefer bla_encrypt_strings."
      : "No cleartext sensitive-literal findings (heuristic).";
  const oneLineAdvice = scanTruncated
    ? `${baseAdvice} NOTE: only the first ${MAX_SCAN_CHARS} of ${source.length} characters were scanned; the tail was not inspected.`
    : baseAdvice;

  return {
    schema: PLAINTEXT_SECRET_SCHEMA,
    path,
    sha256Prefix: sha256Prefix(truncated),
    findings,
    looksExposed,
    shouldRefuseBankrupt,
    oneLineAdvice,
  };
}

/**
 * A file past the read ceiling was never inspected. The gate cannot clear it,
 * so it says so rather than reading the whole file to scan an 800k window.
 */
function buildOversizedInputReport(file: string, bytes: number): PlaintextSecretReport {
  return {
    schema: PLAINTEXT_SECRET_SCHEMA,
    path: file,
    sha256Prefix: "",
    findings: [
      {
        id: "plaintext-input-oversized",
        severity: severityFor("plaintext-input-oversized"),
        summary:
          `Plaintext-secret lint did not inspect ${file}: it is ${bytes} bytes, past the ` +
          `${MAX_PLAINTEXT_INPUT_BYTES}-byte read ceiling, so no literal was examined.`,
        evidence: `${bytes} bytes > ${MAX_PLAINTEXT_INPUT_BYTES} bytes`,
        literal: "",
      },
    ],
    looksExposed: false,
    shouldRefuseBankrupt: false,
    truncated: true,
    oneLineAdvice:
      `WARNING: plaintext-secret lint did not inspect this file (${bytes} bytes is past the ` +
      `${MAX_PLAINTEXT_INPUT_BYTES}-byte read ceiling); scan it directly before treating the artifact as clean.`,
  };
}

export function lintPlaintextSecretsFile(
  filePath: string,
  options: { readonly allowPlaintextString?: boolean } = {},
): PlaintextSecretReport {
  const abs = resolve(filePath);
  const stats = statSync(abs, { throwIfNoEntry: false });
  if (stats === undefined) {
    throw new Error(`plaintext-secret target not found: ${abs}`);
  }
  if (!stats.isFile()) {
    throw new Error(`plaintext-secret target is not a regular file: ${abs}`);
  }
  if (stats.size > MAX_PLAINTEXT_INPUT_BYTES) {
    return buildOversizedInputReport(abs, stats.size);
  }
  const source = readFileSync(abs, "utf8");
  return lintPlaintextSecretsSource(source, {
    path: abs,
    allowPlaintextString: options.allowPlaintextString,
  });
}

function noteOnce(notes: string[], note: string): void {
  if (!notes.includes(note)) notes.push(note);
}

function walkTargets(
  root: string,
  depth: number,
  out: string[],
  scanAllFiles: boolean,
  notes: string[],
): void {
  if (depth > MAX_WALK_DEPTH) {
    noteOnce(notes, `walk stopped at the depth limit (${MAX_WALK_DEPTH}) under ${root}`);
    return;
  }
  if (out.length >= MAX_FILES) {
    noteOnce(notes, `walk stopped at the file limit (${MAX_FILES})`);
    return;
  }
  let entries;
  try {
    entries = readdirSync(root, { withFileTypes: true });
  } catch (error) {
    noteOnce(notes, `cannot list ${root}: ${(error as Error).message}`);
    return;
  }
  for (const ent of entries) {
    if (out.length >= MAX_FILES) {
      noteOnce(notes, `walk stopped at the file limit (${MAX_FILES})`);
      return;
    }
    if (ent.name.startsWith(".") && ent.name !== ".fixture") continue;
    const full = join(root, ent.name);
    if (ent.isDirectory()) {
      if (SKIP_DIR_NAMES.has(ent.name)) continue;
      walkTargets(full, depth + 1, out, scanAllFiles, notes);
    } else if (ent.isFile()) {
      if (
        /\.d\.ts$/i.test(ent.name) ||
        /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(ent.name)
      ) {
        continue;
      }
      if (TARGET_BASENAME.test(ent.name) || SCAN_EXT.test(ent.name)) {
        // Prefer entitlement-shaped basenames; a broad scan can opt in to every
        // JS/HTML/TS source so a secret in e.g. `src/config.js` is not missed.
        if (
          scanAllFiles ||
          TARGET_BASENAME.test(ent.name) ||
          /(?:^|\/)(?:panel|license|vault|auth|gate|entitlement)[^/]*$/i.test(ent.name)
        ) {
          out.push(full);
        }
      }
    }
  }
}

/**
 * The discovery layer can stop at its walk caps or fail to read a candidate.
 * The per-file lint reports its own character window, but an inventory that was
 * cut short must not look like a clean scan, so the cut-offs are surfaced as
 * their own report entry (same contract as `plaintext-scan-truncated`).
 */
function buildWalkHonestyReport(root: string, notes: readonly string[]): PlaintextSecretReport {
  return {
    schema: PLAINTEXT_SECRET_SCHEMA,
    path: root,
    sha256Prefix: "",
    findings: [
      {
        id: "plaintext-walk-truncated",
        severity: "warning",
        summary:
          `Plaintext-secret discovery did not inspect every candidate under ${root}; ` +
          "the inventory is incomplete, so an empty result is not a clean scan.",
        evidence: notes.join("; ").slice(0, 400),
        literal: "",
      },
    ],
    looksExposed: false,
    shouldRefuseBankrupt: false,
    oneLineAdvice:
      `WARNING: plaintext-secret discovery is incomplete (${notes.length} cut-off(s)); ` +
      "raise the walk limits or scan the remaining files directly before treating the artifact as clean.",
  };
}

export function discoverAndLintPlaintextSecrets(
  directory: string,
  options: {
    readonly allowPlaintextString?: boolean;
    /** Opt-in: scan every JS/HTML/TS source, not only entitlement-shaped filenames. */
    readonly scanAllFiles?: boolean;
  } = {},
): PlaintextSecretReport[] {
  const abs = resolve(directory);
  const reports: PlaintextSecretReport[] = [];
  if (!existsSync(abs)) return reports;
  const st = statSync(abs);
  if (st.isFile()) {
    return [lintPlaintextSecretsFile(abs, options)];
  }
  const files: string[] = [];
  const notes: string[] = [];
  walkTargets(abs, 0, files, options.scanAllFiles === true, notes);
  // Hardened output is decoys by design; lint what it was built from.
  for (const f of withoutKnownBlaOutputs(files)) {
    try {
      reports.push(lintPlaintextSecretsFile(f, options));
    } catch (error) {
      noteOnce(notes, `cannot read ${relative(abs, f) || f}: ${(error as Error).message}`);
    }
  }
  if (notes.length > 0) reports.push(buildWalkHonestyReport(abs, notes));
  return reports;
}

export function plaintextSecretRefuseMessage(
  report: PlaintextSecretReport,
  filePath: string,
): string {
  const ids = [...new Set(report.findings.map((f) => f.id))].join(", ");
  return (
    `Plaintext sensitive literals in ${basename(filePath)} (${ids}). ` +
    `Encrypt with bla_encrypt_strings (seed-derived XOR — never JS-side AES wrap-key) ` +
    `or pass allowPlaintextString / --allow-plaintext-string / allow_plaintext_string (lab only).`
  );
}

export function intensityEnforcesPlaintextSecretRefusal(
  intensity: ProtectionIntensity,
): boolean {
  return intensity === "bankrupt";
}
