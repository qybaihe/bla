/**
 * Opt-in browser self-seal ("self-defending") integrity binding (Wave 4b / Proposal 2).
 *
 * Browser bundles and Electron renderer scripts cannot host the Node self-seal or
 * sidecar-entanglement preambles (`node:fs` / `node:module` / `node:crypto` stop a
 * page from loading — see `src/engine/browser-bundle.ts`), so until now they
 * shipped with no tamper binding at all: a prettified or edited bundle ran
 * normally. This module emits a browser-safe twin that uses only web primitives
 * (`Function.prototype.toString`, `fetch`, `crypto.subtle`) and fails closed
 * through BLA's existing opaque-seed coupling rather than a single greppable
 * `throw` an agent can delete.
 *
 * Two modes:
 *  - `"sync-tostring"` (default, synchronous): two mutually-checking helpers hash
 *    `Function.prototype.toString` of themselves plus up to
 *    {@link MAX_SEALED_CUSTOMER_FUNCTIONS} top-level customer function
 *    declarations with an inline synchronous SHA-256 (FIPS 180-4). Reformatting
 *    or editing any sealed function flips the tamper flag; zero async ordering
 *    risk, works for classic scripts, IIFEs, CJS-in-browser and ESM alike.
 *  - `"async-module"` (opt-in, TLA-capable ESM only): top-level `await` fetches
 *    `import.meta.url` (same-origin, `force-cache`), canonicalises it exactly
 *    like `./self-seal.ts` (every occurrence of the embedded 64-hex literal →
 *    `"0"×64`) and compares `crypto.subtle.digest("SHA-256", …)` against the
 *    literal finalized at write time. Refused on classic scripts and CommonJS.
 *
 * Never bricks an unfinalized or unsupported build: while the placeholder is
 * still embedded (or `fetch` / `crypto.subtle` / `Function.prototype.toString`
 * is unavailable in the host) the measurement folds the same non-zero sentinel
 * `self-seal.ts` uses (`0x40000100`), leaving the opaque seed and masked strings
 * intact. A stripped binding (`0`) or a mismatch (low byte `0xa5`) flips the
 * seed's parity AND its low key byte, so opaque predicates take the decoy arm
 * and every masked string in the module decodes to garbage.
 *
 * Honesty: a client-side self-check raises the cost of casual tampering,
 * prettifying and instrumentation. It cannot provide white-box secrecy — code
 * running in an attacker's JS engine can always be patched with enough effort.
 * Keep real secrets and entitlement decisions on the server.
 *
 * Technique reference only (`selfDefending` concept, BSD-2-Clause); clean-room
 * implementation against ECMA-262, FIPS 180-4 and the Fetch / WebCrypto specs.
 * DEFENSIVE ONLY. Opt-in (default OFF).
 */

import { createHash } from "node:crypto";
import { parse, type ParserPlugin } from "@babel/parser";
import * as t from "@babel/types";
import type { SeededPrng } from "../../core/prng.js";
import {
  SELF_DIGEST_PLACEHOLDER,
  SELF_DIGEST_ZERO,
  replaceAllBytes,
} from "./self-seal.js";

export const BROWSER_SELF_SEAL_SCHEMA = "bla-browser-self-seal/v1" as const;

export type BrowserSelfSealMode = "sync-tostring" | "async-module";

export const BROWSER_SELF_SEAL_MODES: readonly BrowserSelfSealMode[] = Object.freeze([
  "sync-tostring",
  "async-module",
]);

export const DEFAULT_BROWSER_SELF_SEAL_MODE: BrowserSelfSealMode = "sync-tostring";

/** Cap on customer top-level functions folded into the `sync-tostring` digest. */
export const MAX_SEALED_CUSTOMER_FUNCTIONS = 8;

/**
 * Non-zero sentinel folded when the measurement soft-skips (unfinalized
 * placeholder or unavailable web primitive). Matches `self-seal.ts` so an
 * unmeasured seal leaves the opaque seed alone while a stripped binding (`0`)
 * still trips it.
 */
export const BROWSER_SEAL_SOFT_SKIP_WORD = 0x40000100;

/** Low byte OR-ed into the binding on mismatch; flips seed parity and key byte. */
export const BROWSER_SEAL_TAMPER_LOW_BYTE = 0xa5;

function buildPlaceholder(site: number): string {
  const head = `~browser-seal-${site}-pending-finalize`;
  return head + "~".repeat(64 - head.length);
}

/**
 * Build-time placeholders for the two `sync-tostring` sites (each exactly 64
 * chars, deliberately non-hex, containing `pending-finalize` so the atomic
 * writer's finalize hook fires). Never ship: {@link finalizeBrowserSelfSealDigest}
 * replaces every occurrence at write time. `async-module` reuses
 * {@link SELF_DIGEST_PLACEHOLDER} verbatim so `finalizeSelfSealSelfDigest` and
 * `bla verify`'s canonical self-digest check apply unchanged.
 */
export const BROWSER_SELF_SEAL_PLACEHOLDERS: readonly [string, string] = Object.freeze([
  buildPlaceholder(0),
  buildPlaceholder(1),
]);

export type BrowserSelfSealCarrier = "module" | "script" | "commonjs";

export interface BrowserSelfSealOptions {
  /** Defaults to {@link DEFAULT_BROWSER_SELF_SEAL_MODE} (`"sync-tostring"`). */
  readonly mode?: BrowserSelfSealMode;
  /**
   * Whether the artifact runs in a browser (from `classifyBrowserBundles`, or an
   * inline HTML `<script>`). Default true; pass false so a non-browser target
   * skips cleanly with an explicit reason instead of receiving a browser check.
   */
  readonly isBrowserTarget?: boolean;
  /** Effective JS carrier. Filled by `ast-shield.ts`; gates `"async-module"`. */
  readonly carrier?: BrowserSelfSealCarrier;
  /** Top-level customer function names to seal in `"sync-tostring"` mode. */
  readonly sealableFunctionNames?: readonly string[];
  /** Override the emitted binding name (tests). */
  readonly bindingName?: string;
  /** Names already taken in the program scope (collision avoidance). */
  readonly isNameTaken?: (name: string) => boolean;
}

export interface BrowserSelfSealSnippet {
  readonly schema: typeof BROWSER_SELF_SEAL_SCHEMA;
  readonly mode: BrowserSelfSealMode;
  /** True when `code` installs the binding; false when skipped. */
  readonly applied: boolean;
  /** Present when `applied` is false — names exactly why nothing was installed. */
  readonly skipReason?: string;
  /** Emitted statements (empty when skipped). */
  readonly code: string;
  /** Program-scope `var` holding the folded digest word (when applied). */
  readonly bindingName?: string;
  /** Customer top-level functions sealed (`"sync-tostring"` only). */
  readonly sealedFunctionNames: readonly string[];
  /** Colocated measurement helpers emitted (2 for `sync-tostring`, 1 for `async-module`). */
  readonly interleavedSites: number;
  /** True when the snippet embeds {@link SELF_DIGEST_PLACEHOLDER} (`async-module`). */
  readonly usesSelfDigestPlaceholder: boolean;
  /** True when the snippet embeds {@link BROWSER_SELF_SEAL_PLACEHOLDERS} (`sync-tostring`). */
  readonly usesBrowserPlaceholder: boolean;
}

export function isBrowserSelfSealMode(value: unknown): value is BrowserSelfSealMode {
  return value === "sync-tostring" || value === "async-module";
}

/**
 * Clean-room synchronous SHA-256 (FIPS 180-4) emitted as browser-safe ES5 source.
 * Input is a JS string; it is UTF-8 encoded with lone surrogates replaced by
 * U+FFFD so the digest matches Node's `createHash("sha256").update(str, "utf8")`.
 */
function emitSyncSha256Function(fnName: string): string {
  const k = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]
    .map((n) => `0x${n.toString(16)}`)
    .join(",");
  return [
    `function ${fnName}(s) {`,
    `  var K = [${k}];`,
    `  var b = [], i = 0, c, c2, cp, n, w = new Array(64), a, bb, cc, d, e, f, g, h, t1, t2, j;`,
    `  for (i = 0; i < s.length; i++) {`,
    `    c = s.charCodeAt(i);`,
    `    if (c < 0x80) b.push(c);`,
    `    else if (c < 0x800) { b.push(0xc0 | (c >> 6), 0x80 | (c & 63)); }`,
    `    else if (c >= 0xd800 && c <= 0xdbff && i + 1 < s.length && (c2 = s.charCodeAt(i + 1)) >= 0xdc00 && c2 <= 0xdfff) {`,
    `      i++; cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);`,
    `      b.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 63), 0x80 | ((cp >> 6) & 63), 0x80 | (cp & 63));`,
    `    } else if (c >= 0xd800 && c <= 0xdfff) { b.push(0xef, 0xbf, 0xbd); }`,
    `    else { b.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63)); }`,
    `  }`,
    `  n = b.length; b.push(0x80);`,
    `  while (b.length % 64 !== 56) b.push(0);`,
    `  var bits = n * 8;`,
    `  b.push(0, 0, 0, 0, (bits >>> 24) & 255, (bits >>> 16) & 255, (bits >>> 8) & 255, bits & 255);`,
    `  var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];`,
    `  var R = function(x, r) { return ((x >>> r) | (x << (32 - r))) >>> 0; };`,
    `  for (i = 0; i < b.length; i += 64) {`,
    `    for (j = 0; j < 16; j++) w[j] = ((b[i + j * 4] << 24) | (b[i + j * 4 + 1] << 16) | (b[i + j * 4 + 2] << 8) | b[i + j * 4 + 3]) >>> 0;`,
    `    for (j = 16; j < 64; j++) {`,
    `      var s0 = R(w[j - 15], 7) ^ R(w[j - 15], 18) ^ (w[j - 15] >>> 3);`,
    `      var s1 = R(w[j - 2], 17) ^ R(w[j - 2], 19) ^ (w[j - 2] >>> 10);`,
    `      w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;`,
    `    }`,
    `    a = H[0]; bb = H[1]; cc = H[2]; d = H[3]; e = H[4]; f = H[5]; g = H[6]; h = H[7];`,
    `    for (j = 0; j < 64; j++) {`,
    `      t1 = (h + (R(e, 6) ^ R(e, 11) ^ R(e, 25)) + ((e & f) ^ (~e & g)) + K[j] + w[j]) >>> 0;`,
    `      t2 = ((R(a, 2) ^ R(a, 13) ^ R(a, 22)) + ((a & bb) ^ (a & cc) ^ (bb & cc))) >>> 0;`,
    `      h = g; g = f; f = e; e = (d + t1) >>> 0; d = cc; cc = bb; bb = a; a = (t1 + t2) >>> 0;`,
    `    }`,
    `    H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + bb) >>> 0; H[2] = (H[2] + cc) >>> 0; H[3] = (H[3] + d) >>> 0;`,
    `    H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;`,
    `  }`,
    `  var out = "";`,
    `  for (i = 0; i < 8; i++) { for (j = 3; j >= 0; j--) { var by = (H[i] >>> (j * 8)) & 255; out += (by < 16 ? "0" : "") + by.toString(16); } }`,
    `  return out;`,
    `}`,
  ].join("\n");
}

/** Offline twin of the emitted `sync-tostring` measurement. */
export function computeSyncToStringDigest(salt: string, functionSources: readonly string[]): string {
  const payload = `${salt}\u0000${functionSources.join("\u0000")}`;
  return createHash("sha256").update(payload, "utf8").digest("hex");
}

function uniqueIdentifier(
  prng: SeededPrng,
  hint: string,
  taken: (name: string) => boolean,
  extraTaken: Set<string>,
): string {
  for (let attempt = 0; attempt < 64; attempt++) {
    const candidate = prng.identifier({ style: "camel", hint, entropy: 4 });
    if (
      candidate !== "eval" &&
      candidate !== "arguments" &&
      t.isValidIdentifier(candidate) &&
      !taken(candidate) &&
      !extraTaken.has(candidate)
    ) {
      extraTaken.add(candidate);
      return candidate;
    }
  }
  throw new Error(`browser-self-seal could not allocate a collision-free identifier for ${hint}`);
}

function emitSyncSite(
  site: 0 | 1,
  helperName: string,
  shaName: string,
  exp0Name: string,
  exp1Name: string,
  tamperFlagName: string,
  salt: string,
  sealedList: readonly string[],
): string[] {
  const myExp = site === 0 ? exp0Name : exp1Name;
  const peerExp = site === 0 ? exp1Name : exp0Name;
  // Only the exact build-time placeholder pair soft-skips. Any other non-hex
  // literal is tampering (matching the Node self-seal invariant).
  const guardHead = `~browser-seal-${site}-`;
  const peerHead = `~browser-seal-${site === 0 ? 1 : 0}-`;
  const placeholderExpr = (head: string): string =>
    `${JSON.stringify(head)} + "pending-finalize" + "~".repeat(32)`;
  return [
    `function ${helperName}() {`,
    `  try {`,
    `    if (${myExp} === ${placeholderExpr(guardHead)} && ${peerExp} === ${placeholderExpr(peerHead)}) return ${BROWSER_SEAL_SOFT_SKIP_WORD};`,
    `    if (!/^[0-9a-f]{64}$/.test(${myExp}) || !/^[0-9a-f]{64}$/.test(${peerExp})) { ${tamperFlagName} = true; return ${BROWSER_SEAL_SOFT_SKIP_WORD}; }`,
    `    var _f = [${sealedList.join(", ")}];`,
    `    var _ts = Function.prototype.toString;`,
    `    if (typeof _ts !== "function") return ${BROWSER_SEAL_SOFT_SKIP_WORD};`,
    `    var _s = ${JSON.stringify(salt)};`,
    `    for (var _i = 0; _i < _f.length; _i++) {`,
    `      if (typeof _f[_i] !== "function") return ${BROWSER_SEAL_SOFT_SKIP_WORD};`,
    `      _s += "\\u0000" + _ts.call(_f[_i]);`,
    `    }`,
    `    var _h = ${shaName}(_s);`,
    `    if (_h !== ${myExp}) { ${tamperFlagName} = true; return ${BROWSER_SEAL_SOFT_SKIP_WORD}; }`,
    `    var _w = (parseInt(_h.slice(0, 8), 16) & 0xffffff00) >>> 0;`,
    `    return _w === 0 ? ${BROWSER_SEAL_SOFT_SKIP_WORD} : _w;`,
    `  } catch (_e) { return ${BROWSER_SEAL_SOFT_SKIP_WORD}; }`,
    `}`,
  ];
}

function emitAsyncModuleSite(bindingName: string, bootName: string): string[] {
  return [
    `var ${bindingName} = await (async function ${bootName}() {`,
    `  var selfExpected = ${JSON.stringify(SELF_DIGEST_PLACEHOLDER)};`,
    `  var _ph = "~self-digest-" + "pending-finalize" + "~".repeat(35);`,
    `  try {`,
    `    if (selfExpected === _ph) return ${BROWSER_SEAL_SOFT_SKIP_WORD};`,
    `    if (!/^[0-9a-f]{64}$/.test(selfExpected)) return ${BROWSER_SEAL_TAMPER_LOW_BYTE};`,
    `    if (typeof fetch !== "function" || typeof crypto === "undefined" || !crypto || !crypto.subtle || typeof crypto.subtle.digest !== "function") return ${BROWSER_SEAL_SOFT_SKIP_WORD};`,
    `    var _r = await fetch(import.meta.url, { cache: "force-cache", credentials: "same-origin" });`,
    `    if (!_r || !_r.ok) return ${BROWSER_SEAL_SOFT_SKIP_WORD};`,
    `    var _b = new Uint8Array(await _r.arrayBuffer());`,
    `    var _n = new Uint8Array(64);`,
    `    for (var _i = 0; _i < 64; _i++) _n[_i] = selfExpected.charCodeAt(_i);`,
    `    for (var _p = 0; _p + 64 <= _b.length; _p++) {`,
    `      var _ok = true;`,
    `      for (var _j = 0; _j < 64; _j++) { if (_b[_p + _j] !== _n[_j]) { _ok = false; break; } }`,
    `      if (_ok) { for (var _k = 0; _k < 64; _k++) _b[_p + _k] = 0x30; _p += 63; }`,
    `    }`,
    `    var _d = new Uint8Array(await crypto.subtle.digest("SHA-256", _b));`,
    `    var _h = "";`,
    `    for (var _x = 0; _x < _d.length; _x++) _h += (_d[_x] < 16 ? "0" : "") + _d[_x].toString(16);`,
    `    var _w = (parseInt(_h.slice(0, 8), 16) & 0xffffff00) >>> 0;`,
    `    if (_h === selfExpected) return _w === 0 ? ${BROWSER_SEAL_SOFT_SKIP_WORD} : _w;`,
    `    return (_w | ${BROWSER_SEAL_TAMPER_LOW_BYTE}) >>> 0;`,
    `  } catch (_e) { return ${BROWSER_SEAL_SOFT_SKIP_WORD}; }`,
    `})();`,
  ];
}

/**
 * Build the browser-safe self-seal statements, or a clean skip with the exact
 * reason when the binding cannot be installed for this target.
 */
export function generateBrowserSelfSealSnippet(
  prng: SeededPrng,
  options: BrowserSelfSealOptions = {},
): BrowserSelfSealSnippet {
  const mode: BrowserSelfSealMode = options.mode ?? DEFAULT_BROWSER_SELF_SEAL_MODE;
  if (!isBrowserSelfSealMode(mode)) {
    throw new Error(`browser-self-seal mode must be one of ${BROWSER_SELF_SEAL_MODES.join(", ")}`);
  }
  const skipped = (skipReason: string): BrowserSelfSealSnippet => ({
    schema: BROWSER_SELF_SEAL_SCHEMA,
    mode,
    applied: false,
    skipReason,
    code: "",
    sealedFunctionNames: [],
    interleavedSites: 0,
    usesSelfDigestPlaceholder: false,
    usesBrowserPlaceholder: false,
  });
  if (options.isBrowserTarget === false) {
    return skipped(
      "not a browser bundle: browserSelfSeal binds browser JS/HTML only (use selfSeal for Node targets)",
    );
  }
  if (mode === "async-module" && options.carrier !== "module") {
    return skipped(
      `async-module mode requires an ES module with top-level await; carrier is '${options.carrier ?? "script"}' (use sync-tostring)`,
    );
  }
  const extraTaken = new Set<string>(options.sealableFunctionNames ?? []);
  const taken = options.isNameTaken ?? (() => false);
  const bindingName =
    options.bindingName ?? uniqueIdentifier(prng, "integrityDigest", taken, extraTaken);
  if (!t.isValidIdentifier(bindingName) || bindingName === "eval" || bindingName === "arguments") {
    throw new Error("browser-self-seal bindingName must be a valid JavaScript identifier");
  }

  if (mode === "async-module") {
    const bootName = uniqueIdentifier(prng, "measureModuleBytes", taken, extraTaken);
    return {
      schema: BROWSER_SELF_SEAL_SCHEMA,
      mode,
      applied: true,
      code: emitAsyncModuleSite(bindingName, bootName).join("\n"),
      bindingName,
      sealedFunctionNames: [],
      interleavedSites: 1,
      usesSelfDigestPlaceholder: true,
      usesBrowserPlaceholder: false,
    };
  }

  const seen = new Set<string>();
  const customerFns: string[] = [];
  for (const raw of options.sealableFunctionNames ?? []) {
    if (customerFns.length >= MAX_SEALED_CUSTOMER_FUNCTIONS) break;
    if (typeof raw !== "string" || !t.isValidIdentifier(raw)) continue;
    if (seen.has(raw) || raw === bindingName) continue;
    seen.add(raw);
    customerFns.push(raw);
  }
  const shaName = uniqueIdentifier(prng, "digestHex", taken, extraTaken);
  const h0 = uniqueIdentifier(prng, "measureIntegrity", taken, extraTaken);
  const h1 = uniqueIdentifier(prng, "measureIntegrityPeer", taken, extraTaken);
  const exp0 = uniqueIdentifier(prng, "expectedSeal", taken, extraTaken);
  const exp1 = uniqueIdentifier(prng, "expectedSealPeer", taken, extraTaken);
  const tamper = uniqueIdentifier(prng, "integrityTampered", taken, extraTaken);
  const salt0 = `s0:${prng.hex(6)}`;
  const salt1 = `s1:${prng.hex(6)}`;
  const lines: string[] = [
    `var ${exp0} = ${JSON.stringify(BROWSER_SELF_SEAL_PLACEHOLDERS[0])};`,
    `var ${exp1} = ${JSON.stringify(BROWSER_SELF_SEAL_PLACEHOLDERS[1])};`,
    `var ${tamper} = false;`,
    emitSyncSha256Function(shaName),
    ...emitSyncSite(0, h0, shaName, exp0, exp1, tamper, salt0, [h0, h1, ...customerFns]),
    ...emitSyncSite(1, h1, shaName, exp0, exp1, tamper, salt1, [h1, h0, ...customerFns.slice().reverse()]),
    // Single `var` declaration: adds no completion value to a classic script.
    `var ${bindingName} = (function(_v) { return (_v & 0xffffff00) === 0 ? ((_v | ${BROWSER_SEAL_SOFT_SKIP_WORD}) >>> 0) : (_v >>> 0); })(((${h0}() ^ ${h1}()) ^ (${tamper} ? ${BROWSER_SEAL_TAMPER_LOW_BYTE} : 0)) >>> 0);`,
  ];
  return {
    schema: BROWSER_SELF_SEAL_SCHEMA,
    mode,
    applied: true,
    code: lines.join("\n"),
    bindingName,
    sealedFunctionNames: customerFns,
    interleavedSites: 2,
    usesSelfDigestPlaceholder: false,
    usesBrowserPlaceholder: true,
  };
}

const PARSER_PLUGIN_FALLBACKS: readonly ParserPlugin[][] = [
  ["decorators-legacy", "typescript"],
  ["decorators-legacy", "typescript", "jsx"],
  ["decorators-legacy", "jsx"],
  ["decorators-legacy"],
];

function parseEmittedProgram(code: string): t.Program | null {
  for (const sourceType of ["unambiguous", "module"] as const) {
    for (const plugins of PARSER_PLUGIN_FALLBACKS) {
      try {
        return parse(code, {
          sourceType,
          plugins,
          errorRecovery: false,
          allowReturnOutsideFunction: true,
        }).program;
      } catch {
        /* try the next plugin / carrier combination */
      }
    }
  }
  return null;
}

function topLevelFunctionDeclarations(program: t.Program): t.FunctionDeclaration[] {
  const out: t.FunctionDeclaration[] = [];
  for (const stmt of program.body) {
    if (t.isFunctionDeclaration(stmt)) {
      out.push(stmt);
    } else if (
      (t.isExportNamedDeclaration(stmt) || t.isExportDefaultDeclaration(stmt)) &&
      stmt.declaration &&
      t.isFunctionDeclaration(stmt.declaration)
    ) {
      out.push(stmt.declaration);
    }
  }
  return out;
}

interface SyncSitePlan {
  readonly salt: string;
  readonly sealedNames: readonly string[];
}

function readSyncSitePlan(helper: t.FunctionDeclaration): SyncSitePlan | null {
  let salt: string | undefined;
  let sealedNames: string[] | undefined;
  for (const stmt of helper.body.body) {
    if (!t.isTryStatement(stmt)) continue;
    for (const inner of stmt.block.body) {
      if (!t.isVariableDeclaration(inner)) continue;
      for (const decl of inner.declarations) {
        if (salt === undefined && t.isStringLiteral(decl.init) && /^s[01]:[0-9a-f]+$/i.test(decl.init.value)) {
          salt = decl.init.value;
        }
        if (
          sealedNames === undefined &&
          t.isArrayExpression(decl.init) &&
          decl.init.elements.length >= 2 &&
          decl.init.elements.every((el) => t.isIdentifier(el))
        ) {
          sealedNames = (decl.init.elements as t.Identifier[]).map((el) => el.name);
        }
      }
    }
  }
  return salt !== undefined && sealedNames !== undefined ? { salt, sealedNames } : null;
}

/**
 * Locate the two `sync-tostring` sites in emitted code and compute each site's
 * expected SHA-256 from the exact source slices `Function.prototype.toString`
 * will return at runtime. Returns null when the code carries no `sync-tostring`
 * sites or cannot be parsed (caller then leaves the placeholder → soft-skip).
 */
function measureSyncSites(code: string): { digests: [string, string]; sealedCounts: [number, number] } | null {
  const program = parseEmittedProgram(code);
  if (program === null) return null;
  const fns = topLevelFunctionDeclarations(program);
  const byName = new Map<string, t.FunctionDeclaration>();
  for (const fn of fns) {
    if (fn.id) byName.set(fn.id.name, fn); // sloppy duplicates: the last declaration wins
  }
  const helpers: [t.FunctionDeclaration | undefined, t.FunctionDeclaration | undefined] = [
    undefined,
    undefined,
  ];
  for (const fn of fns) {
    if (fn.start === null || fn.end === null) continue;
    const slice = code.slice(fn.start, fn.end);
    // Each site helper carries its own salt (`s0:` / `s1:`), while both sites
    // mention both placeholder prefixes in their unfinalized-pair guard.
    if (slice.includes('"s0:') && slice.includes('"~browser-seal-0-')) helpers[0] ??= fn;
    if (slice.includes('"s1:') && slice.includes('"~browser-seal-1-')) helpers[1] ??= fn;
  }
  const [helper0, helper1] = helpers;
  if (!helper0 || !helper1) return null;
  const digests: string[] = [];
  const counts: number[] = [];
  for (const helper of [helper0, helper1]) {
    const plan = readSyncSitePlan(helper);
    if (plan === null) return null;
    const slices: string[] = [];
    for (const name of plan.sealedNames) {
      const target = byName.get(name);
      if (!target || target.start === null || target.end === null) return null;
      slices.push(code.slice(target.start, target.end));
    }
    digests.push(computeSyncToStringDigest(plan.salt, slices));
    counts.push(plan.sealedNames.length);
  }
  return { digests: [digests[0]!, digests[1]!], sealedCounts: [counts[0]!, counts[1]!] };
}

export interface BrowserSelfSealFinalizeResult<T extends string | Buffer> {
  readonly content: T;
  readonly applied: boolean;
  readonly occurrences: number;
  readonly digests: readonly string[];
}

function countOccurrences(buf: Buffer, needle: Buffer): number {
  let count = 0;
  for (let at = buf.indexOf(needle); at !== -1; at = buf.indexOf(needle, at + needle.length)) {
    count += 1;
  }
  return count;
}

/**
 * Find the two `sync-tostring` site literals (`var <exp0> = "<hex>"; var <exp1>
 * = "<hex>"; var <tamper> = false;`) and confirm each name is the one its own
 * site helper guards against, so unrelated adjacent 64-hex constants in customer
 * code are never mistaken for a seal.
 */
function findEmbeddedSyncLiterals(code: string): [string, string] | null {
  if (!code.includes('"~browser-seal-0-"') || !code.includes('"~browser-seal-1-"')) return null;
  const pair = /var\s+([A-Za-z_$][\w$]*)\s*=\s*["']([0-9a-f]{64})["'];\s*var\s+([A-Za-z_$][\w$]*)\s*=\s*["']([0-9a-f]{64})["'];\s*var\s+[A-Za-z_$][\w$]*\s*=\s*false;/g;
  for (const match of code.matchAll(pair)) {
    const [, name0, hex0, name1, hex1] = match;
    if (
      name0 !== undefined &&
      name1 !== undefined &&
      code.includes(`${name0} === "~browser-seal-0-"`) &&
      code.includes(`${name1} === "~browser-seal-1-"`)
    ) {
      return [hex0!, hex1!];
    }
  }
  return null;
}

/**
 * Finalize `sync-tostring` browser self-seal placeholders against the **final**
 * emitted bytes. Mirrors {@link finalizeSelfSealSelfDigest}: idempotent no-op
 * when no `sync-tostring` placeholder is present, and leaves the placeholders in
 * place (soft-skip, never a brick) if the emitted program cannot be measured.
 * `async-module` artifacts carry {@link SELF_DIGEST_PLACEHOLDER} and are
 * finalized by `finalizeSelfSealSelfDigest` instead.
 */
export function finalizeBrowserSelfSealDigest<T extends string | Buffer>(
  content: T,
): BrowserSelfSealFinalizeResult<T> {
  const isString = typeof content === "string";
  let buf: Buffer = isString ? Buffer.from(content as string, "utf8") : Buffer.from(content as Buffer);
  const needles = BROWSER_SELF_SEAL_PLACEHOLDERS.map((p) => Buffer.from(p, "latin1"));
  let occurrences = countOccurrences(buf, needles[0]!) + countOccurrences(buf, needles[1]!);
  if (occurrences === 0) {
    // Re-finalize an already-finalized sync-tostring buffer after a post-pass:
    // swap the embedded 64-hex site literals back to their placeholders first.
    const text = buf.toString("utf8");
    const pair = findEmbeddedSyncLiterals(text);
    if (pair === null) {
      return { content, applied: false, occurrences: 0, digests: [] };
    }
    for (let site = 0; site < 2; site++) {
      buf = replaceAllBytes(buf, Buffer.from(pair[site]!, "latin1"), needles[site]!);
    }
    occurrences = countOccurrences(buf, needles[0]!) + countOccurrences(buf, needles[1]!);
    if (occurrences === 0) return { content, applied: false, occurrences: 0, digests: [] };
  }
  const pendingText = buf.toString("utf8");
  const measured = measureSyncSites(pendingText);
  if (measured === null) {
    return { content, applied: false, occurrences, digests: [] };
  }
  for (let site = 0; site < 2; site++) {
    buf = replaceAllBytes(buf, needles[site]!, Buffer.from(measured.digests[site]!, "latin1"));
  }
  const out = (isString ? buf.toString("utf8") : buf) as T;
  return { content: out, applied: true, occurrences, digests: measured.digests };
}

/**
 * Offline check: do the two embedded `sync-tostring` site literals still match
 * the exact function sources on disk? Used by `bla verify` so defenseScore only
 * credits a browser self-seal whose finalized digest actually verifies.
 */
export function verifyBrowserSelfSealSyncDigest(
  bytes: Buffer | string,
): { readonly verified: boolean; readonly digests: readonly string[] } {
  const code = typeof bytes === "string" ? bytes : bytes.toString("utf8");
  const embedded = findEmbeddedSyncLiterals(code);
  if (embedded === null) return { verified: false, digests: [] };
  const measured = measureSyncSites(code);
  if (measured === null) return { verified: false, digests: [] };
  return {
    verified: measured.digests[0] === embedded[0] && measured.digests[1] === embedded[1],
    digests: measured.digests,
  };
}

/**
 * HTML twin of {@link verifyBrowserSelfSealSyncDigest}: checks every inline
 * `<script>` body that carries a `sync-tostring` seal. Verified when at least
 * one inline script is sealed and every sealed script's digest matches.
 */
export function verifyBrowserSelfSealInHtml(
  html: string,
): { readonly verified: boolean; readonly sealedScripts: number } {
  let sealedScripts = 0;
  let allVerified = true;
  for (const match of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)) {
    const body = match[1] ?? "";
    if (!body.includes('"~browser-seal-0-"')) continue;
    sealedScripts += 1;
    if (!verifyBrowserSelfSealSyncDigest(body).verified) allVerified = false;
  }
  return { verified: sealedScripts > 0 && allVerified, sealedScripts };
}

/** Re-export the canonical zero literal for callers building browser tooling. */
export { SELF_DIGEST_ZERO };
