/**
 * ASAR (Electron) sidecar entanglement: the in-archive `.bla/sidecar.v1.json`
 * Pickle note, its host-side verifier, and the optional in-archive main-JS
 * preamble that re-measures members through Electron's patched `readFileSync`.
 *
 * Extracted from `sidecar-entangle.ts`. The names are re-exported there, so
 * importers keep resolving the same public surface.
 */
import { posix } from "node:path";
import { unpackAsarBuffer } from "../../formats/asar.js";
import {
  parseNodeRuntimeJavaScript,
  readNodePackageType,
} from "../../javascript/node-runtime-carrier.js";
import {
  MAX_SIDECAR_RUNTIME_READ_BYTES,
  SIDECAR_ENTANGLE_SCHEMA,
  assertJsBindingName,
  collectSidecarVerifyParts,
  computeSidecarBindingDigest,
  planSidecarEntanglement,
  prependJsPreamble,
  withBoundFileBytes,
  type SidecarBindingDigest,
  type SidecarBindingPart,
  type SidecarEntanglePlan,
  type SidecarEntanglePlanOptions,
  type SidecarJsCarrier,
} from "../sidecar-entangle.js";

/** In-archive companion note path inside an Electron `.asar` (Pickle member). */
export const ASAR_SIDECAR_ARCHIVE_NOTE_PATH = ".bla/sidecar.v1.json" as const;
export const ASAR_SIDECAR_ARCHIVE_NOTE_KIND = "asar-archive-note" as const;

export interface AsarSidecarArchiveNote {
  readonly schema: typeof SIDECAR_ENTANGLE_SCHEMA;
  readonly kind: typeof ASAR_SIDECAR_ARCHIVE_NOTE_KIND;
  readonly digest: string;
  readonly seedTag: string;
  readonly entryPath: string;
  readonly sidecarPaths: readonly string[];
  readonly softFold: boolean;
  readonly mode: "sidecars";
}

export interface SidecarAsarInjectOptions {
  readonly entryPath: string;
  readonly sidecarPaths: readonly string[];
  readonly seedTag?: string;
  /** Offline expected digest (from computeSidecarBindingDigest). */
  readonly expectedHex: string;
  readonly softFold?: boolean;
}

export interface SidecarAsarInjectResult {
  readonly schema: typeof SIDECAR_ENTANGLE_SCHEMA;
  readonly kind: typeof ASAR_SIDECAR_ARCHIVE_NOTE_KIND;
  /** UTF-8 JSON archive note (written as `.bla/sidecar.v1.json` member). */
  readonly noteJson: string;
  readonly note: AsarSidecarArchiveNote;
  readonly expectedHex: string;
  readonly expectedU32: number;
  readonly softFold: boolean;
  readonly sidecarCount: number;
  /** Canonical in-archive member path for the note. */
  readonly archiveNotePath: typeof ASAR_SIDECAR_ARCHIVE_NOTE_PATH;
}

/**
 * Build an ASAR archive-note that embeds the protect-time sidecar binding
 * digest + path labels. The note is planted as the Pickle member
 * `.bla/sidecar.v1.json` (not a sibling on disk). Strip/alter detection is via
 * host-side `verifyAsarSidecarArchiveNote` and optional in-archive main JS preamble.
 *
 * Typical sidecars are in-archive decoys such as `enclave/hardware-tee-bridge.js`.
 *
 * DEFENSIVE ONLY. Opt-in. No crack / RE advice.
 */
export function generateSidecarAsarArchiveNote(
  options: SidecarAsarInjectOptions,
): SidecarAsarInjectResult {
  const sidecars = (options.sidecarPaths ?? []).filter((p) => p.length > 0);
  const seedTag = options.seedTag ?? "bla-sidecar-v1";
  const softFold = options.softFold === true;
  const expectedHex = options.expectedHex.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expectedHex)) {
    throw new Error("expectedHex must be a 64-char lowercase hex SHA-256 digest");
  }
  const expectedU32 = parseInt(expectedHex.slice(0, 8), 16) >>> 0;
  const note: AsarSidecarArchiveNote = {
    schema: SIDECAR_ENTANGLE_SCHEMA,
    kind: ASAR_SIDECAR_ARCHIVE_NOTE_KIND,
    digest: expectedHex,
    seedTag,
    entryPath: options.entryPath,
    sidecarPaths: sidecars,
    softFold,
    mode: "sidecars",
  };
  const noteJson = `${JSON.stringify(note, null, 2)}\n`;
  return {
    schema: SIDECAR_ENTANGLE_SCHEMA,
    kind: ASAR_SIDECAR_ARCHIVE_NOTE_KIND,
    noteJson,
    note,
    expectedHex,
    expectedU32,
    softFold,
    sidecarCount: sidecars.length,
    archiveNotePath: ASAR_SIDECAR_ARCHIVE_NOTE_PATH,
  };
}

export interface SidecarAsarBindResult {
  readonly plan: SidecarEntanglePlan;
  readonly digest: SidecarBindingDigest;
  readonly inject: SidecarAsarInjectResult;
  /** Archive-note JSON bytes to plant as `.bla/sidecar.v1.json` (entry asar rebuilt). */
  readonly noteBytes: Buffer;
}

/**
 * Plan + bind for an Electron ASAR entry: compute the offline digest from
 * in-memory in-archive sidecar member bytes and return a `bound` plan plus
 * archive-note bytes. Uses sidecars-mode digest; the asar is repacked with the
 * note member (real app modules otherwise untouched by this helper).
 */
export function bindAsarSidecarEntanglement(
  options: SidecarEntanglePlanOptions & {
    readonly entryBytes: Uint8Array;
    readonly sidecarBytes: readonly Uint8Array[];
  },
): SidecarAsarBindResult {
  const plan = planSidecarEntanglement(withBoundFileBytes(options));
  if (options.sidecarBytes.length !== plan.sidecarPaths.length) {
    throw new Error("sidecarBytes length must match sidecarPaths length");
  }
  const digest = computeSidecarBindingDigest(
    { pathLabel: options.entryPath, bytes: options.entryBytes },
    plan.sidecarPaths.map((pathLabel, i) => ({
      pathLabel,
      bytes: options.sidecarBytes[i]!,
    })),
    plan.seedTag,
    "sidecars",
  );
  const inject = generateSidecarAsarArchiveNote({
    entryPath: options.entryPath,
    sidecarPaths: plan.sidecarPaths,
    seedTag: plan.seedTag,
    expectedHex: digest.hex,
    softFold: plan.softFold,
  });
  const boundPlan: SidecarEntanglePlan = {
    ...plan,
    entryHookKind: "asar-archive-note",
    status: "bound",
    note: "Bound — ASAR archive note `.bla/sidecar.v1.json` ready; plant as Pickle member with decoy sidecars; optionally prepend generateSidecarAsarMainJsPreamble to the main JS member. Strip/alter fails closed.",
  };
  return {
    plan: boundPlan,
    digest,
    inject,
    noteBytes: Buffer.from(inject.noteJson, "utf8"),
  };
}

/**
 * Convenience: given final in-archive sidecar member bytes + ASAR entry label,
 * produce the archive note. Returns null when there are no sidecars to bind.
 * Does NOT rewrite other members — caller plants `noteBytes` and repacks.
 */
export function entangleAsarEntryWithSidecars(options: {
  readonly entryPath: string;
  readonly entryBytes: Uint8Array;
  readonly sidecars: readonly SidecarBindingPart[];
  readonly seedTag?: string;
  readonly softFold?: boolean;
}): SidecarAsarBindResult | null {
  if (options.sidecars.length === 0) return null;
  return bindAsarSidecarEntanglement({
    entryPath: options.entryPath,
    sidecarPaths: options.sidecars.map((s) => s.pathLabel),
    seedTag: options.seedTag,
    softFold: options.softFold,
    entryBytes: options.entryBytes,
    sidecarBytes: options.sidecars.map((s) => s.bytes),
    fileBytes: Object.fromEntries(
      options.sidecars.map((s) => [s.pathLabel, Buffer.from(s.bytes)]),
    ),
  });
}

export interface AsarSidecarVerifyOptions {
  /** Archive note JSON bytes (or parsed UTF-8 string), or full ASAR buffer to unpack. */
  readonly noteBytes?: Uint8Array | string;
  /** Full ASAR bytes — when set, note is read from `.bla/sidecar.v1.json` member. */
  readonly asarBytes?: Uint8Array;
  /**
   * In-memory archive members keyed by relative path (overrides asar unpack /
   * disk). Used for unit tests and protect-time checks.
   */
  readonly memberBytes?: Readonly<Record<string, Uint8Array>>;
}

export interface AsarSidecarVerifyResult {
  readonly ok: boolean;
  readonly reason?: string;
  readonly note?: AsarSidecarArchiveNote;
  readonly expectedHex?: string;
  readonly measuredHex?: string;
  readonly measuredU32?: number;
  readonly softFold?: boolean;
}

function parseAsarSidecarArchiveNote(
  raw: string,
): { ok: true; note: AsarSidecarArchiveNote } | { ok: false; reason: string } {
  try {
    const parsed = JSON.parse(raw) as AsarSidecarArchiveNote;
    if (
      parsed.schema !== SIDECAR_ENTANGLE_SCHEMA ||
      parsed.kind !== ASAR_SIDECAR_ARCHIVE_NOTE_KIND ||
      typeof parsed.digest !== "string" ||
      !/^[0-9a-f]{64}$/i.test(parsed.digest)
    ) {
      return { ok: false, reason: "asar archive note malformed" };
    }
    return {
      ok: true,
      note: {
        schema: SIDECAR_ENTANGLE_SCHEMA,
        kind: ASAR_SIDECAR_ARCHIVE_NOTE_KIND,
        digest: parsed.digest.toLowerCase(),
        seedTag: typeof parsed.seedTag === "string" ? parsed.seedTag : "bla-sidecar-v1",
        entryPath: typeof parsed.entryPath === "string" ? parsed.entryPath : "",
        sidecarPaths: Array.isArray(parsed.sidecarPaths)
          ? parsed.sidecarPaths.filter((p): p is string => typeof p === "string" && p.length > 0)
          : [],
        softFold: parsed.softFold === true,
        mode: "sidecars",
      },
    };
  } catch {
    return { ok: false, reason: "asar archive note is not valid JSON" };
  }
}

/**
 * Host-side strip⇒fail check for ASAR archive notes: parse
 * `.bla/sidecar.v1.json`, re-hash listed in-archive member bytes with the same
 * layout as `computeSidecarBindingDigest` (sidecars mode), and compare to the
 * embedded digest. Missing note / missing member / altered member ⇒ ok:false.
 *
 * DEFENSIVE ONLY — for tests, loaders, and harden post-pass verification.
 */
export function verifyAsarSidecarArchiveNote(
  options: AsarSidecarVerifyOptions,
): AsarSidecarVerifyResult {
  let noteRaw: string | undefined;
  // A Map keeps member names such as `__proto__` as ordinary keys instead of
  // letting indexed assignment mutate an object's prototype.
  const members = new Map<string, Uint8Array>();
  for (const [key, value] of Object.entries(options.memberBytes ?? {})) {
    members.set(key, value);
  }

  if (options.asarBytes) {
    try {
      const unpacked = unpackAsarBuffer(Buffer.from(options.asarBytes));
      for (const vf of unpacked) {
        if (!members.has(vf.relativePath)) {
          members.set(vf.relativePath, vf.content);
        }
      }
    } catch {
      return { ok: false, reason: "asar archive could not be unpacked" };
    }
  }

  if (options.noteBytes !== undefined) {
    noteRaw =
      typeof options.noteBytes === "string"
        ? options.noteBytes
        : Buffer.from(options.noteBytes).toString("utf8");
  } else if (members.has(ASAR_SIDECAR_ARCHIVE_NOTE_PATH)) {
    noteRaw = Buffer.from(members.get(ASAR_SIDECAR_ARCHIVE_NOTE_PATH)!).toString("utf8");
  } else {
    return { ok: false, reason: "asar archive note not supplied" };
  }

  const parsed = parseAsarSidecarArchiveNote(noteRaw);
  if (!parsed.ok) return { ok: false, reason: parsed.reason };
  const note = parsed.note;

  const overrides: Record<string, Uint8Array> = Object.create(null) as Record<string, Uint8Array>;
  for (const [key, value] of members) overrides[key] = value;
  const collectedParts = collectSidecarVerifyParts({
    sidecarPaths: note.sidecarPaths,
    overrides,
    missingPolicy: "marker",
    requireBaseDir: false,
  });
  if (!collectedParts.ok) {
    return { ok: false, reason: collectedParts.reason };
  }
  const sidecarParts = collectedParts.parts;

  const measured = computeSidecarBindingDigest(
    {
      pathLabel: note.entryPath,
      bytes: new Uint8Array(0),
    },
    sidecarParts,
    note.seedTag,
    "sidecars",
  );

  if (measured.hex === note.digest) {
    return {
      ok: true,
      note,
      expectedHex: note.digest,
      measuredHex: measured.hex,
      measuredU32: measured.u32,
      softFold: note.softFold,
    };
  }

  if (note.softFold) {
    return {
      ok: false,
      reason: "integrity binding mismatch (soft-fold)",
      note,
      expectedHex: note.digest,
      measuredHex: measured.hex,
      measuredU32: (measured.u32 ^ 0xffffffff) >>> 0,
      softFold: true,
    };
  }

  return {
    ok: false,
    reason: "integrity binding mismatch",
    note,
    expectedHex: note.digest,
    measuredHex: measured.hex,
    measuredU32: measured.u32,
    softFold: false,
  };
}


/** Marker substring embedded in ASAR main JS strip⇒fail preambles (detect / idempotency). */
export const ASAR_SIDECAR_MAIN_JS_MARKER = "__blaAsarSidecarDigest" as const;

/**
 * Resolve an asar-root-relative member path so it can be read via
 * `path.join(__dirname, …)` from a main module that may live in a subdirectory.
 */
export function asarMemberPathFromMain(
  mainRelativePath: string,
  memberRelativePath: string,
): string {
  const main = mainRelativePath.replaceAll("\\", "/").replace(/^\.\//, "");
  const member = memberRelativePath.replaceAll("\\", "/").replace(/^\.\//, "");
  const slash = main.lastIndexOf("/");
  const mainDir = slash === -1 ? "" : main.slice(0, slash);
  if (!mainDir) return member;
  const mainParts = mainDir.split("/").filter((p) => p.length > 0 && p !== ".");
  const memberParts = member.split("/").filter((p) => p.length > 0 && p !== ".");
  let i = 0;
  while (
    i < mainParts.length &&
    i < memberParts.length &&
    mainParts[i] === memberParts[i]
  ) {
    i++;
  }
  const ups = mainParts.length - i;
  const down = memberParts.slice(i);
  const rel = [...Array.from({ length: ups }, () => ".."), ...down].join("/");
  return rel.length > 0 ? rel : ".";
}

/**
 * Pick the Electron main JS member inside an ASAR: `package.json#main` when it
 * points at an in-archive `.js/.mjs/.cjs`, else common entry filenames, else the
 * first top-level JS member that is not a BLA decoy.
 */
export function selectAsarMainJsMember(
  members: readonly { readonly relativePath: string; readonly content?: Uint8Array }[],
): string | null {
  const normalized = members.map((m) => ({
    relativePath: m.relativePath.replaceAll("\\", "/"),
    content: m.content,
  }));
  const byPath = new Map(normalized.map((m) => [m.relativePath, m]));
  const pkg = byPath.get("package.json");
  if (pkg?.content) {
    try {
      const json = JSON.parse(Buffer.from(pkg.content).toString("utf8")) as {
        main?: unknown;
      };
      if (typeof json.main === "string" && json.main.length > 0) {
        const main = json.main.replaceAll("\\", "/").replace(/^\.\//, "");
        if (byPath.has(main) && /\.(mjs|cjs|js)$/i.test(main)) return main;
      }
    } catch {
      /* ignore malformed package.json */
    }
  }
  for (const candidate of [
    "main.js",
    "index.js",
    "app.js",
    "src/main.js",
    "src/index.js",
    "lib/main.js",
    "lib/index.js",
  ]) {
    if (byPath.has(candidate)) return candidate;
  }
  for (const m of normalized) {
    const p = m.relativePath;
    if (p.includes("/")) continue;
    if (!/\.(mjs|cjs|js)$/i.test(p)) continue;
    if (p.startsWith(".")) continue;
    return p;
  }
  return null;
}

export interface SidecarAsarMainJsInjectOptions {
  /** Entry path label used in the binding digest (usually the `.asar` basename). */
  readonly entryPath: string;
  /** In-archive relative path of the main JS member that will host the preamble. */
  readonly mainRelativePath: string;
  /** Runtime carrier resolved from the archive's package context. */
  readonly carrier?: SidecarJsCarrier;
  /** Asar-root-relative sidecar member paths (digest labels). */
  readonly sidecarPaths: readonly string[];
  readonly seedTag?: string;
  readonly expectedHex: string;
  readonly softFold?: boolean;
  readonly bindingName?: string;
  /**
   * Ceiling on a single runtime sidecar read. Defaults to
   * `MAX_SIDECAR_RUNTIME_READ_BYTES`; tests lower it to exercise the
   * bounded-read refusal without a 256 MiB fixture.
   */
  readonly maxReadBytes?: number;
}

export interface SidecarAsarMainJsInjectResult {
  readonly schema: typeof SIDECAR_ENTANGLE_SCHEMA;
  readonly preamble: string;
  readonly bindingName: typeof ASAR_SIDECAR_MAIN_JS_MARKER | string;
  readonly expectedHex: string;
  readonly expectedU32: number;
  readonly softFold: boolean;
  readonly sidecarCount: number;
  readonly mainRelativePath: string;
  /** Asar-root path labels hashed into the digest. */
  readonly sidecarPathLabels: readonly string[];
  /** Paths used with `path.join(__dirname, …)` from the main member. */
  readonly sidecarReadPaths: readonly string[];
}

/**
 * Emit an Electron-ASAR main JS preamble that re-measures in-archive sidecar
 * members via fs-patched `readFileSync` (paths resolved from the main member's
 * `__dirname` back to the asar root) and compares against the protect-time
 * digest. Digest path *labels* stay asar-root-relative so they match
 * `generateSidecarAsarArchiveNote` / `verifyAsarSidecarArchiveNote`.
 *
 * DEFENSIVE ONLY. Opt-in. No crack / RE advice.
 */
export function generateSidecarAsarMainJsPreamble(
  options: SidecarAsarMainJsInjectOptions,
): SidecarAsarMainJsInjectResult {
  const sidecars = (options.sidecarPaths ?? []).filter((p) => p.length > 0);
  const seedTag = options.seedTag ?? "bla-sidecar-v1";
  const softFold = options.softFold === true;
  const bindingName = options.bindingName ?? ASAR_SIDECAR_MAIN_JS_MARKER;
  assertJsBindingName(bindingName);
  const expectedHex = options.expectedHex.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expectedHex)) {
    throw new Error("expectedHex must be a 64-char lowercase hex SHA-256 digest");
  }
  const expectedU32 = parseInt(expectedHex.slice(0, 8), 16) >>> 0;
  const mainRelativePath = options.mainRelativePath.replaceAll("\\", "/").replace(/^\.\//, "");
  const readPaths = sidecars.map((sp) => asarMemberPathFromMain(mainRelativePath, sp));
  const labelsLiteral = JSON.stringify(sidecars);
  const readsLiteral = JSON.stringify(readPaths);
  const entryLiteral = JSON.stringify(options.entryPath);
  const seedLiteral = JSON.stringify(seedTag);
  const isEsm = (options.carrier ?? (/\.mjs$/i.test(mainRelativePath) ? "module" : "commonjs")) === "module";
  const maxReadBytes = options.maxReadBytes ?? MAX_SIDECAR_RUNTIME_READ_BYTES;
  if (!Number.isFinite(maxReadBytes) || maxReadBytes <= 0) {
    throw new Error("maxReadBytes must be a positive number");
  }
  const readCeiling = Math.floor(maxReadBytes);
  const reqAlias = `_resolveAsarRequire_${expectedHex.slice(0, 8)}`;

  const lines: string[] = [];
  if (isEsm) lines.push(`import { createRequire as ${reqAlias} } from "node:module";`);
  lines.push(
    softFold ? `var ${bindingName} = (function(){` : `(function(){`,
  );
  lines.push(`  var __expected = ${JSON.stringify(expectedHex)};`);
  lines.push(`  var ${bindingName} = 0;`);
  lines.push(`  try {`);
  lines.push(`    var _req = ${isEsm ? `${reqAlias}(import.meta.url)` : "require"};`);
  lines.push(`    var _c = _req("node:crypto");`);
  lines.push(`    var _fs = _req("node:fs");`);
  lines.push(`    var _path = _req("node:path");`);
  lines.push(isEsm
    ? `    var baseDir = _path.dirname(_req("node:url").fileURLToPath(import.meta.url));`
    : `    var baseDir = (typeof __dirname === "string" ? __dirname : null);`);
  lines.push(`    var h = _c.createHash("sha256");`);
  lines.push(`    var entryLabel = ${entryLiteral};`);
  lines.push(`    h.update(entryLabel);`);
  lines.push(`    h.update(String.fromCharCode(0));`);
  lines.push(`    var sidecars = ${labelsLiteral};`);
  lines.push(`    var reads = ${readsLiteral};`);
  lines.push(`    for (var i = 0; i < sidecars.length; i++) {`);
  lines.push(`      var sp = sidecars[i];`);
  lines.push(`      var spAbs = reads[i];`);
  lines.push(
    `      if (!_path.isAbsolute(spAbs) && typeof baseDir === "string") spAbs = _path.join(baseDir, spAbs);`,
  );
  lines.push(`      h.update(sp);`);
  lines.push(`      h.update(String.fromCharCode(0));`);
  lines.push(
    `      try { var _st = _fs.statSync(spAbs); if (_st.size > ${readCeiling}) throw new Error("sidecar too large"); h.update(_fs.readFileSync(spAbs)); } catch (_e1) { h.update("missing:" + String(sp)); }`,
  );
  lines.push(`      h.update(String.fromCharCode(0));`);
  lines.push(`    }`);
  lines.push(`    h.update(${seedLiteral});`);
  lines.push(`    var hex = h.digest("hex");`);
  lines.push(`    ${bindingName} = parseInt(hex.slice(0, 8), 16) >>> 0;`);
  if (softFold) {
    lines.push(
      `    if (hex !== __expected) { ${bindingName} = (${bindingName} ^ 0xffffffff) >>> 0; }`,
    );
  } else {
    lines.push(
      `    if (hex !== __expected) { throw new Error("integrity binding mismatch"); }`,
    );
  }
  lines.push(`  } catch (_e2) {`);
  if (softFold) {
    lines.push(`    ${bindingName} = 0;`);
  } else {
    lines.push(
      `    if (_e2 && _e2.message === "integrity binding mismatch") throw _e2;`,
    );
    lines.push(`    throw new Error("integrity binding mismatch");`);
  }
  lines.push(`  }`);
  lines.push(`  return ${bindingName};`);
  lines.push(`})();`);

  return {
    schema: SIDECAR_ENTANGLE_SCHEMA,
    preamble: lines.join("\n"),
    bindingName,
    expectedHex,
    expectedU32,
    softFold,
    sidecarCount: sidecars.length,
    mainRelativePath,
    sidecarPathLabels: sidecars,
    sidecarReadPaths: readPaths,
  };
}

/**
 * Prepend an ASAR main JS preamble after shebang / `"use strict"`, idempotent
 * when the marker is already present.
 */
/**
 * Structural recognition of the ASAR main-JS runtime preamble: the binding must
 * be declared as a numeric flag and then assigned from the hex digest. A bare
 * marker in a comment or string literal is not a preamble.
 */
export function hasAsarSidecarRuntimePreamble(
  source: string,
  bindingName: string = ASAR_SIDECAR_MAIN_JS_MARKER,
): boolean {
  const escaped = bindingName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const declared = new RegExp(`\\b(?:var|let|const)\\s+${escaped}\\s*=\\s*0\\b`);
  if (!declared.test(source)) return false;
  const assigned = new RegExp(
    `\\b${escaped}\\s*=\\s*parseInt\\s*\\(\\s*hex\\s*\\.\\s*slice\\s*\\(\\s*0\\s*,\\s*8\\s*\\)\\s*,\\s*16\\s*\\)`,
  );
  return assigned.test(source);
}

export function prependAsarMainJsPreamble(
  entrySource: string,
  preamble: string,
): string {
  if (hasAsarSidecarRuntimePreamble(entrySource)) return entrySource;
  return prependJsPreamble(entrySource, preamble);
}

function resolveAsarMainJsCarrier(
  main: string,
  members: ReadonlyMap<string, Buffer>,
): "module" | "commonjs" {
  if (/\.mjs$/i.test(main)) return "module";
  if (/\.cjs$/i.test(main)) return "commonjs";
  for (let dir = posix.dirname(main); ; dir = posix.dirname(dir)) {
    const manifest = members.get(posix.join(dir, "package.json"));
    if (manifest !== undefined) {
      try {
        const type = readNodePackageType(manifest.toString("utf8"));
        if (type !== undefined) return type;
      } catch {
        // Leave an invalid package manifest to the runtime.
      }
      break;
    }
    if (dir === "." || dir === "/") break;
  }
  const source = members.get(main)?.toString("utf8") ?? "";
  return parseNodeRuntimeJavaScript(source).sourceType === "module" ? "module" : "commonjs";
}

/**
 * Plant (or refresh) the ASAR main JS strip⇒fail preamble on the selected main
 * member. Returns null when no suitable main JS member exists.
 */
export function entangleAsarMainJsWithSidecars(options: {
  readonly members: readonly {
    readonly relativePath: string;
    readonly content: Buffer;
    readonly executable?: boolean;
  }[];
  readonly entryPath: string;
  readonly expectedHex: string;
  readonly sidecarPaths: readonly string[];
  readonly seedTag?: string;
  readonly softFold?: boolean;
}): {
  readonly mainRelativePath: string;
  readonly inject: SidecarAsarMainJsInjectResult;
  readonly members: {
    relativePath: string;
    content: Buffer;
    executable?: true;
  }[];
} | null {
  const mainRelativePath = selectAsarMainJsMember(options.members);
  if (!mainRelativePath) return null;
  const membersByPath = new Map(options.members.map((member) => [
    member.relativePath.replaceAll("\\", "/"), member.content,
  ]));
  const inject = generateSidecarAsarMainJsPreamble({
    entryPath: options.entryPath,
    mainRelativePath,
    carrier: resolveAsarMainJsCarrier(mainRelativePath, membersByPath),
    sidecarPaths: options.sidecarPaths,
    seedTag: options.seedTag,
    expectedHex: options.expectedHex,
    softFold: options.softFold,
  });
  type MemberOut = {
    relativePath: string;
    content: Buffer;
    executable?: true;
  };
  const members: MemberOut[] = options.members.map((m): MemberOut => {
    const rel = m.relativePath.replaceAll("\\", "/");
    if (rel !== mainRelativePath) {
      return m.executable
        ? { relativePath: m.relativePath, content: m.content, executable: true }
        : { relativePath: m.relativePath, content: m.content };
    }
    const next = prependAsarMainJsPreamble(
      m.content.toString("utf8"),
      inject.preamble,
    );
    const content = Buffer.from(next, "utf8");
    return m.executable
      ? { relativePath: m.relativePath, content, executable: true }
      : { relativePath: m.relativePath, content };
  });
  return { mainRelativePath, inject, members };
}
