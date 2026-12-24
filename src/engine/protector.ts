import { createHash, randomBytes } from "node:crypto";
import {
  chmodSync,
  constants,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
  type Stats,
} from "node:fs";
import { basename, dirname, extname, isAbsolute, join, parse, relative, resolve, sep } from "node:path";
import { detectArtifactFormat, isTypeScriptDeclarationPath } from "../core/detector.js";
import { assertSafeOutputPath } from "../core/output-path.js";
import { withLlmDirectives } from "../core/llm-directives.js";
import { SeededPrng } from "../core/prng.js";
import { generateProjectSeed } from "../core/config.js";
import { expandSiblingGlobsWithStatus } from "../core/sibling-globs.js";
import { classifyBrowserBundles } from "./browser-bundle.js";
import {
  intensityEnforcesReleaseHygieneRefusal,
  lintReleaseHygieneFile,
  releaseHygieneRefuseMessage,
} from "./release-hygiene-lint.js";
import type {
  ProtectionMetrics,
  ProtectionOptions,
  ProtectionResult,
  ReaAttackVectorId,
} from "../core/types.js";
import { generateChaffPayloads } from "../shields/chaff/chaff-generator.js";
import {
  detectJsCarrierForSource,
  transformJavaScriptWithBlaShield,
} from "../shields/javascript/ast-shield.js";
import { refineJsCarrierForRuntimePaths } from "../shields/javascript/node-runtime-carrier.js";
import { generateHoneySourceMap } from "../shields/formats/sourcemap.js";
import { packAsarBuffer, unpackAsarBuffer, validateAsarProtectionInput, type VirtualAsarFile } from "../shields/formats/asar.js";
import { planAsarHeaderAmplification } from "../shields/exhaustion/asar-header-amplifier.js";
import { protectWasmBinary } from "../shields/formats/wasm.js";
import { findPythonPrologueInsertionOffset, protectPythonPycBuffer, protectPythonSource } from "../shields/formats/python.js";
import {
  protectNativeBinary,
  validateElfLayout,
  type NativeEofAppendHazard,
  type NativePackerSignature,
} from "../shields/formats/native.js";
import { generateBunStandaloneDecoyGraph } from "../shields/formats/bun-standalone.js";
import { protectZipOrApkBuffer, validateZipProtectionInput, UnsupportedApkProtectionError } from "../shields/formats/archive.js";
import { protectSqliteBuffer, validateSqliteFileInput } from "../shields/formats/sqlite.js";
import { protectGgufBuffer, protectSafetensorsBuffer } from "../shields/formats/model.js";
import { protectAndroidDexBuffer, protectIl2cppMetadataBuffer } from "../shields/formats/mobile-game.js";
import { protectApplePlistBuffer } from "../shields/formats/apple-plist.js";
import {
  electronAppInfoPlistCarriesAsarIntegrity,
  inspectElectronAppAsarIntegrity,
} from "../shields/formats/electron-asar-integrity.js";
import { protectDotnetManagedBuffer } from "../shields/formats/dotnet-managed.js";
import { protectJvmClassBuffer } from "../shields/formats/jvm-bytecode.js";
import { protectErlangBeamBuffer } from "../shields/formats/erlang-beam.js";
import { protectEvmBytecodeBuffer } from "../shields/formats/evm-bytecode.js";
import { protectPcapCaptureBuffer } from "../shields/formats/pcap-capture.js";
import { protectGpuPtxText } from "../shields/formats/gpu-ptx.js";
import { protectUf2FirmwareBuffer } from "../shields/formats/firmware-uf2.js";
import { auditTarget } from "./auditor.js";
import {
  formatSupportsLaneIndependenceLint,
  laneIndependenceRefuseMessage,
  lintLaneIndependence,
} from "./lane-independence-lint.js";
import {
  findSiblingSealSidecars,
  intensityEnforcesSealRefusal,
  lintSealCommitmentFile,
  sealCommitmentRefuseMessage,
} from "./seal-commitment-lint.js";
import {
  intensityEnforcesWasmParamRefusal,
  lintWasmParamCarrierBuffer,
  wasmParamCarrierRefuseMessage,
} from "./wasm-param-carrier-lint.js";
import {
  lintWasmXorMaskSidecarBuffer,
  intensityEnforcesWasmXorMaskSidecarRefusal,
  wasmXorMaskSidecarRefuseMessage,
} from "./wasm-xor-mask-sidecar-lint.js";
import {
  lintWasmSealXorKnownPlaintextFile,
  intensityEnforcesWasmSealXorKnownPlaintextRefusal,
  wasmSealXorKnownPlaintextRefuseMessage,
} from "./wasm-seal-xor-known-plaintext-lint.js";
import {
  intensityEnforcesPanelOracleRefusal,
  intensityRewritesPanelDerive,
  lintPanelDeriveAbiSource,
  panelDeriveRefuseMessage,
  rewriteStablePanelDeriveSymbols,
} from "./panel-derive-abi-lint.js";
import {
  intensityEnforcesJsAesUnwrapRefusal,
  jsAesUnwrapRefuseMessage,
  lintJsAesUnwrapSource,
} from "./js-aes-unwrap-lint.js";
import {
  intensityEnforcesJsWasmHydrateDumpRefusal,
  jsWasmHydrateDumpRefuseMessage,
  lintJsWasmHydrateDumpSource,
} from "./js-wasm-hydrate-dump-lint.js";
import { finalizeSelfSealSelfDigest } from "../shields/runtime/self-seal.js";
import {
  DEFAULT_BROWSER_SELF_SEAL_MODE,
  finalizeBrowserSelfSealDigest,
  type BrowserSelfSealMode,
} from "../shields/runtime/browser-self-seal.js";
import {
  ASAR_SIDECAR_ARCHIVE_NOTE_PATH,
  BUN_SIDECAR_COMPANION_SUFFIX,
  derivePublicSidecarSeedTag,
  entangleAsarEntryWithSidecars,
  entangleAsarMainJsWithSidecars,
  entangleBunEntryWithSidecars,
  entangleJsEntryWithSidecars,
  entanglePycEntryWithSidecars,
  entangleGgufEntryWithSidecars,
  entangleSafetensorsEntryWithSidecars,
  entangleDexEntryWithSidecars,
  entangleSqliteEntryWithSidecars,
  entanglePythonEntryWithSidecars,
  entangleWasmEntryWithSidecars,
  entangleWasmLoaderWithSidecars,
  discoverNodeWasmJsLoader,
  discoverBrowserWasmJsLoader,
  detectWasmJsLoaderCarrier,
  detectBrowserWasmLoaderCarrier,
  WASM_SIDECAR_LOADER_MARKER,
  entanglePycLoaderWithSidecars,
  discoverPythonPycLoader,
  listPycLoaderSearchDirectories,
  relativePycPathFromLoader,
  PYC_SIDECAR_LOADER_MARKER,
  entangleGgufLoaderWithSidecars,
  discoverPythonGgufLoader,
  listGgufLoaderSearchDirectories,
  relativeGgufPathFromLoader,
  GGUF_SIDECAR_LOADER_MARKER,
  entangleSafetensorsLoaderWithSidecars,
  discoverPythonSafetensorsLoader,
  listSafetensorsLoaderSearchDirectories,
  relativeSafetensorsPathFromLoader,
  SAFETENSORS_SIDECAR_LOADER_MARKER,
  entangleSqliteLoaderWithSidecars,
  discoverPythonSqliteLoader,
  listSqliteLoaderSearchDirectories,
  relativeSqlitePathFromLoader,
  SQLITE_SIDECAR_LOADER_MARKER,
} from "../shields/runtime/sidecar-entangle.js";
import { entangleWasmBrowserLoaderWithSidecars } from "../shields/runtime/wasm-browser-sidecar-loader.js";
import { MAX_SIDECAR_ENTRY_BYTES } from "./verify-sidecar.js";

/**
 * Crash-safe output write: write to a temp file in the same directory, then
 * rename over the target. A crash or disk-full mid-write leaves the previous
 * artifact (or nothing) instead of a truncated protected file. Symlink /
 * hardlink targets are written through directly so in-place protection of
 * aliased paths reaches the real file.
 */

function selfSealTransformOption(
  options: ProtectionOptions,
  absOutput: string,
): boolean | {
  readonly siblingPaths: readonly string[];
  readonly expectedSiblingSha256?: Readonly<Record<string, string>>;
  readonly hardFailOnSiblingMismatch?: boolean;
  readonly selfDigestCheck?: boolean;
  readonly interleavedSites?: number;
  readonly allowInspector?: boolean;
} | undefined {
  if (options.selfSeal !== true) return undefined;
  const siblingPaths = options.selfSealSiblingPaths ?? [];
  if (siblingPaths.length === 0) {
    // Even without sibling paths (single-entry CLI or standalone JS module),
    // explicit `selfSeal: true` must activate canonical entry self-digest
    // verification with hard-fail on tamper.
    return {
      siblingPaths: [],
      selfDigestCheck: true,
      hardFailOnSiblingMismatch: true,
      interleavedSites: 2,
      ...(options.selfSealAllowInspector === true ? { allowInspector: true } : {}),
    };
  }
  const base = dirname(absOutput);
  const expectedSiblingSha256: Record<string, string> = {};
  for (const rel of siblingPaths) {
    if (typeof rel !== "string" || rel.length === 0) continue;
    const abs = isAbsolute(rel) ? rel : join(base, rel);
    try {
      const state = lstatUnlinkedPath(abs);
      if (!state?.isFile()) continue;
      // Mirror the ceiling every other entangled format uses: never read a
      // caller-named sibling whole when it exceeds what the verifier would
      // accept back.
      if (state.size > MAX_SIDECAR_ENTRY_BYTES) continue;
      expectedSiblingSha256[rel] = createHash("sha256")
        .update(readFileSync(abs))
        .digest("hex");
    } catch {
      /* sibling not readable yet — skip expected hash (opaque-seed only) */
    }
  }
  return {
    siblingPaths,
    selfDigestCheck: true,
    ...(options.selfSealAllowInspector === true ? { allowInspector: true } : {}),
    ...(Object.keys(expectedSiblingSha256).length > 0
      ? {
          expectedSiblingSha256,
          hardFailOnSiblingMismatch: true,
        }
      : {
          hardFailOnSiblingMismatch: true,
        }),
  };
}


/**
 * Resolve a requested `sidecarEntanglePaths` entry against the output
 * directory, refusing anything that resolves outside it (an absolute path
 * elsewhere, a `../` escape, or another drive on Windows). An absolute path
 * that lands inside the output directory is kept and re-labelled relative to
 * it: the runtime preamble and the offline verifier resolve bound siblings
 * relative to the artifact directory and refuse absolute or escaping labels,
 * so binding the caller's raw string produced a digest `bla verify` rejected.
 */
function resolveContainedSidecarPath(
  requested: string,
  base: string,
): { readonly label: string; readonly abs: string } | undefined {
  if (typeof requested !== "string" || requested.length === 0 || requested.includes("\0")) {
    return undefined;
  }
  const root = resolve(base);
  const abs = resolve(root, requested);
  const rel = relative(root, abs);
  if (rel === "" || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    return undefined;
  }
  return { label: rel.split(sep).join("/"), abs };
}

function collectSidecarBindings(
  paths: readonly string[],
  base: string,
): { readonly bindings: { pathLabel: string; bytes: Buffer }[]; readonly skipped: string[] } {
  const bindings: { pathLabel: string; bytes: Buffer }[] = [];
  const skipped: string[] = [];
  for (const rel of paths) {
    const contained = resolveContainedSidecarPath(rel, base);
    if (!contained) {
      skipped.push(rel);
      continue;
    }
    const { label, abs } = contained;
    try {
      const state = lstatUnlinkedPath(abs);
      if (!state?.isFile()) {
        skipped.push(rel);
        continue;
      }
      // Mirror the offline-verify ceiling: never bind a sidecar so large the
      // verifier would refuse to read it back, or protect would plant a binding
      // its own verify pass then rejects (write/read symmetry).
      if (state.size > MAX_SIDECAR_ENTRY_BYTES) {
        skipped.push(rel);
        continue;
      }
      bindings.push({ pathLabel: label, bytes: readFileSync(abs) });
    } catch {
      skipped.push(rel);
    }
  }
  return { bindings, skipped };
}

/** True when at least one requested sidecar path resolves to an existing file
 * inside the output directory (what the binding will actually measure). */
function hasBindableSidecarPath(paths: readonly string[] | undefined, base: string): boolean {
  return (paths ?? []).some((rel) => {
    const contained = resolveContainedSidecarPath(rel, base);
    if (!contained) return false;
    try {
      return existsSync(contained.abs);
    } catch {
      return false;
    }
  });
}

function applySidecarEntangleToJs(
  source: string,
  options: ProtectionOptions,
  absOutput: string,
  seed: string,
  carrier: "module" | "script" | "commonjs",
): { code: string; applied: boolean; skipped: readonly string[] } {
  if (options.sidecarEntangle !== true) return { code: source, applied: false, skipped: [] };
  const paths = (options.sidecarEntanglePaths ?? []).filter(
    (p) => typeof p === "string" && p.length > 0,
  );
  if (paths.length === 0) return { code: source, applied: false, skipped: [] };
  const base = dirname(absOutput);
  const { bindings: sidecars, skipped } = collectSidecarBindings(paths, base);
  if (sidecars.length === 0) return { code: source, applied: false, skipped };
  const entryLabel = basename(absOutput);
  const bound = entangleJsEntryWithSidecars({
    entryPath: entryLabel,
    entrySource: source,
    sidecars,
    seedTag: derivePublicSidecarSeedTag(String(seed)),
    softFold: options.sidecarEntangleSoftFold === true,
    carrier,
  });
  if (!bound) return { code: source, applied: false, skipped };
  return { code: bound.code, applied: true, skipped };
}

function applySidecarEntangleToPython(
  source: string,
  options: ProtectionOptions,
  absOutput: string,
  seed: string,
): { code: string; applied: boolean; skipped: readonly string[] } {
  if (options.sidecarEntangle !== true) return { code: source, applied: false, skipped: [] };
  const paths = (options.sidecarEntanglePaths ?? []).filter(
    (p) => typeof p === "string" && p.length > 0,
  );
  if (paths.length === 0) return { code: source, applied: false, skipped: [] };
  const base = dirname(absOutput);
  const { bindings: sidecars, skipped } = collectSidecarBindings(paths, base);
  if (sidecars.length === 0) return { code: source, applied: false, skipped };
  const entryLabel = basename(absOutput);
  const bound = entanglePythonEntryWithSidecars({
    entryPath: entryLabel,
    entrySource: source,
    sidecars,
    seedTag: derivePublicSidecarSeedTag(String(seed)),
    softFold: options.sidecarEntangleSoftFold === true,
  });
  if (!bound) return { code: source, applied: false, skipped };
  return { code: bound.code, applied: true, skipped };
}

function applySidecarEntangleToWasm(
  wasmBytes: Buffer,
  options: ProtectionOptions,
  absOutput: string,
  seed: string,
): { buffer: Buffer; applied: boolean; skipped: readonly string[] } {
  if (options.sidecarEntangle !== true) return { buffer: wasmBytes, applied: false, skipped: [] };
  const paths = (options.sidecarEntanglePaths ?? []).filter(
    (p) => typeof p === "string" && p.length > 0,
  );
  if (paths.length === 0) return { buffer: wasmBytes, applied: false, skipped: [] };
  const base = dirname(absOutput);
  const { bindings: sidecars, skipped } = collectSidecarBindings(paths, base);
  if (sidecars.length === 0) return { buffer: wasmBytes, applied: false, skipped };
  const entryLabel = basename(absOutput);
  const bound = entangleWasmEntryWithSidecars({
    entryPath: entryLabel,
    entryBytes: wasmBytes,
    sidecars,
    seedTag: derivePublicSidecarSeedTag(String(seed)),
    softFold: options.sidecarEntangleSoftFold === true,
  });
  if (!bound) return { buffer: wasmBytes, applied: false, skipped };
  return { buffer: bound.bytes, applied: true, skipped };
}

function applySidecarWasmLoaderAutoWire(options: {
  readonly wasmBytes: Uint8Array;
  readonly wasmBasenames: readonly string[];
  readonly outputDir: string;
  readonly sourceDir: string;
  readonly softFold?: boolean;
}): { applied: boolean; destPath?: string } {
  const search = [options.outputDir];
  if (options.sourceDir !== options.outputDir) search.push(options.sourceDir);
  const names = [...new Set(options.wasmBasenames.filter((n) => /\.wasm$/i.test(n)))];
  let found: ReturnType<typeof discoverNodeWasmJsLoader> = null;
  let browserLoader = false;
  for (const wasmBasename of names) {
    found = discoverNodeWasmJsLoader({
      wasmBasename,
      searchDirectories: search,
    });
    if (found) break;
  }
  if (!found) {
    for (const wasmBasename of names) {
      found = discoverBrowserWasmJsLoader({
        wasmBasename,
        searchDirectories: search,
      });
      if (found) {
        browserLoader = true;
        break;
      }
    }
  }
  if (!found) return { applied: false };
  let entangledCode: string;
  if (browserLoader) {
    const carrier = detectBrowserWasmLoaderCarrier(found.name, found.source);
    if (!carrier) return { applied: false };
    entangledCode = entangleWasmBrowserLoaderWithSidecars({
      loaderSource: found.source,
      wasmBytes: options.wasmBytes,
      carrier,
      softFold: options.softFold === true,
    }).code;
  } else {
    const carrier = detectWasmJsLoaderCarrier(found.name, found.source);
    if (!carrier) return { applied: false };
    entangledCode = entangleWasmLoaderWithSidecars({
      loaderSource: found.source,
      wasmBytes: options.wasmBytes,
      carrier,
      softFold: options.softFold === true,
    }).code;
  }
  let destPath = found.absPath;
  const foundDir = dirname(found.absPath);
  if (foundDir !== options.outputDir && options.sourceDir !== options.outputDir) {
    destPath = join(options.outputDir, found.name);
    if (existsSync(destPath) && destPath !== found.absPath) {
      // Do not clobber an existing output sibling that was not the selected loader.
      return { applied: false };
    }
  }
  if (entangledCode === found.source && destPath === found.absPath) {
    return found.source.includes(WASM_SIDECAR_LOADER_MARKER)
      ? { applied: true, destPath }
      : { applied: false };
  }
  writeFileAtomicSync(destPath, entangledCode, "utf8");
  return { applied: true, destPath };
}

function applySidecarEntangleToPyc(
  pycBytes: Buffer,
  options: ProtectionOptions,
  absOutput: string,
  seed: string,
): { buffer: Buffer; applied: boolean; skipped: readonly string[] } {
  if (options.sidecarEntangle !== true) return { buffer: pycBytes, applied: false, skipped: [] };
  const paths = (options.sidecarEntanglePaths ?? []).filter(
    (p) => typeof p === "string" && p.length > 0,
  );
  if (paths.length === 0) return { buffer: pycBytes, applied: false, skipped: [] };
  const base = dirname(absOutput);
  const { bindings: sidecars, skipped } = collectSidecarBindings(paths, base);
  if (sidecars.length === 0) return { buffer: pycBytes, applied: false, skipped };
  const entryLabel = basename(absOutput);
  const bound = entanglePycEntryWithSidecars({
    entryPath: entryLabel,
    entryBytes: pycBytes,
    sidecars,
    seedTag: derivePublicSidecarSeedTag(String(seed)),
    softFold: options.sidecarEntangleSoftFold === true,
  });
  if (!bound) return { buffer: pycBytes, applied: false, skipped };
  return { buffer: bound.bytes, applied: true, skipped };
}


function applySidecarPycLoaderAutoWire(options: {
  readonly pycBytes: Uint8Array;
  readonly pycBasenames: readonly string[];
  readonly outputDir: string;
  readonly sourceDir: string;
  readonly outputPycPath: string;
}): { applied: boolean; destPath?: string } {
  const search: string[] = [];
  const seen = new Set<string>();
  const addDir = (dir: string): void => {
    if (!dir || seen.has(dir)) return;
    seen.add(dir);
    search.push(dir);
    if (basename(dir).toLowerCase() === "__pycache__") addDir(dirname(dir));
  };
  addDir(options.outputDir);
  if (options.sourceDir !== options.outputDir) addDir(options.sourceDir);
  for (const extra of listPycLoaderSearchDirectories(options.outputPycPath)) {
    addDir(extra);
  }

  const names = [...new Set(options.pycBasenames.filter((n) => /\.pyc$/i.test(n)))];
  let found: ReturnType<typeof discoverPythonPycLoader> = null;
  for (const pycBasename of names) {
    found = discoverPythonPycLoader({
      pycBasename,
      searchDirectories: search,
    });
    if (found) break;
  }
  if (!found) return { applied: false };
  let destPath = found.absPath;
  const foundDir = dirname(found.absPath);
  if (foundDir !== options.outputDir && options.sourceDir !== options.outputDir) {
    destPath = join(options.outputDir, found.name);
    if (existsSync(destPath) && destPath !== found.absPath) {
      // Do not clobber an existing output sibling that was not the selected loader.
      return { applied: false };
    }
  }
  const pycRel = relativePycPathFromLoader(destPath, options.outputPycPath);
  const entangled = entanglePycLoaderWithSidecars({
    loaderSource: found.source,
    pycBytes: options.pycBytes,
    pycRelPath: pycRel,
  });
  if (entangled.code === found.source && destPath === found.absPath) {
    return found.source.includes(PYC_SIDECAR_LOADER_MARKER)
      ? { applied: true, destPath }
      : { applied: false };
  }
  writeFileAtomicSync(destPath, entangled.code, "utf8");
  return { applied: true, destPath };
}

function applySidecarEntangleToGguf(
  ggufBytes: Buffer,
  options: ProtectionOptions,
  absOutput: string,
  seed: string,
): { buffer: Buffer; applied: boolean; skipped: readonly string[] } {
  if (options.sidecarEntangle !== true) return { buffer: ggufBytes, applied: false, skipped: [] };
  const paths = (options.sidecarEntanglePaths ?? []).filter(
    (p) => typeof p === "string" && p.length > 0,
  );
  if (paths.length === 0) return { buffer: ggufBytes, applied: false, skipped: [] };
  const base = dirname(absOutput);
  const { bindings: sidecars, skipped } = collectSidecarBindings(paths, base);
  if (sidecars.length === 0) return { buffer: ggufBytes, applied: false, skipped };
  const entryLabel = basename(absOutput);
  const bound = entangleGgufEntryWithSidecars({
    entryPath: entryLabel,
    entryBytes: ggufBytes,
    sidecars,
    seedTag: derivePublicSidecarSeedTag(String(seed)),
    softFold: options.sidecarEntangleSoftFold === true,
  });
  if (!bound) return { buffer: ggufBytes, applied: false, skipped };
  return { buffer: bound.bytes, applied: true, skipped };
}

function applySidecarGgufLoaderAutoWire(options: {
  readonly ggufBytes: Uint8Array;
  readonly ggufBasenames: readonly string[];
  readonly outputDir: string;
  readonly sourceDir: string;
  readonly outputGgufPath: string;
}): { applied: boolean; destPath?: string } {
  const search: string[] = [];
  const seen = new Set<string>();
  const addDir = (dir: string): void => {
    if (!dir || seen.has(dir)) return;
    seen.add(dir);
    search.push(dir);
  };
  addDir(options.outputDir);
  if (options.sourceDir !== options.outputDir) addDir(options.sourceDir);
  for (const extra of listGgufLoaderSearchDirectories(options.outputGgufPath)) {
    addDir(extra);
  }

  const names = [...new Set(options.ggufBasenames.filter((n) => /\.gguf$/i.test(n)))];
  let found: ReturnType<typeof discoverPythonGgufLoader> = null;
  for (const ggufBasename of names) {
    found = discoverPythonGgufLoader({
      ggufBasename,
      searchDirectories: search,
    });
    if (found) break;
  }
  if (!found) return { applied: false };
  let destPath = found.absPath;
  const foundDir = dirname(found.absPath);
  if (foundDir !== options.outputDir && options.sourceDir !== options.outputDir) {
    destPath = join(options.outputDir, found.name);
    if (existsSync(destPath) && destPath !== found.absPath) {
      return { applied: false };
    }
  }
  const ggufRel = relativeGgufPathFromLoader(destPath, options.outputGgufPath);
  const entangled = entangleGgufLoaderWithSidecars({
    loaderSource: found.source,
    ggufBytes: options.ggufBytes,
    ggufRelPath: ggufRel,
  });
  if (entangled.code === found.source && destPath === found.absPath) {
    return found.source.includes(GGUF_SIDECAR_LOADER_MARKER)
      ? { applied: true, destPath }
      : { applied: false };
  }
  writeFileAtomicSync(destPath, entangled.code, "utf8");
  return { applied: true, destPath };
}

function applySidecarSafetensorsLoaderAutoWire(options: {
  readonly safetensorsBytes: Uint8Array;
  readonly safetensorsBasenames: readonly string[];
  readonly outputDir: string;
  readonly sourceDir: string;
  readonly outputSafetensorsPath: string;
}): { applied: boolean; destPath?: string } {
  const search: string[] = [];
  const seen = new Set<string>();
  const addDir = (dir: string): void => {
    if (!dir || seen.has(dir)) return;
    seen.add(dir);
    search.push(dir);
  };
  addDir(options.outputDir);
  if (options.sourceDir !== options.outputDir) addDir(options.sourceDir);
  for (const extra of listSafetensorsLoaderSearchDirectories(options.outputSafetensorsPath)) {
    addDir(extra);
  }

  const names = [...new Set(options.safetensorsBasenames.filter((n) => /\.safetensors$/i.test(n)))];
  let found: ReturnType<typeof discoverPythonSafetensorsLoader> = null;
  for (const safetensorsBasename of names) {
    found = discoverPythonSafetensorsLoader({
      safetensorsBasename,
      searchDirectories: search,
    });
    if (found) break;
  }
  if (!found) return { applied: false };
  let destPath = found.absPath;
  const foundDir = dirname(found.absPath);
  if (foundDir !== options.outputDir && options.sourceDir !== options.outputDir) {
    destPath = join(options.outputDir, found.name);
    if (existsSync(destPath) && destPath !== found.absPath) {
      return { applied: false };
    }
  }
  const stRel = relativeSafetensorsPathFromLoader(destPath, options.outputSafetensorsPath);
  const entangled = entangleSafetensorsLoaderWithSidecars({
    loaderSource: found.source,
    safetensorsBytes: options.safetensorsBytes,
    safetensorsRelPath: stRel,
  });
  if (entangled.code === found.source && destPath === found.absPath) {
    return found.source.includes(SAFETENSORS_SIDECAR_LOADER_MARKER)
      ? { applied: true, destPath }
      : { applied: false };
  }
  writeFileAtomicSync(destPath, entangled.code, "utf8");
  return { applied: true, destPath };
}

function applySidecarSqliteLoaderAutoWire(options: {
  readonly sqliteBytes: Uint8Array;
  readonly sqliteBasenames: readonly string[];
  readonly outputDir: string;
  readonly sourceDir: string;
  readonly outputSqlitePath: string;
}): { applied: boolean; destPath?: string } {
  const search: string[] = [];
  const seen = new Set<string>();
  const addDir = (dir: string): void => {
    if (!dir || seen.has(dir)) return;
    seen.add(dir);
    search.push(dir);
  };
  addDir(options.outputDir);
  if (options.sourceDir !== options.outputDir) addDir(options.sourceDir);
  for (const extra of listSqliteLoaderSearchDirectories(options.outputSqlitePath)) {
    addDir(extra);
  }

  const names = [...new Set(options.sqliteBasenames.filter((n) => /\.(sqlite3?|db)$/i.test(n)))];
  let found: ReturnType<typeof discoverPythonSqliteLoader> = null;
  for (const sqliteBasename of names) {
    found = discoverPythonSqliteLoader({
      sqliteBasename,
      searchDirectories: search,
    });
    if (found) break;
  }
  if (!found) return { applied: false };
  let destPath = found.absPath;
  const foundDir = dirname(found.absPath);
  if (foundDir !== options.outputDir && options.sourceDir !== options.outputDir) {
    destPath = join(options.outputDir, found.name);
    if (existsSync(destPath) && destPath !== found.absPath) {
      return { applied: false };
    }
  }
  const sqliteRel = relativeSqlitePathFromLoader(destPath, options.outputSqlitePath);
  const entangled = entangleSqliteLoaderWithSidecars({
    loaderSource: found.source,
    sqliteBytes: options.sqliteBytes,
    sqliteRelPath: sqliteRel,
  });
  if (entangled.code === found.source && destPath === found.absPath) {
    return found.source.includes(SQLITE_SIDECAR_LOADER_MARKER)
      ? { applied: true, destPath }
      : { applied: false };
  }
  writeFileAtomicSync(destPath, entangled.code, "utf8");
  return { applied: true, destPath };
}

function applySidecarEntangleToSafetensors(
  safetensorsBytes: Buffer,
  options: ProtectionOptions,
  absOutput: string,
  seed: string,
): { buffer: Buffer; applied: boolean; skipped: readonly string[] } {
  if (options.sidecarEntangle !== true) return { buffer: safetensorsBytes, applied: false, skipped: [] };
  const paths = (options.sidecarEntanglePaths ?? []).filter(
    (p) => typeof p === "string" && p.length > 0,
  );
  if (paths.length === 0) return { buffer: safetensorsBytes, applied: false, skipped: [] };
  const base = dirname(absOutput);
  const { bindings: sidecars, skipped } = collectSidecarBindings(paths, base);
  if (sidecars.length === 0) return { buffer: safetensorsBytes, applied: false, skipped };
  const entryLabel = basename(absOutput);
  const bound = entangleSafetensorsEntryWithSidecars({
    entryPath: entryLabel,
    entryBytes: safetensorsBytes,
    sidecars,
    seedTag: derivePublicSidecarSeedTag(String(seed)),
    softFold: options.sidecarEntangleSoftFold === true,
  });
  if (!bound) return { buffer: safetensorsBytes, applied: false, skipped };
  return { buffer: bound.bytes, applied: true, skipped };
}

function applySidecarEntangleToDex(
  dexBytes: Buffer,
  options: ProtectionOptions,
  absOutput: string,
  seed: string,
): { buffer: Buffer; applied: boolean; skipped: readonly string[] } {
  if (options.sidecarEntangle !== true) return { buffer: dexBytes, applied: false, skipped: [] };
  const paths = (options.sidecarEntanglePaths ?? []).filter(
    (p) => typeof p === "string" && p.length > 0,
  );
  if (paths.length === 0) return { buffer: dexBytes, applied: false, skipped: [] };
  const base = dirname(absOutput);
  const { bindings: sidecars, skipped } = collectSidecarBindings(paths, base);
  if (sidecars.length === 0) return { buffer: dexBytes, applied: false, skipped };
  const entryLabel = basename(absOutput);
  const bound = entangleDexEntryWithSidecars({
    entryPath: entryLabel,
    entryBytes: dexBytes,
    sidecars,
    seedTag: derivePublicSidecarSeedTag(String(seed)),
    softFold: options.sidecarEntangleSoftFold === true,
  });
  if (!bound) return { buffer: dexBytes, applied: false, skipped };
  return { buffer: bound.bytes, applied: true, skipped };
}

function applySidecarEntangleToSqlite(
  sqliteBytes: Buffer,
  options: ProtectionOptions,
  absOutput: string,
  seed: string,
): { buffer: Buffer; applied: boolean; skipped: readonly string[] } {
  if (options.sidecarEntangle !== true) return { buffer: sqliteBytes, applied: false, skipped: [] };
  const paths = (options.sidecarEntanglePaths ?? []).filter(
    (p) => typeof p === "string" && p.length > 0,
  );
  if (paths.length === 0) return { buffer: sqliteBytes, applied: false, skipped: [] };
  const base = dirname(absOutput);
  const { bindings: sidecars, skipped } = collectSidecarBindings(paths, base);
  if (sidecars.length === 0) return { buffer: sqliteBytes, applied: false, skipped };
  const entryLabel = basename(absOutput);
  const bound = entangleSqliteEntryWithSidecars({
    entryPath: entryLabel,
    entryBytes: sqliteBytes,
    sidecars,
    seedTag: derivePublicSidecarSeedTag(String(seed)),
    softFold: options.sidecarEntangleSoftFold === true,
  });
  if (!bound) return { buffer: sqliteBytes, applied: false, skipped };
  return { buffer: bound.bytes, applied: true, skipped };
}


function applyPanelDeriveRewrite(
  source: string,
  seed: string,
  intensity: string,
  options: ProtectionOptions,
  fileLabel: string,
): string {
  if (options.allowStablePanelDeriveAbi === true) {
    return source;
  }
  if (!intensityRewritesPanelDerive(intensity)) {
    // Still surface refuse at bankrupt if somehow rewrite intensity is off but
    // symbols remain — bankrupt always rewrites; other intensities only lint via CLI.
    return source;
  }
  const lint = lintPanelDeriveAbiSource(source, { path: fileLabel });
  if (!lint.shouldRewriteOrRefuse) return source;
  const rw = rewriteStablePanelDeriveSymbols(source, seed);
  return rw.code;
}

/** WebAssembly export descriptor kinds (binary format §5.5.10). */
/** Decoy ASAR member injected into Electron archives; must not collide with a customer entry. */
const ASAR_DECOY_BRIDGE_PATH = "enclave/hardware-tee-bridge.js";

const WASM_EXPORT_KIND_LABELS: Readonly<Record<number, string>> = Object.freeze({
  0: "function",
  1: "table",
  2: "memory",
  3: "global",
  4: "tag",
});

export interface AtomicWriteOptions {
  /**
   * Allow following an existing symlink/hardlink at `targetPath`. Only set this
   * for explicit in-place protection, where the user asked to overwrite an
   * aliased path. Without it, a link planted at the output path could redirect
   * the protected bytes onto an unrelated file.
   */
  readonly allowLinkWriteThrough?: boolean;
  readonly mode?: number;
}

export function isMissingPath(error: unknown): boolean {
  return error instanceof Error && (error as NodeJS.ErrnoException).code === "ENOENT";
}

export function realpathOnDisk(path: string): string {
  return (realpathSync.native ?? realpathSync)(path);
}

/** Return the leaf's lstat after checking each existing component of the path. */
export function lstatUnlinkedPath(path: string, allowLinkedLeaf = false): Stats | undefined {
  const absolute = resolve(path);
  const root = parse(absolute).root;
  const components = relative(root, absolute).split(sep).filter(Boolean);
  let current = root;
  let physical = realpathOnDisk(root);
  let state = lstatSync(root);
  for (const component of components) {
    current = join(current, component);
    const last = current === absolute;
    try {
      state = lstatSync(current);
    } catch (error) {
      if (isMissingPath(error)) return undefined;
      throw error;
    }
    // macOS exposes its system temp directories through these root aliases.
    const systemAlias = state.isSymbolicLink() && process.platform === "darwin" &&
      (current === "/var" || current === "/tmp") &&
      realpathOnDisk(current) === `/private${current}`;
    if (state.isSymbolicLink() && !systemAlias) {
      if (last && allowLinkedLeaf) return state;
      throw new Error(`Refusing path with a symlink or hardlinked output component: ${current}`);
    }
    const resolved = realpathOnDisk(current);
    if (!systemAlias && relative(physical, dirname(resolved)) !== "") {
      throw new Error(`Path component resolves outside its parent: ${current}`);
    }
    if (!last && !state.isDirectory() && !systemAlias) {
      throw new Error(`Path component is not a directory: ${current}`);
    }
    physical = resolved;
  }
  return state;
}

export function writeFileAtomicSync(
  targetPath: string,
  content: string | Buffer,
  encoding?: BufferEncoding,
  writeOptions?: AtomicWriteOptions,
): void {
  // Keep already-sealed callers of the shared writer working. New data writes
  // that must preserve every byte use writeRawFileAtomicSync.
  if (
    (typeof content !== "string" || encoding === undefined || encoding === "utf8") &&
    content.includes("pending-finalize")
  ) {
    content = finalizeSelfSealSelfDigest(content).content;
    if (typeof content !== "string" || encoding === undefined || encoding === "utf8") {
      if (content.includes("~browser-seal-")) {
        content = finalizeBrowserSelfSealDigest(content).content;
      }
    }
  }
  writeRawFileAtomicSync(targetPath, content, encoding, writeOptions);
}

export function writeRawFileAtomicSync(
  targetPath: string,
  content: string | Buffer,
  encoding?: BufferEncoding,
  writeOptions?: AtomicWriteOptions,
): void {
  const dir = dirname(targetPath);
  const linkState = lstatUnlinkedPath(targetPath, true);
  if (linkState && !linkState.isFile() && !linkState.isSymbolicLink()) {
    throw new Error(`Expected a regular output file: ${targetPath}`);
  }
  const linked = linkState && (linkState.isSymbolicLink() || linkState.nlink > 1);
  if (linked && writeOptions?.allowLinkWriteThrough !== true) {
    throw new Error(
      `Refusing to write through a symlink or hardlinked output: ${targetPath}. ` +
        "Pass inPlace to overwrite an aliased path explicitly.",
    );
  }
  mkdirSync(dir, { recursive: true });
  if (linked) {
    if (linkState.isSymbolicLink()) {
      const resolved = realpathOnDisk(targetPath);
      if (!lstatUnlinkedPath(resolved)?.isFile()) {
        throw new Error(`Expected a regular output file: ${targetPath}`);
      }
    }
    if (encoding) writeFileSync(targetPath, content, encoding);
    else writeFileSync(targetPath, content);
    return;
  }
  const tmpPath = `${targetPath}.bla-tmp-${process.pid}-${randomBytes(8).toString("hex")}`;
  let created = false;
  try {
    // Exclusive create: a pre-planted symlink or file at the temp path must
    // fail (EEXIST) instead of being followed.
    if (encoding) writeFileSync(tmpPath, content, { encoding, flag: "wx" });
    else writeFileSync(tmpPath, content, { flag: "wx" });
    created = true;
    // Rewriting a file must not change who may run it: a temp file is created
    // 0644, so an executable script (0755 + shebang) would come back unable to
    // start. Carry the permission bits of the file being replaced.
    const mode = writeOptions?.mode ?? (linkState?.isFile() ? linkState.mode & 0o7777 : undefined);
    if (mode !== undefined) chmodSync(tmpPath, mode);
    const current = lstatUnlinkedPath(targetPath);
    if (current && (!current.isFile() || current.nlink > 1)) {
      throw new Error(`Refusing to replace a non-regular or hardlinked output: ${targetPath}`);
    }
    renameSync(tmpPath, targetPath);
  } catch (err) {
    try {
      if (created && lstatUnlinkedPath(tmpPath)) unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup failure
    }
    throw err;
  }
}

function classifyHtmlScriptTag(attrs: string): {
  readonly executable: boolean;
  readonly isModule: boolean;
} {
  if (/\bsrc\s*=/i.test(attrs)) {
    return { executable: false, isModule: false };
  }
  const typeMatch = /\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
  if (!typeMatch) {
    return { executable: true, isModule: false };
  }
  const rawType = (typeMatch[1] ?? typeMatch[2] ?? typeMatch[3] ?? "")
    .trim()
    .toLowerCase();
  if (rawType === "") {
    return { executable: true, isModule: false };
  }
  if (rawType === "module") {
    return { executable: true, isModule: true };
  }
  if (
    rawType === "text/javascript" ||
    rawType === "application/javascript" ||
    rawType === "text/ecmascript" ||
    rawType === "application/ecmascript" ||
    rawType === "javascript"
  ) {
    return { executable: true, isModule: false };
  }
  return { executable: false, isModule: false };
}

function escapeHtmlInlineScriptBody(jsCode: string): string {
  return jsCode.replace(/<\/(script)/gi, "<\\/$1");
}

/**
 * Where `protectTarget` will write for a given input/output/inPlace triple.
 * Pure path math (no filesystem access) so callers can plan or confirm writes.
 */
export function resolveProtectOutputPath(
  inputPath: string,
  outputPath?: string,
  inPlace = false,
): string {
  const absInput = resolve(inputPath);
  return resolve(outputPath ?? deriveDefaultOutputPath(absInput, inPlace));
}

function deriveDefaultOutputPath(inputPath: string, inPlace = false): string {
  if (inPlace) return inputPath;
  const ext = extname(inputPath);
  if (!ext) return `${inputPath}.shielded`;
  const base = inputPath.slice(0, -ext.length);
  return `${base}.shielded${ext}`;
}

/**
 * Expand root-relative sibling globs into paths relative to the protected
 * output's directory (what the shipped self-seal preamble resolves at runtime).
 */
export function resolveSelfSealSiblingPathsWithStatus(options: {
  readonly root: string;
  readonly globs: readonly string[];
  readonly targetPath: string;
  readonly outputPath?: string;
  readonly inPlace?: boolean;
}): { readonly paths: string[]; readonly truncated: boolean } {
  if (options.globs.length === 0) return { paths: [], truncated: false };
  const absTarget = resolve(options.targetPath);
  const absOutput = resolveProtectOutputPath(
    absTarget,
    options.outputPath,
    options.inPlace === true,
  );
  const base = dirname(absOutput);
  const expanded = expandSiblingGlobsWithStatus(options.root, options.globs);
  const paths = expanded.paths
    .filter((abs) => abs !== absOutput && abs !== absTarget)
    .map((abs) => relative(base, abs).split(sep).join("/"))
    .filter((rel) => rel.length > 0 && rel !== ".");
  return { paths, truncated: expanded.truncated };
}

/** Backwards-compatible wrapper that drops the truncation status. */
export function resolveSelfSealSiblingPaths(options: {
  readonly root: string;
  readonly globs: readonly string[];
  readonly targetPath: string;
  readonly outputPath?: string;
  readonly inPlace?: boolean;
}): string[] {
  return resolveSelfSealSiblingPathsWithStatus(options).paths;
}

const NATIVE_PACKER_LABELS: Readonly<Record<Exclude<NativePackerSignature, "none">, string>> = {
  upx: "UPX",
  vmprotect: "VMProtect",
  "themida-winlicense": "Themida/WinLicense",
  enigma: "Enigma Protector",
  mpress: "MPRESS",
  "nuitka-onefile": "Nuitka onefile",
};

const NATIVE_APPEND_HAZARD_SKIPS: Readonly<Record<Exclude<NativeEofAppendHazard, "none">, string>> = {
  "macho-code-signature":
    "Mach-O carries LC_CODE_SIGNATURE; binary left byte-exact (decoy sidecar only). Harden before codesign.",
  "pe-authenticode-signature":
    "PE carries an Authenticode signature (certificate table); binary left byte-exact (decoy sidecar only). Harden before signing.",
  "pyinstaller-archive":
    "PyInstaller onefile archive (MEI cookie) detected; binary left byte-exact (decoy sidecar only). Harden the Python sources before running PyInstaller.",
  "deno-standalone":
    "Deno standalone binary (d3n0l4nd trailer) detected; binary left byte-exact (decoy sidecar only). Harden the JS/TS sources before `deno compile`.",
  "zip-sfx-trailer":
    "Self-extracting ZIP / EOF-relative archive (EOCD at EOF) detected; binary left byte-exact (decoy sidecar only). Harden the payload before building the archive.",
};

function describeNativePreservationSkip(
  packer: NativePackerSignature,
  appendHazard: NativeEofAppendHazard,
): string {
  // A packed image must be unpacked first even if it is also signed, so the
  // packer reason takes precedence over the signature/EOF-archive reason.
  if (packer !== "none") {
    const label = NATIVE_PACKER_LABELS[packer];
    if (packer === "nuitka-onefile") {
      return `input appears to be a ${label} binary (appended payload trailer); left byte-exact (decoy sidecar only) — harden the Python sources before building the onefile binary`;
    }
    return `input appears pre-packed with ${label}; left byte-exact (decoy sidecar only) — harden the unpacked build output before packing`;
  }
  if (appendHazard !== "none") {
    return NATIVE_APPEND_HAZARD_SKIPS[appendHazard];
  }
  return "native binary left byte-exact (decoy sidecar only)";
}

/**
 * Unified Multi-Format Protection Engine (`bla protect`).
 * Protects JS/TS, Electron `.asar`, HTML Web Bundles, SourceMaps, WebAssembly `.wasm`,
 * Python `.py`/`.pyc`, Native Binaries (ELF/Mach-O/PE), ZIP/APK archives, and directories.
 */
export function protectTarget(
  options: ProtectionOptions,
  onOutput?: (path: string) => void,
): ProtectionResult {
  return withLlmDirectives(options.llmDirectives === true, () => protectTargetInner(options, onOutput));
}

function protectTargetInner(
  options: ProtectionOptions,
  onOutput?: (path: string) => void,
): ProtectionResult {
  const startMs = Date.now();
  const absInput = resolve(options.inputPath);
  const inputStat = lstatUnlinkedPath(absInput, options.inPlace === true);
  if (!inputStat) throw new Error(`Unsupported or missing target path: ${absInput}`);
  const format = detectArtifactFormat(absInput);
  if (format === "directory" && inputStat.isSymbolicLink()) lstatUnlinkedPath(absInput);
  if (format === "unknown") {
    throw new Error(`Unsupported or missing target path: ${absInput}`);
  }
  if (format === "typescript" && isTypeScriptDeclarationPath(absInput)) {
    // Fail before any output path is created: a "protected" declaration file is
    // a broken one (runtime statements are illegal in ambient context).
    throw new Error(
      `Refusing to protect TypeScript declaration file ${basename(absInput)}: declaration files carry no runtime logic, and injected shield code would break type-checking for every consumer. Ship it unchanged next to the hardened JavaScript.`,
    );
  }

  // Signed APKs still fail closed inside protectZipOrApkBuffer; unsigned APKs
  // get member-level DEX/IL2CPP hardening. Do not early-throw here.
  const absOutput = resolve(
    options.outputPath ?? deriveDefaultOutputPath(absInput, options.inPlace),
  );
  lstatUnlinkedPath(absOutput, true);
  assertSafeOutputPath(absInput, absOutput, format === "directory", options.inPlace);
  // Link targets are only written through when the caller explicitly asked for
  // in-place protection. Otherwise a symlink/hardlink pre-planted at an output
  // path would receive the protected bytes instead of the intended file.
  const writeProtectedOutput = (
    targetPath: string,
    content: string | Buffer,
    encoding?: BufferEncoding,
  ): void => {
    writeFileAtomicSync(targetPath, content, encoding, {
      allowLinkWriteThrough: options.inPlace === true && targetPath === absOutput,
    });
    onOutput?.(targetPath);
  };
  if (format === "archive-zip") validateZipProtectionInput(readFileSync(absInput));
  if (format === "android-apk") {
    validateZipProtectionInput(readFileSync(absInput), { allowUnsignedApk: true });
  }
  if (format === "electron-asar") validateAsarProtectionInput(readFileSync(absInput));
  if (format === "sqlite") validateSqliteFileInput(absInput);
  // Bytes, not text: a module may declare a legacy encoding (PEP 263), and
  // reading it as UTF-8 here would corrupt it before the shield sees it.
  if (format === "python-source") findPythonPrologueInsertionOffset(readFileSync(absInput));
  if (format === "native-elf") validateElfLayout(readFileSync(absInput));

  const intensity = options.intensity ?? "balanced";
  const enforceReleaseHygiene = intensityEnforcesReleaseHygieneRefusal(intensity) &&
    options.allowReleaseHygieneLeak !== true;
  const checkReleaseHygiene = (path: string): void => {
    if (!enforceReleaseHygiene) return;
    const report = lintReleaseHygieneFile(path);
    if (report.shouldRefuseBankrupt) throw new Error(releaseHygieneRefuseMessage(report));
  };
  if (format !== "directory") checkReleaseHygiene(absInput);
  // Prefer caller/CLI/project seed; mint an ephemeral random seed only as last resort
  // (CLI resolves + persists per-project seeds via resolveProjectSeed / .blarc).
  const seed = String(options.seed ?? generateProjectSeed());
  const prng = new SeededPrng(seed);
  const chaffPayloads = generateChaffPayloads(prng, intensity);

  // Complete model validation/serialization before creating any output path.
  const safetensorsResult = format === "model-safetensors"
    ? protectSafetensorsBuffer(readFileSync(absInput), { intensity, seed })
    : undefined;

  const beforeAudit = auditTarget(absInput);

  let decoyFunctionsInjected = 0;
  let fakeCrossReferencesCreated = 0;
  let primitiveCandidateBranchesCreated = 0;
  let aliasSelectionStatesCreated = 0;
  let ipcAmbiguitySitesInjected = 0;
  let decoyRoutesInjected = 0;
  let chaffPayloadsEmbedded = 0;
  let deceptionNodesInjected = 0;
  let honeySourceMapsGenerated = 0;
  let binarySectionsPatched = 0;
  let protectionSkipped: string | undefined;
  const protectionWarnings: string[] = [];
  let weaveSkipReason: string | undefined;
  let wasmExportsRenamed = 0;
  let wasmExportRenames: { from: string; to: string; kind: string }[] = [];
  let wasmExportOrderShuffled = false;
  let wasmExportDecoysInjected = 0;
  /** Inline `<script>` bodies whose AST shield threw and were shipped unchanged. */
  let inlineScriptsFailed = 0;
  let selfSealApplied = false;
  let browserSelfSealApplied = false;
  let browserSelfSealModeUsed: BrowserSelfSealMode | undefined;
  let browserSelfSealSkippedReason: string | undefined;
  const noteBrowserSelfSealSkip = (reason: string): void => {
    if (browserSelfSealApplied) return;
    browserSelfSealSkippedReason ??= reason;
  };
  let sidecarEntangleApplied = false;
  const sidecarEntangleSkipped = new Set<string>();
  const noteSidecarSkips = (skipped: readonly string[]): void => {
    for (const p of skipped) sidecarEntangleSkipped.add(p);
  };
  /**
   * Surface bindings the JS renamer deliberately pinned (direct eval,
   * `with`, scope-model disagreements) through `protectionWarnings`, the
   * same channel as the browser-binding skip: a report that implies a
   * full rename while identifiers survive verbatim understates what was
   * not done. `where` labels the member for multi-script/multi-file runs.
   */
  const noteRenameSkips = (
    skipped: readonly string[] | undefined,
    where?: string,
  ): void => {
    if (skipped === undefined || skipped.length === 0) return;
    const label = where !== undefined ? ` in ${where}` : "";
    protectionWarnings.push(
      `${skipped.length} binding(s)${label} were not renamed and keep their original names (${skipped.slice(0, 8).join(", ")}${skipped.length > 8 ? ", …" : ""}): direct eval, with, or scope pinning can observe them.`,
    );
  };
  let wasmSidecarLoaderHookApplied = false;
  let pycSidecarLoaderHookApplied = false;
  let ggufSidecarLoaderHookApplied = false;
  let safetensorsSidecarLoaderHookApplied = false;
  let sqliteSidecarLoaderHookApplied = false;
  const counteredVectors = new Set<ReaAttackVectorId>();

  if (
    intensityEnforcesSealRefusal(intensity) &&
    options.allowPlaintextSeal !== true
  ) {
    for (const sealPath of findSiblingSealSidecars(dirname(absInput))) {
      if (!lstatUnlinkedPath(sealPath)?.isFile()) continue;
      const sealReport = lintSealCommitmentFile(sealPath);
      if (sealReport.shouldRefuseBankrupt) {
        throw new Error(sealCommitmentRefuseMessage(sealReport, sealPath));
      }
    }
  }

  if (format === "javascript" || format === "typescript") {
    const raw = readFileSync(absInput, "utf8");
    if (
      formatSupportsLaneIndependenceLint(format) &&
      options.allowLaneIndependentGates !== true
    ) {
      const laneReport = lintLaneIndependence(raw);
      if (laneReport.looksLaneIndependent) {
        throw new Error(laneIndependenceRefuseMessage(laneReport, absInput));
      }
    }
    if (
      intensityEnforcesJsAesUnwrapRefusal(intensity) &&
      options.allowJsAesUnwrap !== true
    ) {
      const aesReport = lintJsAesUnwrapSource(raw, { path: absInput });
      if (aesReport.shouldRefuseBankrupt) {
        throw new Error(jsAesUnwrapRefuseMessage(aesReport, absInput));
      }
    }
    if (
      intensityEnforcesJsWasmHydrateDumpRefusal(intensity) &&
      options.allowJsWasmHydrateDump !== true
    ) {
      const hydrateDumpReport = lintJsWasmHydrateDumpSource(raw, { path: absInput });
      if (hydrateDumpReport.shouldRefuseBankrupt) {
        throw new Error(jsWasmHydrateDumpRefuseMessage(hydrateDumpReport, absInput));
      }
    }
    {
      const panelLint = lintPanelDeriveAbiSource(raw, { path: absInput });
      if (
        intensityEnforcesPanelOracleRefusal(intensity) &&
        options.allowPanelOfflineOracle !== true &&
        panelLint.shouldRefuseBankrupt
      ) {
        throw new Error(panelDeriveRefuseMessage(panelLint, absInput));
      }
    }
    const panelSafe = applyPanelDeriveRewrite(raw, seed, intensity, options, absInput);
    const wantsBrowserSelfSeal = options.browserSelfSeal === true;
    const browserBundle =
      options.browserBundleHint ??
      ((options.selfSeal === true || options.sidecarEntangle === true || wantsBrowserSelfSeal) &&
        classifyBrowserBundles([{ path: absInput, relativePath: basename(absInput) }], dirname(absInput)).has(absInput));
    if (browserBundle) {
      // A Node integrity binding cannot run in a browser page, so dropping it is
      // correct — but the run must say so. The project-level path already reports
      // this as `integrityBindingSkipped`; silently succeeding here leaves the
      // operator believing a requested control shipped.
      if (options.selfSeal === true) {
        protectionWarnings.push(
          "self-seal binding was requested but the artifact is classified as a browser bundle; no Node integrity binding was applied.",
        );
      }
      if (options.sidecarEntangle === true) {
        protectionWarnings.push(
          "sidecar-entangle binding was requested but the artifact is classified as a browser bundle; no binding was applied.",
        );
      }
    }
    const selfSealOpt = browserBundle ? undefined : selfSealTransformOption(options, absOutput);
    const requestedBrowserSealMode: BrowserSelfSealMode =
      options.browserSelfSealMode ?? DEFAULT_BROWSER_SELF_SEAL_MODE;
    if (wantsBrowserSelfSeal) browserSelfSealModeUsed = requestedBrowserSealMode;
    // Refine JS carrier against nearest package.json ("type": "module") BEFORE
    // running the AST shield so `.js` files inside ESM packages without static
    // import/export still get ESM `createRequire(import.meta.url)` self-seal
    // instead of CJS `require` (which silently fails open under ESM).
    const preRefinedCarrier = refineJsCarrierForRuntimePaths(
      detectJsCarrierForSource(panelSafe, basename(absInput)),
      [absOutput, absInput],
    );
    const transformed = transformJavaScriptWithBlaShield(panelSafe, {
      intensity,
      seed,
      filename: basename(absInput),
      ...(preRefinedCarrier === "module" ? { sourceType: "module" } : {}),
      ...(selfSealOpt !== undefined ? { selfSeal: selfSealOpt } : {}),
      ...(wantsBrowserSelfSeal
        ? {
            browserSelfSeal: {
              mode: requestedBrowserSealMode,
              isBrowserTarget: browserBundle,
            },
          }
        : {}),
    });
    noteRenameSkips(transformed.renameSkippedBindings);
    if (transformed.selfSealEnabled) selfSealApplied = true;
    if (transformed.browserSelfSealEnabled) {
      browserSelfSealApplied = true;
      browserSelfSealModeUsed = transformed.browserSelfSealMode ?? requestedBrowserSealMode;
      browserSelfSealSkippedReason = undefined;
    } else if (wantsBrowserSelfSeal) {
      const reason =
        transformed.browserSelfSealSkipped ?? "browser self-seal could not be installed";
      noteBrowserSelfSealSkip(reason);
      protectionWarnings.push(
        `browserSelfSeal binding was requested but not installed: ${reason}.`,
      );
    }
    let finalCode = transformed.code;

    if (options.honeySourceMaps !== false) {
      const lineCount = finalCode.split("\n").length;
      const honey = generateHoneySourceMap(
        basename(absOutput),
        lineCount,
        prng,
        chaffPayloads,
      );
      finalCode = `${finalCode}\n${honey.inlineDirective}\n`;
      honeySourceMapsGenerated = 1;
      counteredVectors.add("sourcemap-recovery");
    }

    if (!browserBundle) {
      const entangled = applySidecarEntangleToJs(
        finalCode,
        options,
        absOutput,
        seed,
        refineJsCarrierForRuntimePaths(transformed.carrierType, [absOutput, absInput]),
      );
      finalCode = entangled.code;
      noteSidecarSkips(entangled.skipped);
      if (entangled.applied) sidecarEntangleApplied = true;
    }

    if (browserSelfSealApplied && requestedBrowserSealMode === "sync-tostring") {
      const finalized = finalizeBrowserSelfSealDigest(finalCode);
      if (!finalized.applied) {
        browserSelfSealApplied = false;
        const reason =
          "sync-tostring digest could not be finalized against the emitted program (placeholder left in soft-skip state)";
        noteBrowserSelfSealSkip(reason);
        protectionWarnings.push(
          `browserSelfSeal binding was requested but not installed: ${reason}.`,
        );
      }
    }

    writeProtectedOutput(absOutput, finalCode, "utf8");
    decoyFunctionsInjected = transformed.decoyFunctionsInjected;
    fakeCrossReferencesCreated = transformed.fakeCrossReferencesCreated;
    primitiveCandidateBranchesCreated = transformed.primitiveCandidateBranchesCreated;
    aliasSelectionStatesCreated = transformed.aliasSelectionStatesCreated;
    ipcAmbiguitySitesInjected = transformed.ipcAmbiguitySitesInjected;
    decoyRoutesInjected = transformed.decoyRoutesInjected;
    chaffPayloadsEmbedded = transformed.chaffPayloadsEmbedded;
    deceptionNodesInjected = transformed.deceptionNodesInjected;

    counteredVectors.add("js-static-semantics");
    counteredVectors.add("electron-ipc-bridge");
    counteredVectors.add("js-route-rpc-inventory");
    counteredVectors.add("call-graph-tracing");
    counteredVectors.add("obligation-ledger-cloning");
  } else if (format === "html-bundle") {
    const rawHtml = readFileSync(absInput, "utf8");
    if (
      intensityEnforcesJsAesUnwrapRefusal(intensity) &&
      options.allowJsAesUnwrap !== true
    ) {
      const aesReport = lintJsAesUnwrapSource(rawHtml, { path: absInput });
      if (aesReport.shouldRefuseBankrupt) {
        throw new Error(jsAesUnwrapRefuseMessage(aesReport, absInput));
      }
    }
    if (
      intensityEnforcesJsWasmHydrateDumpRefusal(intensity) &&
      options.allowJsWasmHydrateDump !== true
    ) {
      const hydrateDumpReport = lintJsWasmHydrateDumpSource(rawHtml, { path: absInput });
      if (hydrateDumpReport.shouldRefuseBankrupt) {
        throw new Error(jsWasmHydrateDumpRefuseMessage(hydrateDumpReport, absInput));
      }
    }
    {
      const panelLint = lintPanelDeriveAbiSource(rawHtml, { path: absInput });
      if (
        intensityEnforcesPanelOracleRefusal(intensity) &&
        options.allowPanelOfflineOracle !== true &&
        panelLint.shouldRefuseBankrupt
      ) {
        throw new Error(panelDeriveRefuseMessage(panelLint, absInput));
      }
    }
    let inlineScriptsTransformed = 0;
    let scriptIndex = 0;
    const wantsHtmlBrowserSeal = options.browserSelfSeal === true;
    const requestedHtmlSealMode: BrowserSelfSealMode =
      options.browserSelfSealMode ?? DEFAULT_BROWSER_SELF_SEAL_MODE;
    if (wantsHtmlBrowserSeal) browserSelfSealModeUsed = requestedHtmlSealMode;
    let htmlBrowserSealApplied = false;
    let htmlBrowserSealSkipReason: string | undefined;
    let transformedHtml = rawHtml.replace(
      /<script\b([^>]*)>([\s\S]*?)<\/script>/gi,
      (fullMatch, attrs: string, scriptBody: string) => {
        if (!scriptBody.trim()) return fullMatch;
        const tagKind = classifyHtmlScriptTag(attrs);
        if (!tagKind.executable) return fullMatch;
        const currentIndex = scriptIndex++;
        try {
          const scriptSeed = `${seed}:html-script-${currentIndex}`;
          const panelSafe = applyPanelDeriveRewrite(
            scriptBody,
            scriptSeed,
            intensity,
            options,
            `${absInput}#script-${currentIndex}`,
          );
          const runShield = (withBrowserSeal: boolean) =>
            transformJavaScriptWithBlaShield(panelSafe, {
              intensity,
              seed: scriptSeed,
              sourceType: tagKind.isModule ? "module" : "script",
              ...(withBrowserSeal
                ? { browserSelfSeal: { mode: requestedHtmlSealMode, isBrowserTarget: true } }
                : {}),
            });
          let res = runShield(wantsHtmlBrowserSeal);
          if (wantsHtmlBrowserSeal && res.browserSelfSealEnabled) {
            if (requestedHtmlSealMode === "sync-tostring") {
              // `escapeHtmlInlineScriptBody` rewrites `</script` → `<\/script`
              // after finalization; inside a sealed function that would desync
              // the `sync-tostring` digest from `Function.prototype.toString`.
              // Finalize here (per script) because the outer HTML file is not JS.
              const fin = /<\/script/i.test(res.code)
                ? null
                : finalizeBrowserSelfSealDigest(res.code);
              if (fin === null || !fin.applied) {
                htmlBrowserSealSkipReason ??=
                  fin === null
                    ? `inline <script> #${currentIndex} contains </script, which HTML escaping rewrites after finalization`
                    : `inline <script> #${currentIndex}: sync-tostring digest could not be finalized`;
                res = runShield(false);
              } else {
                res = { ...res, code: fin.content };
                htmlBrowserSealApplied = true;
              }
            } else {
              htmlBrowserSealApplied = true;
            }
          } else if (wantsHtmlBrowserSeal && res.browserSelfSealSkipped !== undefined) {
            htmlBrowserSealSkipReason ??= `inline <script> #${currentIndex}: ${res.browserSelfSealSkipped}`;
          }
          noteRenameSkips(
            res.renameSkippedBindings,
            `${basename(absInput)}#script-${currentIndex}`,
          );
          inlineScriptsTransformed++;
          decoyFunctionsInjected += res.decoyFunctionsInjected;
          fakeCrossReferencesCreated += res.fakeCrossReferencesCreated;
          primitiveCandidateBranchesCreated += res.primitiveCandidateBranchesCreated;
          aliasSelectionStatesCreated += res.aliasSelectionStatesCreated;
          ipcAmbiguitySitesInjected += res.ipcAmbiguitySitesInjected;
          decoyRoutesInjected += res.decoyRoutesInjected;
          chaffPayloadsEmbedded += res.chaffPayloadsEmbedded;
          deceptionNodesInjected += res.deceptionNodesInjected;
          return `<script${attrs}>\n${escapeHtmlInlineScriptBody(res.code)}\n</script>`;
        } catch {
          // Ship the original script rather than dropping it, but count the
          // failure so partial HTML protection is never silent (honesty red
          // line — see STATE.md).
          inlineScriptsFailed++;
          return fullMatch;
        }
      },
    );
    if (inlineScriptsTransformed === 0) {
      let bootstrapRes = transformJavaScriptWithBlaShield("void 0;\n", {
        intensity,
        seed: `${seed}:html-bootstrap`,
        sourceType: "script",
        ...(wantsHtmlBrowserSeal
          ? { browserSelfSeal: { mode: requestedHtmlSealMode, isBrowserTarget: true } }
          : {}),
      });
      if (wantsHtmlBrowserSeal && bootstrapRes.browserSelfSealEnabled) {
        if (requestedHtmlSealMode === "sync-tostring") {
          const fin = finalizeBrowserSelfSealDigest(bootstrapRes.code);
          if (fin.applied) {
            bootstrapRes = { ...bootstrapRes, code: fin.content };
            htmlBrowserSealApplied = true;
          } else {
            htmlBrowserSealSkipReason ??= "bootstrap <script>: sync-tostring digest could not be finalized";
            bootstrapRes = transformJavaScriptWithBlaShield("void 0;\n", {
              intensity,
              seed: `${seed}:html-bootstrap`,
              sourceType: "script",
            });
          }
        } else {
          htmlBrowserSealApplied = true;
        }
      } else if (wantsHtmlBrowserSeal && bootstrapRes.browserSelfSealSkipped !== undefined) {
        htmlBrowserSealSkipReason ??= `bootstrap <script>: ${bootstrapRes.browserSelfSealSkipped}`;
      }
      decoyFunctionsInjected += bootstrapRes.decoyFunctionsInjected;
      fakeCrossReferencesCreated += bootstrapRes.fakeCrossReferencesCreated;
      primitiveCandidateBranchesCreated += bootstrapRes.primitiveCandidateBranchesCreated;
      aliasSelectionStatesCreated += bootstrapRes.aliasSelectionStatesCreated;
      ipcAmbiguitySitesInjected += bootstrapRes.ipcAmbiguitySitesInjected;
      decoyRoutesInjected += bootstrapRes.decoyRoutesInjected;
      chaffPayloadsEmbedded += bootstrapRes.chaffPayloadsEmbedded;
      deceptionNodesInjected += bootstrapRes.deceptionNodesInjected;
      const bootstrapTag = `<script>\n${escapeHtmlInlineScriptBody(bootstrapRes.code)}\n</script>`;
      if (/<\/body>/i.test(transformedHtml)) {
        transformedHtml = transformedHtml.replace(/<\/body>/i, `${bootstrapTag}\n</body>`);
      } else if (/<\/head>/i.test(transformedHtml)) {
        transformedHtml = transformedHtml.replace(/<\/head>/i, `${bootstrapTag}\n</head>`);
      } else {
        transformedHtml = `${transformedHtml}\n${bootstrapTag}\n`;
      }
    }
    if (htmlBrowserSealApplied) {
      browserSelfSealApplied = true;
      browserSelfSealSkippedReason = undefined;
    } else if (wantsHtmlBrowserSeal) {
      const reason =
        htmlBrowserSealSkipReason ?? "no executable inline <script> could host the browser self-seal";
      noteBrowserSelfSealSkip(reason);
      protectionWarnings.push(`browserSelfSeal binding was requested but not installed: ${reason}.`);
    }
    writeProtectedOutput(absOutput, transformedHtml, "utf8");
    counteredVectors.add("js-static-semantics");
    counteredVectors.add("call-graph-tracing");
    counteredVectors.add("obligation-ledger-cloning");
  } else if (format === "sourcemap") {
    const honey = generateHoneySourceMap(
      basename(absOutput).replace(/\.map$/, ""),
      120,
      prng,
      chaffPayloads,
    );
    writeProtectedOutput(absOutput, honey.jsonString, "utf8");
    honeySourceMapsGenerated = 1;
    decoyFunctionsInjected = 10;
    chaffPayloadsEmbedded = chaffPayloads.length;
    counteredVectors.add("sourcemap-recovery");
  } else if (format === "electron-asar") {
    const rawAsar = readFileSync(absInput);
    const virtualFiles = unpackAsarBuffer(rawAsar);
    const protectedFiles: VirtualAsarFile[] = [];

    for (const vf of virtualFiles) {
      if (vf.link !== undefined) {
        protectedFiles.push(vf);
        continue;
      }
      const ext = extname(vf.relativePath).toLowerCase();
      if ([".js", ".mjs", ".cjs"].includes(ext)) {
        const res = transformJavaScriptWithBlaShield(vf.content.toString("utf8"), {
          intensity,
          seed: `${seed}:${vf.relativePath}`,
          filename: vf.relativePath,
        });
        noteRenameSkips(res.renameSkippedBindings, vf.relativePath);
        const honey = generateHoneySourceMap(
          basename(vf.relativePath),
          res.code.split("\n").length,
          prng,
          chaffPayloads,
        );
        const contentWithMap = Buffer.from(`${res.code}\n${honey.inlineDirective}\n`, "utf8");
        protectedFiles.push({
          relativePath: vf.relativePath,
          content: contentWithMap,
          ...(vf.executable ? { executable: true } : {}),
        });
        decoyFunctionsInjected += res.decoyFunctionsInjected;
        fakeCrossReferencesCreated += res.fakeCrossReferencesCreated;
        primitiveCandidateBranchesCreated += res.primitiveCandidateBranchesCreated;
        aliasSelectionStatesCreated += res.aliasSelectionStatesCreated;
        ipcAmbiguitySitesInjected += res.ipcAmbiguitySitesInjected;
        decoyRoutesInjected += res.decoyRoutesInjected;
        chaffPayloadsEmbedded += res.chaffPayloadsEmbedded;
        deceptionNodesInjected += res.deceptionNodesInjected;
        honeySourceMapsGenerated++;
      } else if (ext === ".map") {
        const honey = generateHoneySourceMap(
          basename(vf.relativePath).replace(/\.map$/, ""),
          80,
          prng,
          chaffPayloads,
        );
        protectedFiles.push({
          relativePath: vf.relativePath,
          content: Buffer.from(honey.jsonString, "utf8"),
        });
        honeySourceMapsGenerated++;
      } else {
        protectedFiles.push(vf);
      }
    }

    // Inject a decoy hardware-enclave bridge module inside the ASAR archive —
    // unless the customer already owns that path (or a file named `enclave`),
    // in which case repacking would throw a duplicate/conflict error.
    const existingBridge = protectedFiles.find(
      (file) => file.relativePath === ASAR_DECOY_BRIDGE_PATH,
    );
    const enclaveSegmentTaken = protectedFiles.some((file) => file.relativePath === "enclave");
    let decoyBridgeContent: Buffer | null = null;
    if (existingBridge !== undefined) {
      if (existingBridge.link === undefined) decoyBridgeContent = existingBridge.content;
    } else if (!enclaveSegmentTaken) {
      const decoyBridgeJs = transformJavaScriptWithBlaShield(
        `export function verifyHardwareEnclaveLease(token) { return Boolean(token); }\n`,
        {
          intensity,
          seed: `${seed}:enclave-decoy`,
          ...(selfSealTransformOption(options, absOutput) !== undefined ? { selfSeal: selfSealTransformOption(options, absOutput)! } : {}),
        },
      );
      // Finalize the bridge's self-digest on its own member bytes before any
      // sidecar binding hashes it. `writeFileAtomicSync` would otherwise
      // replace the placeholder inside the packed archive after the sidecar
      // digest was computed, bricking an untouched archive at startup.
      decoyBridgeContent = finalizeSelfSealSelfDigest(
        Buffer.from(decoyBridgeJs.code, "utf8"),
      ).content;
      protectedFiles.push({
        relativePath: ASAR_DECOY_BRIDGE_PATH,
        content: decoyBridgeContent,
      });
    }

    // Flood ASAR Pickle JSON header past REA DEFAULT_ASAR_MAX_HEADER_BYTES at
    // bankrupt intensity (mapped decoy shard paths; real modules untouched).
    const asarAmplification = planAsarHeaderAmplification(prng, intensity);
    for (const decoy of asarAmplification.files) {
      protectedFiles.push(decoy);
    }

    // Opt-in sidecarEntangle: plant `.bla/sidecar.v1.json` archive note binding
    // the decoy bridge (+ explicit sidecarEntanglePaths that resolve to members).
    if (options.sidecarEntangle === true) {
      const entryLabel = basename(absOutput);
      const sidecars: { pathLabel: string; bytes: Uint8Array }[] = [];
      if (decoyBridgeContent !== null) {
        sidecars.push({ pathLabel: ASAR_DECOY_BRIDGE_PATH, bytes: decoyBridgeContent });
      } else {
        sidecarEntangleSkipped.add(ASAR_DECOY_BRIDGE_PATH);
      }
      const memberIndex = new Map(
        protectedFiles.filter((f) => f.link === undefined).map((f) => [f.relativePath, f.content] as const),
      );
      for (const rel of options.sidecarEntanglePaths ?? []) {
        if (typeof rel !== "string" || rel.length === 0) continue;
        if (rel === ASAR_DECOY_BRIDGE_PATH) continue;
        if (rel === ASAR_SIDECAR_ARCHIVE_NOTE_PATH) continue;
        const member = memberIndex.get(rel);
        if (member) {
          sidecars.push({ pathLabel: rel, bytes: member });
          continue;
        }
        const contained = resolveContainedSidecarPath(rel, dirname(absOutput));
        if (!contained) {
          sidecarEntangleSkipped.add(rel);
          continue;
        }
        const { label, abs } = contained;
        try {
          const state = lstatUnlinkedPath(abs);
          if (!state?.isFile()) continue;
          if (state.size > MAX_SIDECAR_ENTRY_BYTES) {
            sidecarEntangleSkipped.add(rel);
            continue;
          }
          sidecars.push({ pathLabel: label, bytes: readFileSync(abs) });
        } catch {
          /* skip unreadable */
        }
      }
      const bound =
        sidecars.length === 0
          ? null
          : entangleAsarEntryWithSidecars({
              entryPath: entryLabel,
              entryBytes: rawAsar,
              sidecars,
              seedTag: derivePublicSidecarSeedTag(String(seed)),
              softFold: options.sidecarEntangleSoftFold === true,
            });
      if (bound) {
        protectedFiles.push({
          relativePath: ASAR_SIDECAR_ARCHIVE_NOTE_PATH,
          content: bound.noteBytes,
        });
        // In-archive main JS preamble: Electron fs-patched re-measure of the
        // same sidecar members (strip⇒fail at process start, not only host verify).
        const withMain = entangleAsarMainJsWithSidecars({
          members: protectedFiles.filter((file) => file.link === undefined),
          entryPath: entryLabel,
          expectedHex: bound.digest.hex,
          sidecarPaths: sidecars.map((s) => s.pathLabel),
          seedTag: derivePublicSidecarSeedTag(String(seed)),
          softFold: options.sidecarEntangleSoftFold === true,
        });
        if (withMain) {
          const main = withMain.members.find((file) => file.relativePath === withMain.mainRelativePath)!;
          const index = protectedFiles.findIndex((file) => file.relativePath === main.relativePath);
          protectedFiles[index] = main;
          counteredVectors.add("asar-sidecar-entangle");
        }
        sidecarEntangleApplied = true;
      }
    }

    const repacked = packAsarBuffer(protectedFiles);
    // Repacking changes the ASAR header JSON, so a macOS `.app` bundle whose
    // `Contents/Info.plist` pins `ElectronAsarIntegrity` now holds a stale
    // digest: with `EnableEmbeddedAsarIntegrityValidation` on, Electron aborts
    // at launch. Name the stale hash and the required update + re-sign step.
    const asarIntegrity = inspectElectronAppAsarIntegrity(absInput, repacked);
    if (asarIntegrity?.stale === true) {
      protectionWarnings.push(
        `${asarIntegrity.infoPlistPath} pins ElectronAsarIntegrity["${asarIntegrity.relativeAsarPath}"].hash = ${asarIntegrity.recordedHash}, which is now stale after repacking (new header SHA-256: ${asarIntegrity.actualHash}). With EnableEmbeddedAsarIntegrityValidation enabled, Electron will terminate at launch until you update that hash in Info.plist and re-sign the bundle (codesign --force --deep --sign <identity> "<App>.app"). BLA left Info.plist untouched.`,
      );
    }
    // ASAR members finalize their own JS self-digests above; never run the JS
    // placeholder rewriter over the packed archive buffer.
    writeRawFileAtomicSync(absOutput, repacked, undefined, {
      allowLinkWriteThrough: options.inPlace === true,
    });
    onOutput?.(absOutput);
    binarySectionsPatched = 1 + asarAmplification.files.length;
    counteredVectors.add("electron-ipc-bridge");
    counteredVectors.add("js-static-semantics");
    counteredVectors.add("sourcemap-recovery");
    counteredVectors.add("call-graph-tracing");
    counteredVectors.add("obligation-ledger-cloning");
    counteredVectors.add("archive-inventory");
    counteredVectors.add("asar-header-admission");
  } else if (format === "wasm") {
    const rawWasm = readFileSync(absInput);
    if (
      intensityEnforcesWasmParamRefusal(intensity) &&
      options.allowWasmClearParamCarriers !== true
    ) {
      const wasmParm = lintWasmParamCarrierBuffer(rawWasm, { path: absInput });
      if (wasmParm.shouldRefuseBankrupt) {
        throw new Error(wasmParamCarrierRefuseMessage(wasmParm, absInput));
      }
    }
    if (
      intensityEnforcesWasmXorMaskSidecarRefusal(intensity) &&
      options.allowWasmXorMaskSidecar !== true
    ) {
      const xorMask = lintWasmXorMaskSidecarBuffer(rawWasm, { path: absInput });
      if (xorMask.shouldRefuseBankrupt) {
        throw new Error(wasmXorMaskSidecarRefuseMessage(xorMask, absInput));
      }
    }
    if (
      intensityEnforcesWasmSealXorKnownPlaintextRefusal(intensity) &&
      options.allowWasmSealXorKnownPlaintext !== true
    ) {
      const sealXor = lintWasmSealXorKnownPlaintextFile(absInput);
      if (sealXor.shouldRefuseBankrupt) {
        throw new Error(wasmSealXorKnownPlaintextRefuseMessage(sealXor, absInput));
      }
    }
    const res = protectWasmBinary(rawWasm, {
      intensity,
      seed,
      // Issue #40.3 / red-blue round-1: rename ALL non-preserved exports at
      // maximum/bankrupt by default; wasmPreserveExports is the explicit ABI keep-list.
      ...(options.wasmPreserveExports && options.wasmPreserveExports.length > 0
        ? { preserveExports: options.wasmPreserveExports }
        : {}),
    });
    let finalWasm = res.buffer;
    {
      const willPlantSection =
        options.sidecarEntangle === true &&
        hasBindableSidecarPath(options.sidecarEntanglePaths, dirname(absOutput));
      if (willPlantSection) {
        const hook = applySidecarWasmLoaderAutoWire({
          wasmBytes: finalWasm,
          wasmBasenames: [basename(absInput), basename(absOutput)],
          outputDir: dirname(absOutput),
          sourceDir: dirname(absInput),
          softFold: options.sidecarEntangleSoftFold === true,
        });
        if (hook.applied) wasmSidecarLoaderHookApplied = true;
      }
      const entangled = applySidecarEntangleToWasm(finalWasm, options, absOutput, seed);
      noteSidecarSkips(entangled.skipped);
      finalWasm = entangled.buffer;
      if (entangled.applied) sidecarEntangleApplied = true;
      // Only record the load-time vector when the section was planted AND
      // a same-directory Node or browser loader was actually auto-wired
      // (honesty: do not claim strip⇒fail if the hook never shipped).
      if (entangled.applied && wasmSidecarLoaderHookApplied) {
        counteredVectors.add("wasm-sidecar-entangle");
      } else {
        wasmSidecarLoaderHookApplied = false;
      }
    }
    writeProtectedOutput(absOutput, finalWasm);
    // Report what the shield actually emitted. A fixed 16/24 claimed the same
    // decoy tarpits and cross-references for every wasm module, including one
    // with no injectable exports (SECURITY.md: reports must not claim work the
    // tool did not do).
    decoyFunctionsInjected = res.exportDecoysInjected;
    fakeCrossReferencesCreated =
      res.exportDecoysInjected + res.codeFunctionsHardened + res.bytecodeFlowerBlocksInjected;
    chaffPayloadsEmbedded = res.chaffPayloadsEmbedded;
    binarySectionsPatched = res.customSectionsAdded;
    wasmExportsRenamed = res.exportsRenamed.length;
    wasmExportRenames = res.exportsRenamed.map((r) => ({
      from: r.from,
      to: r.to,
      kind: WASM_EXPORT_KIND_LABELS[r.kind] ?? `kind-${r.kind}`,
    }));
    wasmExportOrderShuffled = res.exportsOrderShuffled === true;
    wasmExportDecoysInjected = res.exportDecoysInjected;
    counteredVectors.add("wasm-wat-interface");
    counteredVectors.add("obligation-ledger-cloning");
  } else if (format === "python-source") {
    // The shield decodes per BOM / coding declaration and returns UTF-8 text
    // with the declaration rewritten to match, so the output is written as UTF-8.
    const rawPy = readFileSync(absInput);
    const res = protectPythonSource(rawPy, {
      intensity,
      seed,
      weaveDecoys: options.weaveDecoys === true,
      selfSeal: options.selfSeal === true,
    });
    if (options.selfSeal === true) selfSealApplied = true;
    let finalPy = res.code;
    {
      const entangled = applySidecarEntangleToPython(finalPy, options, absOutput, seed);
      noteSidecarSkips(entangled.skipped);
      finalPy = entangled.code;
      if (entangled.applied) sidecarEntangleApplied = true;
    }
    writeProtectedOutput(absOutput, finalPy, "utf8");
    decoyFunctionsInjected = res.decoyFunctionsInjected;
    fakeCrossReferencesCreated = res.crossReferenceEdges;
    chaffPayloadsEmbedded = res.chaffPayloadsEmbedded;
    counteredVectors.add("python-pyc-marshal");
    counteredVectors.add("call-graph-tracing");
  } else if (format === "python-pyc") {
    const rawPyc = readFileSync(absInput);
    const res = protectPythonPycBuffer(rawPyc, {
      intensity,
      seed,
      weaveDecoys: options.weaveDecoys === true,
    });
    let finalPyc = res.buffer;
    {
      const willPlantNote =
        options.sidecarEntangle === true &&
        hasBindableSidecarPath(options.sidecarEntanglePaths, dirname(absOutput));
      if (willPlantNote) {
        const hook = applySidecarPycLoaderAutoWire({
          pycBytes: finalPyc,
          pycBasenames: [basename(absInput), basename(absOutput)],
          outputDir: dirname(absOutput),
          sourceDir: dirname(absInput),
          outputPycPath: absOutput,
        });
        if (hook.applied) pycSidecarLoaderHookApplied = true;
      }
      const entangled = applySidecarEntangleToPyc(finalPyc, options, absOutput, seed);
      noteSidecarSkips(entangled.skipped);
      finalPyc = entangled.buffer;
      if (entangled.applied) {
        sidecarEntangleApplied = true;
        // Record the process-start vector only when the marshal note was
        // planted AND a same-directory Python loader was actually auto-wired
        // (honesty: importlib still ignores the trailer if the hook never shipped).
        if (pycSidecarLoaderHookApplied) {
          counteredVectors.add("pyc-sidecar-entangle");
        } else {
          pycSidecarLoaderHookApplied = false;
        }
      } else {
        pycSidecarLoaderHookApplied = false;
      }
    }
    writeProtectedOutput(absOutput, finalPyc);
    decoyFunctionsInjected = res.decoyCodeObjectsInjected;
    weaveSkipReason = res.weaveSkipReason;
    chaffPayloadsEmbedded = res.chaffPayloadsEmbedded;
    binarySectionsPatched = 1;
    counteredVectors.add("python-pyc-marshal");
    if (res.weaveDecoys && res.customerDefsWoven > 0) {
      counteredVectors.add("call-graph-tracing");
    }
  } else if (
    format === "native-elf" ||
    format === "native-macho" ||
    format === "native-pe"
  ) {
    const rawBin = readFileSync(absInput);
    const res = protectNativeBinary(rawBin, { intensity, seed });
    writeProtectedOutput(absOutput, res.buffer);
    const passthrough = res.binarySectionsPatched === 0;
    decoyFunctionsInjected = passthrough ? 0 : res.decoyFunctionIslandsInjected;
    fakeCrossReferencesCreated =
      passthrough || res.decoyFunctionIslandsInjected === 0
        ? 0
        : res.decoyFunctionIslandsInjected * 2;
    chaffPayloadsEmbedded = res.chaffPayloadsEmbedded;
    binarySectionsPatched = res.binarySectionsPatched;
    if (!passthrough) {
      counteredVectors.add("native-rust-auditable");
      counteredVectors.add("native-go-buildinfo");
      if (res.decoyFunctionIslandsInjected > 0) {
        counteredVectors.add("native-decompiler-pseudocode");
      }
      counteredVectors.add("electron-fuses-inspection");
      counteredVectors.add("flutter-dart-aot-snapshot");
    }
    const isBunCarrier = res.bunStandaloneCarrier !== "none";
    const isPreservedNonBun =
      !isBunCarrier && (res.nativeAppendHazard !== "none" || res.nativePacker !== "none");
    if (isBunCarrier || isPreservedNonBun) {
      // REA #6998 & EOF-sensitive/code-signed/pre-packed native carriers: leave
      // the real binary byte-exact so OS code signatures (`codesign --strict` /
      // Authenticode), EOF-relative runtime archives (Bun, Deno, PyInstaller,
      // ZIP-SFX, Nuitka onefile) and packed images remain intact; plant a
      // sidecar decoy graph full of honeypots.
      const decoy = generateBunStandaloneDecoyGraph(
        new SeededPrng(`${seed}:bun-standalone`),
        intensity,
      );
      writeProtectedOutput(`${absOutput}.bunfs-snapshot`, decoy.buffer);
      if (isBunCarrier) {
        decoyFunctionsInjected += decoy.moduleCount;
        chaffPayloadsEmbedded += decoy.chaffPayloadsEmbedded;
        counteredVectors.add("bun-standalone-module-graph");
      } else {
        // Honesty (AGENTS.md "Reports say what was not done"): a sibling decoy
        // file does not protect an untouched binary. Report the skip with an
        // actionable reason, keep decoy/chaff counters at zero, and do not
        // claim `bun-standalone-module-graph` (that vector belongs to Bun).
        protectionSkipped = describeNativePreservationSkip(
          res.nativePacker,
          res.nativeAppendHazard,
        );
      }
      // Opt-in sidecarEntangle: bind the byte-exact binary to its
      // `.bunfs-snapshot` (and any explicit sidecarEntanglePaths) via a sibling
      // `.bla-sidecar.v1.json` companion note — never rewrite the binary.
      if (options.sidecarEntangle === true) {
        const entryLabel = basename(absOutput);
        const snapshotLabel = `${entryLabel}.bunfs-snapshot`;
        const base = dirname(absOutput);
        const requestedPaths = (options.sidecarEntanglePaths ?? []).filter(
          (rel) =>
            typeof rel === "string" &&
            rel.length > 0 &&
            rel !== snapshotLabel &&
            basename(rel) !== snapshotLabel,
        );
        const { bindings, skipped } = collectSidecarBindings(requestedPaths, base);
        noteSidecarSkips(skipped);
        const sidecars: { pathLabel: string; bytes: Uint8Array }[] = [
          { pathLabel: snapshotLabel, bytes: decoy.buffer },
          ...bindings,
        ];
        const bound = entangleBunEntryWithSidecars({
          entryPath: entryLabel,
          entryBytes: res.buffer,
          sidecars,
          seedTag: derivePublicSidecarSeedTag(String(seed)),
          softFold: options.sidecarEntangleSoftFold === true,
        });
        if (bound) {
          writeProtectedOutput(
            `${absOutput}${BUN_SIDECAR_COMPANION_SUFFIX}`,
            bound.noteBytes,
            "utf8",
          );
          sidecarEntangleApplied = true;
        }
      }
    }
  } else if (format === "sqlite") {
    const rawDb = readFileSync(absInput);
    const res = protectSqliteBuffer(rawDb, {
      intensity,
      seed,
      ...(options.sqliteEvalTrap === true ? { evalTrap: true } : {}),
    });
    let finalSqlite = res.buffer;
    {
      const entangled = applySidecarEntangleToSqlite(finalSqlite, options, absOutput, seed);
      noteSidecarSkips(entangled.skipped);
      finalSqlite = entangled.buffer;
      if (entangled.applied) {
        sidecarEntangleApplied = true;
        const hook = applySidecarSqliteLoaderAutoWire({
          sqliteBytes: finalSqlite,
          sqliteBasenames: [basename(absInput), basename(absOutput)],
          outputDir: dirname(absOutput),
          sourceDir: dirname(absInput),
          outputSqlitePath: absOutput,
        });
        if (hook.applied) {
          sqliteSidecarLoaderHookApplied = true;
          counteredVectors.add("sqlite-sidecar-entangle");
        }
      }
    }
    writeProtectedOutput(absOutput, finalSqlite);
    decoyFunctionsInjected = res.honeyTablesInjected * 5;
    chaffPayloadsEmbedded = res.chaffPayloadsEmbedded;
    binarySectionsPatched = res.honeyTablesInjected + res.generatedTrapColumnsAdded;
    counteredVectors.add("sqlite-database-inspection");
  } else if (format === "model-safetensors") {
    const res = safetensorsResult!;
    let finalSafetensors = res.buffer;
    {
      const entangled = applySidecarEntangleToSafetensors(
        finalSafetensors,
        options,
        absOutput,
        seed,
      );
      noteSidecarSkips(entangled.skipped);
      finalSafetensors = entangled.buffer;
      if (entangled.applied) {
        sidecarEntangleApplied = true;
        const hook = applySidecarSafetensorsLoaderAutoWire({
          safetensorsBytes: finalSafetensors,
          safetensorsBasenames: [basename(absInput), basename(absOutput)],
          outputDir: dirname(absOutput),
          sourceDir: dirname(absInput),
          outputSafetensorsPath: absOutput,
        });
        if (hook.applied) {
          safetensorsSidecarLoaderHookApplied = true;
          counteredVectors.add("safetensors-sidecar-entangle");
        }
      }
    }
    writeProtectedOutput(absOutput, finalSafetensors);
    chaffPayloadsEmbedded = res.chaffPayloadsEmbedded;
    binarySectionsPatched = res.triggeredJsonNestingBreaker ? 2 : 1;
    counteredVectors.add("model-artifact-inspection");
  } else if (format === "model-gguf") {
    const rawModel = readFileSync(absInput);
    const res = protectGgufBuffer(rawModel, { intensity, seed });
    let finalGguf = res.buffer;
    {
      const entangled = applySidecarEntangleToGguf(finalGguf, options, absOutput, seed);
      noteSidecarSkips(entangled.skipped);
      finalGguf = entangled.buffer;
      if (entangled.applied) {
        sidecarEntangleApplied = true;
        const hook = applySidecarGgufLoaderAutoWire({
          ggufBytes: finalGguf,
          ggufBasenames: [basename(absInput), basename(absOutput)],
          outputDir: dirname(absOutput),
          sourceDir: dirname(absInput),
          outputGgufPath: absOutput,
        });
        if (hook.applied) {
          ggufSidecarLoaderHookApplied = true;
          counteredVectors.add("gguf-sidecar-entangle");
        }
      }
    }
    writeProtectedOutput(absOutput, finalGguf);
    decoyFunctionsInjected = 16;
    chaffPayloadsEmbedded = res.chaffPayloadsEmbedded;
    binarySectionsPatched = res.triggeredMetadataNestingBreaker ? 2 : 1;
    counteredVectors.add("model-artifact-inspection");
  } else if (format === "android-dex") {
    const rawDex = readFileSync(absInput);
    const res = protectAndroidDexBuffer(rawDex, { intensity, seed });
    let finalDex = res.buffer;
    {
      const entangled = applySidecarEntangleToDex(finalDex, options, absOutput, seed);
      noteSidecarSkips(entangled.skipped);
      finalDex = entangled.buffer;
      if (entangled.applied) {
        sidecarEntangleApplied = true;
        // Host-verify string-pool note only: ART/Dalvik ignore the
        // unreferenced pool string, so strip / sibling delete still load.
        // Do not record dex-sidecar-entangle until a load-time hook lands.
      }
    }
    writeProtectedOutput(absOutput, finalDex);
    decoyFunctionsInjected = res.decoyClassesInjected;
    chaffPayloadsEmbedded = res.chaffPayloadsEmbedded;
    binarySectionsPatched = 3; // file_size + SHA1 signature + Adler32 checksum
    counteredVectors.add("android-dex-il2cpp-inspection");
  } else if (format === "il2cpp-metadata") {
    const rawMeta = readFileSync(absInput);
    const res = protectIl2cppMetadataBuffer(rawMeta, { intensity, seed });
    writeProtectedOutput(absOutput, res.buffer);
    // Trailer-only shield: the note is appended after the metadata image, so
    // no section is patched and the count is what the shield actually emitted.
    decoyFunctionsInjected = res.decoyEntriesEmitted;
    chaffPayloadsEmbedded = res.chaffPayloadsEmbedded;
    binarySectionsPatched = 0;
    counteredVectors.add("android-dex-il2cpp-inspection");
  } else if (format === "archive-zip" || format === "android-apk") {
    const rawZip = readFileSync(absInput);
    const res = protectZipOrApkBuffer(rawZip, {
      intensity,
      seed,
      isApk: format === "android-apk",
    });
    writeProtectedOutput(absOutput, res.buffer);
    decoyFunctionsInjected = 12 + res.membersHardened;
    chaffPayloadsEmbedded = res.chaffPayloadsEmbedded;
    binarySectionsPatched = res.decoyEntriesInjected;
    counteredVectors.add("archive-inventory");
    if (res.membersHardened > 0) {
      counteredVectors.add("android-dex-il2cpp-inspection");
    }
  } else if (format === "apple-plist") {
    const rawPlist = readFileSync(absInput);
    if (electronAppInfoPlistCarriesAsarIntegrity(absInput)) {
      // A macOS `.app` bundle `Info.plist` that pins `ElectronAsarIntegrity`
      // is part of the bundle's ASAR-integrity contract and its code-signature
      // seal: injecting decoy keys would disturb that structure and break
      // `_CodeSignature`. Leave it byte-exact and say so.
      writeProtectedOutput(absOutput, rawPlist);
      protectionSkipped =
        "Electron .app bundle Info.plist carries ElectronAsarIntegrity; left byte-exact so the ASAR-integrity table and bundle code signature stay intact";
    } else {
      const res = protectApplePlistBuffer(rawPlist, { intensity, seed });
      writeProtectedOutput(absOutput, res.buffer);
      const plistChanged = !res.buffer.equals(rawPlist);
      decoyFunctionsInjected = res.decoyEnclaveEntitlementsAdded;
      chaffPayloadsEmbedded = res.decoyEnclaveEntitlementsAdded;
      binarySectionsPatched = plistChanged ? (res.triggersBudgetAbort ? 2 : 1) : 0;
      if (res.protectionSkipped) {
        protectionSkipped = res.protectionSkipped;
      } else {
        counteredVectors.add("apple-plist-budget");
      }
    }
  } else if (format === "dotnet-managed") {
    const rawDll = readFileSync(absInput);
    const res = protectDotnetManagedBuffer(rawDll, { intensity, seed });
    writeProtectedOutput(absOutput, res.buffer);
    // Trailer-only shield: `.NET` decoys are appended after the PE image, so no
    // section is patched and the count comes from the shield, not a literal.
    decoyFunctionsInjected = res.decoyMembersEmitted;
    chaffPayloadsEmbedded = res.skipReason !== undefined ? 0 : res.plan.decoyPInvokeImports.length;
    binarySectionsPatched = 0;
    if (res.skipReason !== undefined) {
      // Authenticode-signed assembly: the append would invalidate the signature,
      // so the file was left byte-exact. Reporting a countered vector here would
      // claim protection the output does not have.
      protectionSkipped = res.skipReason;
    } else {
      counteredVectors.add("dotnet-managed-budget");
    }
  } else if (format === "jvm-class") {
    const rawClass = readFileSync(absInput);
    const res = protectJvmClassBuffer(rawClass, { intensity, seed });
    writeProtectedOutput(absOutput, res.buffer);
    decoyFunctionsInjected = res.decoyCount;
    chaffPayloadsEmbedded = res.chaffPayloadsEmbedded;
    binarySectionsPatched = res.customAttributesAdded;
    counteredVectors.add("jvm-bytecode-decompilation");
  } else if (format === "erlang-beam") {
    const rawBeam = readFileSync(absInput);
    const res = protectErlangBeamBuffer(rawBeam, { intensity, seed });
    writeProtectedOutput(absOutput, res.buffer);
    decoyFunctionsInjected = res.atomsInjected;
    chaffPayloadsEmbedded = res.chunksInjected;
    binarySectionsPatched = res.exceedsDefaultChunkBudget ? 2 : 1;
    counteredVectors.add("erlang-beam-inspection");
  } else if (format === "evm-bytecode") {
    const rawEvm = readFileSync(absInput);
    const res = protectEvmBytecodeBuffer(rawEvm, { intensity, seed });
    writeProtectedOutput(absOutput, res.buffer);
    decoyFunctionsInjected = res.canaryTokensEmbedded;
    chaffPayloadsEmbedded = res.diagnosticsEmbedded;
    binarySectionsPatched = 1;
    counteredVectors.add("evm-bytecode-inspection");
    if (res.exceedsEip170Limit) {
      // Padded past the deployment ceiling: the artifact is hardened, but a chain
      // that enforces EIP-170 will reject it. Say so instead of leaving the
      // caller to discover it at deploy time.
      protectionWarnings.push(
        `Emitted EVM runtime is ${res.buffer.length} bytes, past the 24576-byte EIP-170 code-size limit, so a chain that enforces the cap will reject it; harden at a lower intensity to keep it deployable`,
      );
    }
  } else if (format === "pcap-capture") {
    const rawPcap = readFileSync(absInput);
    const res = protectPcapCaptureBuffer(rawPcap, { intensity, seed });
    writeProtectedOutput(absOutput, res.buffer);
    decoyFunctionsInjected = res.applied ? res.packetsInjected : 0;
    chaffPayloadsEmbedded = res.canaryTokensEmbedded;
    // A passed-through capture is not a patched section and not a countered
    // vector: the shield keeps the file byte-exact when the link type is not
    // Ethernet (or the snaplen is 0), so the report says so instead.
    binarySectionsPatched = res.applied ? 1 : 0;
    if (res.applied) {
      counteredVectors.add("pcap-capture-inspection");
    } else {
      protectionSkipped = res.skipReason ?? "capture left byte-exact";
    }
  } else if (format === "gpu-ptx") {
    const rawPtx = readFileSync(absInput, "utf8");
    const res = protectGpuPtxText(rawPtx, { intensity, seed });
    writeProtectedOutput(absOutput, res.text, "utf8");
    decoyFunctionsInjected = res.entriesInjected;
    chaffPayloadsEmbedded = res.canaryTokensEmbedded;
    binarySectionsPatched = 1;
    counteredVectors.add("gpu-ptx-inspection");
  } else if (format === "firmware-uf2") {
    const rawUf2 = readFileSync(absInput);
    const res = protectUf2FirmwareBuffer(rawUf2, { intensity, seed });
    writeProtectedOutput(absOutput, res.buffer);
    decoyFunctionsInjected = res.blocksInjected;
    chaffPayloadsEmbedded = res.canaryTokensEmbedded;
    binarySectionsPatched = res.blocksInjected;
    counteredVectors.add("uf2-firmware-inspection");
  } else if (format === "directory") {
    const walkAndProtect = (srcDir: string, dstDir: string): void => {
      lstatUnlinkedPath(srcDir);
      lstatUnlinkedPath(dstDir);
      mkdirSync(dstDir, { recursive: true });
      for (const entry of readdirSync(srcDir, { withFileTypes: true })) {
        if (
          entry.name === "node_modules" ||
          entry.name === ".git" ||
          entry.name === ".hg" ||
          entry.name === ".svn" ||
          entry.name === ".bla-hardened" ||
          entry.name === "__pycache__"
        ) {
          continue;
        }
        if (entry.isSymbolicLink()) continue;
        const srcFull = join(srcDir, entry.name);
        const dstFull = join(dstDir, entry.name);
        lstatUnlinkedPath(srcFull);
        if (entry.isDirectory()) {
          walkAndProtect(srcFull, dstFull);
          continue;
        }
        if (!entry.isFile()) continue;
        try {
          const childFormat = detectArtifactFormat(srcFull);
          if (childFormat === "unknown" || isTypeScriptDeclarationPath(entry.name)) {
            checkReleaseHygiene(srcFull);
            lstatUnlinkedPath(dstFull);
            copyFileSync(srcFull, dstFull, constants.COPYFILE_EXCL);
            onOutput?.(dstFull);
            continue;
          }
          const subRes = protectTarget({
            ...options,
            inputPath: srcFull,
            outputPath: dstFull,
            inPlace: false,
            seed: `${seed}:${entry.name}`,
          }, onOutput);
          decoyFunctionsInjected += subRes.metrics.decoyFunctionsInjected;
          fakeCrossReferencesCreated += subRes.metrics.fakeCrossReferencesCreated;
          primitiveCandidateBranchesCreated += subRes.metrics.primitiveCandidateBranchesCreated;
          aliasSelectionStatesCreated += subRes.metrics.aliasSelectionStatesCreated;
          ipcAmbiguitySitesInjected += subRes.metrics.ipcAmbiguitySitesInjected;
          decoyRoutesInjected += subRes.metrics.decoyRoutesInjected;
          chaffPayloadsEmbedded += subRes.metrics.chaffPayloadsEmbedded;
          honeySourceMapsGenerated += subRes.metrics.honeySourceMapsGenerated;
          inlineScriptsFailed += subRes.metrics.inlineScriptsFailed;
          binarySectionsPatched += subRes.metrics.binarySectionsPatched;
          if (subRes.selfSeal === true) selfSealApplied = true;
          if (subRes.sidecarEntangle === true) sidecarEntangleApplied = true;
          if (subRes.browserSelfSealEnabled === true) {
            browserSelfSealApplied = true;
            browserSelfSealModeUsed = subRes.browserSelfSealMode ?? browserSelfSealModeUsed;
            browserSelfSealSkippedReason = undefined;
          } else if (subRes.browserSelfSealSkipped !== undefined) {
            const reason = `${entry.name}: ${subRes.browserSelfSealSkipped}`;
            noteBrowserSelfSealSkip(reason);
            protectionWarnings.push(
              `browserSelfSeal binding was requested but not installed: ${reason}.`,
            );
          }
          for (const vector of subRes.counteredReaVectors) counteredVectors.add(vector);
        } catch (error) {
          const reason = error instanceof Error ? error.message : String(error);
          throw new Error(`Directory protection failed for '${entry.name}': ${reason}`, { cause: error });
        }
      }
    };
    try {
      walkAndProtect(absInput, absOutput);
    } catch (error) {
      try {
        lstatUnlinkedPath(absOutput);
        rmSync(absOutput, { recursive: true, force: true });
      } catch {
        // Preserve the original child protection failure if cleanup fails.
      }
      throw error;
    }
  }

  if (
    options.browserSelfSeal === true &&
    !browserSelfSealApplied &&
    browserSelfSealSkippedReason === undefined &&
    format !== "javascript" &&
    format !== "typescript" &&
    format !== "html-bundle" &&
    format !== "directory"
  ) {
    const reason = `browserSelfSeal applies only to browser JavaScript / HTML bundles (target format: ${format})`;
    noteBrowserSelfSealSkip(reason);
    protectionWarnings.push(`browserSelfSeal binding was requested but not installed: ${reason}.`);
  }

  if (format !== "directory" && absOutput !== absInput) {
    try {
      const inputMode = statSync(absInput).mode & 0o777;
      lstatUnlinkedPath(absOutput, options.inPlace === true);
      if ((inputMode & 0o111) !== 0) {
        chmodSync(absOutput, inputMode);
      }
    } catch {
      /* POSIX permission bits may not apply on Windows */
    }
  }

  const afterAudit = auditTarget(absOutput);
  const elapsedMs = Date.now() - startMs;

  const metrics: ProtectionMetrics = {
    originalBytes: beforeAudit.byteSize,
    protectedBytes: afterAudit.byteSize,
    decoyFunctionsInjected,
    fakeCrossReferencesCreated,
    primitiveCandidateBranchesCreated,
    aliasSelectionStatesCreated,
    ipcAmbiguitySitesInjected,
    decoyRoutesInjected,
    chaffPayloadsEmbedded,
    ...(deceptionNodesInjected > 0 ? { deceptionNodesInjected } : {}),
    honeySourceMapsGenerated,
    inlineScriptsFailed,
    binarySectionsPatched,
  };

  return {
    inputPath: absInput,
    outputPath: absOutput,
    detectedFormat: format,
    intensity,
    ...(options.weaveDecoys === true ? { weaveDecoys: true as const } : {}),
    ...(weaveSkipReason ? { weaveSkipReason } : {}),
    ...(selfSealApplied ? { selfSeal: true as const } : {}),
    ...(browserSelfSealApplied ? { browserSelfSealEnabled: true as const } : {}),
    ...(browserSelfSealModeUsed !== undefined &&
    (browserSelfSealApplied || options.browserSelfSeal === true)
      ? { browserSelfSealMode: browserSelfSealModeUsed }
      : {}),
    ...(!browserSelfSealApplied && browserSelfSealSkippedReason !== undefined
      ? { browserSelfSealSkipped: browserSelfSealSkippedReason }
      : {}),
    ...(sidecarEntangleApplied ? { sidecarEntangle: true as const } : {}),
    ...(sidecarEntangleSkipped.size > 0
      ? { sidecarEntangleSkipped: [...sidecarEntangleSkipped].sort() }
      : {}),
    ...(wasmSidecarLoaderHookApplied ? { wasmSidecarLoaderHookApplied: true as const } : {}),
    ...(pycSidecarLoaderHookApplied ? { pycSidecarLoaderHookApplied: true as const } : {}),
    ...(ggufSidecarLoaderHookApplied ? { ggufSidecarLoaderHookApplied: true as const } : {}),
    ...(safetensorsSidecarLoaderHookApplied ? { safetensorsSidecarLoaderHookApplied: true as const } : {}),
    ...(sqliteSidecarLoaderHookApplied ? { sqliteSidecarLoaderHookApplied: true as const } : {}),
    ...(wasmExportsRenamed > 0 ? { wasmExportRenameApplied: true as const } : {}),
    ...(wasmExportRenames.length > 0 ? { wasmExportRenames } : {}),
    ...(wasmExportOrderShuffled ? { wasmExportOrderShuffled: true as const } : {}),
    ...(wasmExportDecoysInjected > 0
      ? { wasmExportDecoysInjected }
      : {}),
    seed,
    originalSha256: beforeAudit.sha256,
    protectedSha256: afterAudit.sha256,
    ...(protectionSkipped ? { protectionSkipped } : {}),
    ...(protectionWarnings.length > 0 ? { protectionWarnings } : {}),
    metrics,
    counteredReaVectors: [...counteredVectors],
    beforeAudit,
    afterAudit,
    elapsedMs,
  };
}
