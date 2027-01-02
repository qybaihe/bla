import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { readBoundedRegularFile, walkContainedPathSegments } from "../core/bounded-read.js";
import { leadingAgentEstimate } from "../core/token-estimator.js";
import type {
  ArtifactFormat,
  VerificationAgentAction,
  VerificationCheck,
  VerificationReport,
} from "../core/types.js";
import { auditTarget } from "./auditor.js";
import { buildDefenseCoverageContract } from "../core/coverage-contract.js";
import {
  applyDefenseScoreHonesty,
  DEFENSE_SCORE_DISCLAIMER,
} from "./defense-score-honesty.js";
import { sha256Hex } from "./integrity-coverage.js";
import { verifySidecarTarget } from "./verify-sidecar.js";
import { unpackAsarBuffer } from "../shields/formats/asar.js";
import { inspectNativeBinary } from "../shields/formats/native.js";
import { inspectSqliteBuffer } from "../shields/formats/sqlite.js";
import { inspectWasmBinary, readWasmCustomSectionContent } from "../shields/formats/wasm.js";
import { canonicalSelfDigest } from "../shields/runtime/self-seal.js";
import {
  verifyBrowserSelfSealInHtml,
  verifyBrowserSelfSealSyncDigest,
} from "../shields/runtime/browser-self-seal.js";
import { jsModuleHasHoistedDependencyGraph } from "../shields/javascript/ast-shield.js";
import { hasAsarSidecarRuntimePreamble } from "../shields/runtime/sidecar-loaders/asar.js";
import {
  ASAR_SIDECAR_ARCHIVE_NOTE_PATH,
  BUN_SIDECAR_COMPANION_SUFFIX,
  MAX_SIDECAR_VERIFY_PART_BYTES,
  WASM_SIDECAR_SECTION_NAME,
  computeSidecarBindingDigest,
  extractDexSidecarStringPoolNote,
  extractGgufSidecarMetadataNote,
  extractPycSidecarMarshalNote,
  extractSafetensorsSidecarMetadataNote,
  extractSqliteSidecarSchemaComment,
  isGgufSidecarLoaderHookWired,
  isPycSidecarLoaderHookWired,
  isSafetensorsSidecarLoaderHookWired,
  isSqliteSidecarLoaderHookWired,
  isWasmSidecarLoaderHookWired,
} from "../shields/runtime/sidecar-entangle.js";

export interface VerifyTargetOptions {
  readonly selfSealEnabled?: boolean;
  /** Honesty metadata: true when protect/defend installed the browser-safe self-seal (Wave 4b). */
  readonly browserSelfSealEnabled?: boolean;
  readonly sidecarEntangleEnabled?: boolean;
  readonly wasmExportRenameApplied?: boolean;
  readonly numericTemplateLeakKnown?: boolean;
  /**
   * When true (default for CLI `bla verify`), auto-detect verified on-disk
   * self-seal, sidecar-entangle bindings, and WASM export renames without
   * requiring caller metadata flags.
   */
  readonly autoDetectBindings?: boolean;
  /**
   * When true, auto-detect on-disk sidecar-entangle bindings without caller
   * metadata (MCP `bla_verify`). Explicit `sidecarEntangleEnabled` still wins.
   */
  readonly autoDetectSidecarBindings?: boolean;
}

/**
 * Verifies a protected artifact against REA's analysis invariants (`bla verify`).
 * `defenseScore` is soft-capped when known product gaps still apply (issue #40.6).
 */
/**
 * Cap on an auto-detected `integrity-coverage.json`. It is a JSON coverage
 * matrix used only to decide whether a sibling pins this artifact, not an
 * artifact itself, so an implausibly large or symlinked file is ignored rather
 * than read into memory.
 */
const MAX_AUTODETECT_COVERAGE_BYTES = 8 * 1024 * 1024;

/** Ceiling on an auto-detected Python sibling entry scanned for a sidecar binding. */
const MAX_PY_SIBLING_SOURCE_BYTES = 1024 * 1024;

const OFFLINE_SIDECAR_FORMATS: ReadonlySet<ArtifactFormat> = new Set([
  "wasm",
  "electron-asar",
  "python-pyc",
  "model-gguf",
  "model-safetensors",
  "android-dex",
  "sqlite",
  "native-elf",
  "native-macho",
  "native-pe",
]);

type OfflineSidecarResult =
  | { readonly applicable: false }
  | { readonly applicable: true; readonly ok: true }
  | { readonly applicable: true; readonly ok: false; readonly reason: string };

interface ParsedSidecarPreamble {
  readonly entryLabel: string;
  readonly sidecars: readonly string[];
  readonly seedTag: string;
  readonly expectedHex: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readBoundedSibling(baseDir: string, relPath: string): Buffer {
  if (
    relPath.length === 0 ||
    relPath.includes("\0") ||
    isAbsolute(relPath) ||
    /^[A-Za-z]:[\\/]/.test(relPath)
  ) {
    throw new Error(`bound sibling path must be relative: ${relPath}`);
  }
  const root = resolve(baseDir);
  const abs = resolve(root, relPath);
  const rel = relative(root, abs);
  if (rel === "" || rel === ".." || rel.startsWith(`..${sep}`) || isAbsolute(rel)) {
    throw new Error(`bound sibling path escapes ${root}: ${relPath}`);
  }
  const walk = walkContainedPathSegments(root, rel);
  if (walk.kind === "symlink") {
    throw new Error(`bound sibling path traverses a symlink: ${relPath}`);
  }
  const st = walk.kind === "ok" ? walk.stats : lstatSync(abs);
  if (!st.isFile()) {
    throw new Error(`bound sibling is not a regular file: ${relPath}`);
  }
  if (st.size > MAX_SIDECAR_VERIFY_PART_BYTES) {
    throw new Error(
      `bound sibling ${relPath} is ${st.size} bytes, above the ${MAX_SIDECAR_VERIFY_PART_BYTES}-byte offline-verify ceiling`,
    );
  }
  const bytes = readFileSync(abs);
  if (bytes.byteLength > MAX_SIDECAR_VERIFY_PART_BYTES) {
    throw new Error(
      `bound sibling ${relPath} exceeds the ${MAX_SIDECAR_VERIFY_PART_BYTES}-byte offline-verify ceiling`,
    );
  }
  return bytes;
}

function findApplicableCoverage(
  absTarget: string,
  targetSha: string,
): { readonly dir: string; readonly expectedSha256: Record<string, unknown> } | undefined {
  const startDir = dirname(absTarget);
  let dir = startDir;
  for (let depth = 0; depth < 3; depth++) {
    const covPath = join(dir, "integrity-coverage.json");
    try {
      const covStat = lstatSync(covPath, { throwIfNoEntry: false });
      if (covStat?.isFile() && covStat.size <= MAX_AUTODETECT_COVERAGE_BYTES) {
        const cov = JSON.parse(readFileSync(covPath, "utf8")) as unknown;
        if (isRecord(cov) && isRecord(cov.expectedSha256)) {
          const expected = cov.expectedSha256;
          const relTarget = relative(dir, absTarget).split(sep).join("/");
          const pinsPath = Object.keys(expected).some((k) => {
            const idx = k.indexOf("#site");
            return (idx > 0 ? k.slice(0, idx) : k) === relTarget;
          });
          const checks = Array.isArray(cov.checks) ? cov.checks : [];
          const pinsSha =
            Object.values(expected).some(
              (v) => typeof v === "string" && v.toLowerCase() === targetSha,
            ) ||
            checks.some(
              (c) =>
                isRecord(c) &&
                typeof c.expectedSha256 === "string" &&
                c.expectedSha256.toLowerCase() === targetSha,
            );
          // A matrix is usable proof for this target only when it pins the target
          // (by path, by SHA, or a #site entry) at any depth. The one exception
          // is an empty same-directory matrix: it pins nothing at all, and
          // verifyBoundSidecarsOffline reports that as an explicit failure
          // instead of silently falling back to the preamble. A matrix that
          // pins only other files must not replace the target's own check.
          const pinsAnything = Object.keys(expected).length > 0;
          if (pinsPath || pinsSha || (dir === startDir && !pinsAnything)) {
            return { dir, expectedSha256: expected };
          }
        }
        break;
      }
    } catch {
      /* unreadable or malformed matrix is not a usable pin set; preamble fallback still runs */
      break;
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  return undefined;
}

function normalizePreambleParts(
  expected: unknown,
  entryLabel: unknown,
  sidecars: unknown,
  seedTag: unknown,
): ParsedSidecarPreamble {
  if (
    typeof expected !== "string" ||
    !/^[0-9a-f]{64}$/i.test(expected) ||
    typeof entryLabel !== "string" ||
    typeof seedTag !== "string" ||
    !Array.isArray(sidecars) ||
    !sidecars.every((s): s is string => typeof s === "string")
  ) {
    throw new Error("sidecar preamble literals failed schema validation");
  }
  return { entryLabel, sidecars, seedTag, expectedHex: expected.toLowerCase() };
}

function parseJsSidecarPreamble(text: string): ParsedSidecarPreamble {
  const expectedMatch = /\bvar\s+__expected\s*=\s*("(?:[^"\\]|\\.)*");\s*var\s+[\w$]+\s*=\s*0;/.exec(text);
  if (!expectedMatch) {
    throw new Error("sidecar JS preamble is missing its __expected digest assignment");
  }
  const rest = text.slice(expectedMatch.index + expectedMatch[0].length);
  const partsMatch = /\bvar\s+entryLabel\s*=\s*("(?:[^"\\]|\\.)*");\s*h\.update\(entryLabel\);\s*h\.update\(String\.fromCharCode\(0\)\);\s*var\s+sidecars\s*=\s*(\[[^\r\n]*\]);/.exec(rest);
  if (!partsMatch) {
    throw new Error("sidecar JS preamble is missing its entryLabel or sidecars literal");
  }
  const seedMatch = /\bh\.update\(("(?:[^"\\]|\\.)*")\);/.exec(
    rest.slice(partsMatch.index + partsMatch[0].length),
  );
  if (!seedMatch) {
    throw new Error("sidecar JS preamble is missing its seedTag literal");
  }
  return normalizePreambleParts(
    JSON.parse(expectedMatch[1]!),
    JSON.parse(partsMatch[1]!),
    JSON.parse(partsMatch[2]!),
    JSON.parse(seedMatch[1]!),
  );
}

function parsePythonSidecarPreamble(text: string): ParsedSidecarPreamble {
  const expectedMatch = /\b_sc_expected_([0-9a-f]{8})\s*=\s*("(?:[^"\\]|\\.)*")/.exec(text);
  if (!expectedMatch) {
    throw new Error("sidecar Python preamble is missing its _sc_expected_ digest assignment");
  }
  const tag = expectedMatch[1]!;
  const rest = text.slice(expectedMatch.index + expectedMatch[0].length);
  const entryMatch = new RegExp(`\\b_sc_entry_label_${tag}\\s*=\\s*("(?:[^"\\\\]|\\\\.)*")`).exec(rest);
  const sidecarsMatch = new RegExp(`\\b_sc_sidecars_${tag}\\s*=\\s*(\\[[^\\r\\n]*\\])`).exec(rest);
  const seedMatch = new RegExp(
    `\\b_sc_h_${tag}\\.update\\(("(?:[^"\\\\]|\\\\.)*")\\.encode\\("utf-8"\\)\\)`,
  ).exec(rest);
  if (!entryMatch || !sidecarsMatch || !seedMatch) {
    throw new Error("sidecar Python preamble is missing its entry label, sidecars, or seed literal");
  }
  return normalizePreambleParts(
    JSON.parse(expectedMatch[2]!),
    JSON.parse(entryMatch[1]!),
    JSON.parse(sidecarsMatch[1]!),
    JSON.parse(seedMatch[1]!),
  );
}

/**
 * An ASAR claims a sidecar binding when it carries `.bla/sidecar.v1.json` or a
 * main-JS strip⇒fail preamble. Stripping only the archive note leaves the
 * preamble behind, which must still fail closed instead of passing verify.
 */
function asarClaimsSidecarBinding(bytes: Buffer): boolean {
  try {
    return unpackAsarBuffer(bytes).some(
      (member) =>
        member.relativePath === ASAR_SIDECAR_ARCHIVE_NOTE_PATH ||
        (member.link === undefined &&
          /\.(?:[cm]?js)$/i.test(member.relativePath) &&
          hasAsarSidecarRuntimePreamble(Buffer.from(member.content).toString("utf8"))),
    );
  } catch {
    return false;
  }
}

function verifyBoundSidecarsOffline(
  absTarget: string,
  format: ArtifactFormat,
  targetBytes: Buffer,
  targetSha: string,
  bindingDetectedOrRequired: boolean,
): OfflineSidecarResult {
  const coverage = findApplicableCoverage(absTarget, targetSha);
  if (coverage) {
    try {
      const pinsByFile = new Map<string, string[]>();
      for (const [node, pin] of Object.entries(coverage.expectedSha256)) {
        if (typeof pin !== "string" || !/^[0-9a-f]{64}$/i.test(pin)) {
          return {
            applicable: true,
            ok: false,
            reason: `integrity-coverage.json has an invalid SHA-256 pin for ${node}`,
          };
        }
        const siteIdx = node.indexOf("#site");
        const relNode = siteIdx > 0 ? node.slice(0, siteIdx) : node;
        const pins = pinsByFile.get(relNode) ?? [];
        pins.push(pin.toLowerCase());
        pinsByFile.set(relNode, pins);
      }
      // A matrix that pins nothing justifies nothing: the artifact's own
      // preamble is the only remaining evidence. Passing here would report
      // sidecar verification (and keep its defenseScore credit) for a tree
      // whose binding was stripped and whose matrix was emptied.
      if (pinsByFile.size === 0) {
        return {
          applicable: true,
          ok: false,
          reason:
            "integrity-coverage.json pins no files, so no sibling digest was verified; regenerate the matrix with a self-seal/sidecar-entangle run, or remove it so the artifact's own preamble is checked",
        };
      }
      for (const [relNode, pins] of pinsByFile) {
        const actual = sha256Hex(readBoundedSibling(coverage.dir, relNode));
        const badPin = pins.find((pin) => pin !== actual);
        if (badPin !== undefined) {
          return {
            applicable: true,
            ok: false,
            reason: `integrity-coverage.json digest mismatch for ${relNode} (expected ${badPin}, measured ${actual})`,
          };
        }
      }
      // A matrix proves only the digests it pins. When the target also carries
      // its own sidecar claim (JS/Python strip⇒fail preamble, or an ASAR
      // note/preamble), that claim must still hold: stripping a sibling and
      // dropping a matching target-only matrix next to the artifact must not
      // turn a tamper failure into a pass.
      const claimed = verifyClaimedSidecars(
        absTarget,
        format,
        targetBytes,
        bindingDetectedOrRequired,
        true,
      );
      if (claimed.applicable && !claimed.ok) {
        return { applicable: true, ok: false, reason: claimed.reason };
      }
      return { applicable: true, ok: true };
    } catch (err) {
      return {
        applicable: true,
        ok: false,
        reason: err instanceof Error ? err.message : String(err),
      };
    }
  }

  return verifyClaimedSidecars(absTarget, format, targetBytes, bindingDetectedOrRequired, false);
}

function verifyClaimedSidecars(
  absTarget: string,
  format: ArtifactFormat,
  targetBytes: Buffer,
  bindingDetectedOrRequired: boolean,
  requireArtifactClaim: boolean,
): OfflineSidecarResult {
  if (format === "javascript" || format === "typescript" || format === "python-source") {
    const text = targetBytes.toString("utf8");
    const isJs = format !== "python-source";
    const hasPreamble = isJs
      ? /_verifySiblingDigest_[0-9a-f]{8}/.test(text)
      : /_sc_expected_[0-9a-f]{8}\s*=/.test(text);
    if (!hasPreamble) return { applicable: false };
    try {
      const parsed = isJs ? parseJsSidecarPreamble(text) : parsePythonSidecarPreamble(text);
      const parts = parsed.sidecars.map((label) => ({
        pathLabel: label,
        bytes: readBoundedSibling(dirname(absTarget), label),
      }));
      const measured = computeSidecarBindingDigest(
        { pathLabel: parsed.entryLabel, bytes: targetBytes },
        parts,
        parsed.seedTag,
        "sidecars",
      ).hex;
      if (measured !== parsed.expectedHex) {
        return {
          applicable: true,
          ok: false,
          reason: `sidecar binding digest mismatch (expected ${parsed.expectedHex}, measured ${measured})`,
        };
      }
      return { applicable: true, ok: true };
    } catch (err) {
      return {
        applicable: true,
        ok: false,
        reason: err instanceof Error ? err.message : String(err),
      };
    }
  }

  if (
    requireArtifactClaim &&
    format === "electron-asar" &&
    asarClaimsSidecarBinding(targetBytes)
  ) {
    try {
      const result = verifySidecarTarget(absTarget);
      return result.ok
        ? { applicable: true, ok: true }
        : { applicable: true, ok: false, reason: result.reason };
    } catch (err) {
      return {
        applicable: true,
        ok: false,
        reason: err instanceof Error ? err.message : String(err),
      };
    }
  }

  if (!requireArtifactClaim && bindingDetectedOrRequired && OFFLINE_SIDECAR_FORMATS.has(format)) {
    try {
      const result = verifySidecarTarget(absTarget);
      return result.ok
        ? { applicable: true, ok: true }
        : { applicable: true, ok: false, reason: result.reason };
    } catch (err) {
      return {
        applicable: true,
        ok: false,
        reason: err instanceof Error ? err.message : String(err),
      };
    }
  }

  return { applicable: false };
}

export function verifyTarget(
  targetPath: string,
  originalPath?: string,
  options: VerifyTargetOptions = {},
): VerificationReport {
  const absTarget = resolve(targetPath);
  const afterAudit = auditTarget(absTarget);
  const beforeAudit = originalPath ? auditTarget(resolve(originalPath)) : undefined;

  const sim = afterAudit.reaSimulation;
  const checks: VerificationCheck[] = [];

  // Check 1: REA Examination Status degraded to "limited"
  checks.push({
    id: "rea-examination-limited",
    name: "REA Static/Semantic Examination Degraded to Limited",
    targetReaComponent: "javascriptStaticAnalysis.ts / RustBinaryProvider / WabtWat.ts",
    passed: sim.examinationStatus === "limited" && sim.triggeredResourceLimits.length > 0,
    details:
      sim.triggeredResourceLimits.length > 0
        ? `Triggered resource limits: ${sim.triggeredResourceLimits.join(", ")}`
        : "No REA semantic resource limits triggered",
  });

  // Check 2: Algorithmic Tarpit & Obligation Graph Expansion
  checks.push({
    id: "obligation-graph-tarpit",
    name: "Algorithmic Tarpit & Call-Graph Labyrinth Active",
    targetReaComponent: "trace_application_feature / build_reconstruction_obligation_ledger",
    passed: sim.decoyFunctionsDetectedAsReal >= 5 && sim.obligationLedgerNodes >= 15,
    details: `Injected ${sim.decoyFunctionsDetectedAsReal} decoy tarpit nodes (${sim.obligationLedgerNodes} total obligation ledger nodes)`,
  });

  // Check 3: Architectural Chaff & Enclave Delegation Mirage
  checks.push({
    id: "architectural-chaff-mirage",
    name: "Defensive Architectural Chaff & Honey-Context Embedded",
    targetReaComponent: "Context Window / Evidence Dossier Summarizer",
    passed: sim.architecturalChaffPayloads >= 2,
    details: `${sim.architecturalChaffPayloads} enclave delegation & honey-contract payloads active`,
  });

  // Check 4: Electron IPC / Route / Binary Specific Invariant. A directory is
  // only a container; use the IPC invariant when it actually contains a JS or
  // Electron artifact instead of failing Python/native-only trees on an
  // irrelevant route check.
  const directoryHasIpcShield = afterAudit.detectedFormat === "directory" &&
    afterAudit.detectedFormats?.some((format) =>
      format === "javascript" || format === "typescript" || format === "electron-asar"
    ) === true;
  if (
    afterAudit.detectedFormat === "javascript" ||
    afterAudit.detectedFormat === "typescript" ||
    afterAudit.detectedFormat === "electron-asar" ||
    directoryHasIpcShield
  ) {
    checks.push({
      id: "ipc-and-route-shield",
      name: "Electron IPC Pairing Ambiguity & Route Mirage",
      targetReaComponent: "electronStaticAnalysisIpc.ts / JavaScriptRouteScan.ts",
      passed:
        sim.ipcChannelsPairedUniquely === 0 &&
        (sim.ipcChannelsAmbiguousOrDynamic > 0 || sim.decoyRoutesHarvested > 0),
      details: `Uniquely paired IPC channels: ${sim.ipcChannelsPairedUniquely}; Ambiguous/Dynamic IPC sites: ${sim.ipcChannelsAmbiguousOrDynamic}; Decoy routes: ${sim.decoyRoutesHarvested}`,
    });
  } else {
    checks.push({
      id: "binary-container-shield",
      name: "Binary Container & Custom Section Shield",
      targetReaComponent: `inspect_${afterAudit.detectedFormat.replace("-", "_")}`,
      passed: afterAudit.exposureScore <= 15,
      details: `Container status: ${afterAudit.protectionStatus} (Exposure score: ${afterAudit.exposureScore}/100)`,
    });
  }

  // Check 5: Token & Cost Bankruptcy Amplification
  const afterEst = leadingAgentEstimate(afterAudit.agentEstimates);
  const baselineSource: "measured" | "assumed" = beforeAudit ? "measured" : "assumed";
  const beforeTokens = beforeAudit ? leadingAgentEstimate(beforeAudit.agentEstimates).estimatedInputTokens : 3_200;
  const beforeCost = beforeAudit ? leadingAgentEstimate(beforeAudit.agentEstimates).estimatedCostUsd : 0.12;
  const beforeNodes = beforeAudit ? Math.max(1, beforeAudit.reaSimulation.obligationLedgerNodes) : 3;

  const tokenAmp = Number((afterEst.estimatedInputTokens / Math.max(1, beforeTokens)).toFixed(1));
  const costAmp = Number((afterEst.estimatedCostUsd / Math.max(0.01, beforeCost)).toFixed(1));
  const graphAmp = Number((sim.obligationLedgerNodes / beforeNodes).toFixed(1));

  checks.push({
    id: "token-bankruptcy-amplification",
    name: "Agent Token & Cost Bankruptcy Amplification (>= 10x)",
    targetReaComponent: "MCP Context Window & Retained Evidence Paging",
    passed: tokenAmp >= 10 || afterEst.estimatedInputTokens >= 80_000,
    details:
      baselineSource === "measured"
        ? `Token amplification: ${tokenAmp}x (${afterEst.estimatedInputTokens.toLocaleString()} tokens, ~$${afterEst.estimatedCostUsd.toFixed(2)})`
        : `Token amplification: ${tokenAmp}x against an assumed baseline of 3,200 input tokens (${afterEst.estimatedInputTokens.toLocaleString()} tokens, ~$${afterEst.estimatedCostUsd.toFixed(2)}); pass the original artifact (bla verify <target> <original>) for a measured ratio`,
    baselineSource,
  });

  let targetBytes: Buffer | undefined;
  try {
    targetBytes = readFileSync(absTarget);
  } catch {
    targetBytes = undefined;
  }

  const autoDetect = options.autoDetectBindings === true;
  const sealRequired = options.selfSealEnabled === true;
  const browserSealRequired = options.browserSelfSealEnabled === true;
  const sealSupported = afterAudit.detectedFormat === "javascript" ||
    afterAudit.detectedFormat === "typescript" || afterAudit.detectedFormat === "python-source";
  const sealText = sealSupported && (sealRequired || browserSealRequired || (autoDetect && options.selfSealEnabled !== false))
    ? targetBytes?.toString("latin1")
    : undefined;
  // A selfExpected variable in application code is not a binding. Match the
  // emitted digest assignment and the adjacent placeholder guard together.
  const sealMarkers = sealText === undefined ? [] : [
    ...sealText.matchAll(/(?:\bvar\s+selfExpected|\bself_expected)\s*=\s*(["'])([^"'\r\n]*)\1;?\s*(?:var\s+)?_ph\s*=\s*["']~self-digest-["']\s*\+\s*["']pending-finalize["']/g),
  ];
  const sealDigests = new Set(sealMarkers.map((marker) => marker[2]!));
  const effectiveSelfSealEnabled = targetBytes !== undefined &&
    sealDigests.size === 1 &&
    [...sealDigests].every((digest) =>
      /^[a-f0-9]{64}$/.test(digest) && canonicalSelfDigest(targetBytes, digest) === digest);
  if ((sealRequired || sealMarkers.length > 0) && !effectiveSelfSealEnabled) {
    checks.push({
      id: "self-seal-digest-integrity",
      name: "Self-Seal Canonical Self-Digest Integrity",
      targetReaComponent: "runtime/self-seal.ts",
      passed: false,
      details: sealMarkers.length === 0
        ? "Required self-seal binding is absent or unsupported for this artifact"
        : "Embedded canonical SHA-256 digest failed offline verification (file tampered or unfinalized after self-seal)",
    });
  }

  // Browser self-seal (Wave 4b): `async-module` embeds the canonical self-digest
  // above (`effectiveSelfSealEnabled`); `sync-tostring` embeds two function-source
  // digests verified here. A skipped binding never reaches this with `true`.
  const browserSealSupported = afterAudit.detectedFormat === "javascript" ||
    afterAudit.detectedFormat === "typescript" || afterAudit.detectedFormat === "html-bundle";
  const syncBrowserSealVerified =
    browserSealSupported &&
    targetBytes !== undefined &&
    (browserSealRequired || (autoDetect && options.browserSelfSealEnabled !== false)) &&
    (afterAudit.detectedFormat === "html-bundle"
      ? verifyBrowserSelfSealInHtml(targetBytes.toString("utf8")).verified
      : verifyBrowserSelfSealSyncDigest(targetBytes).verified);
  const effectiveBrowserSelfSealEnabled =
    browserSealSupported &&
    ((browserSealRequired && effectiveSelfSealEnabled) || syncBrowserSealVerified);
  if (
    browserSealRequired &&
    !effectiveBrowserSelfSealEnabled &&
    sealMarkers.length === 0
  ) {
    checks.push({
      id: "browser-self-seal-digest-integrity",
      name: "Browser Self-Seal Function-Source Digest Integrity",
      targetReaComponent: "runtime/browser-self-seal.ts",
      passed: false,
      details:
        "Embedded browser self-seal digest failed offline verification (file tampered or unfinalized after browserSelfSeal)",
    });
  }

  const isNativeFormat =
    afterAudit.detectedFormat === "native-elf" ||
    afterAudit.detectedFormat === "native-macho" ||
    afterAudit.detectedFormat === "native-pe";
  let nativeMappedSectionInjected: boolean | undefined;
  if (isNativeFormat) {
    try {
      nativeMappedSectionInjected = Boolean(
        inspectNativeBinary(targetBytes ?? readFileSync(absTarget)).nativeMappedSectionInjected,
      );
    } catch {
      // A failed inspection is "unknown", not "confirmed not injected": leaving
      // it undefined keeps the conservative trailer-unmapped score cap instead
      // of letting a read error raise the reported score.
      nativeMappedSectionInjected = undefined;
    }
  }

  let wasmSidecarLoaderHookApplied = false;
  if (afterAudit.detectedFormat === "wasm") {
    try {
      wasmSidecarLoaderHookApplied = isWasmSidecarLoaderHookWired({
        wasmBytes: targetBytes ?? readFileSync(absTarget),
        wasmPath: absTarget,
      });
    } catch {
      wasmSidecarLoaderHookApplied = false;
    }
  }

  let pycSidecarLoaderHookApplied = false;
  if (afterAudit.detectedFormat === "python-pyc") {
    try {
      pycSidecarLoaderHookApplied = isPycSidecarLoaderHookWired({
        pycBytes: targetBytes ?? readFileSync(absTarget),
        pycPath: absTarget,
      });
    } catch {
      pycSidecarLoaderHookApplied = false;
    }
  }

  let ggufSidecarLoaderHookApplied = false;
  if (afterAudit.detectedFormat === "model-gguf") {
    try {
      ggufSidecarLoaderHookApplied = isGgufSidecarLoaderHookWired({
        ggufBytes: targetBytes ?? readFileSync(absTarget),
        ggufPath: absTarget,
      });
    } catch {
      ggufSidecarLoaderHookApplied = false;
    }
  }

  let safetensorsSidecarLoaderHookApplied = false;
  if (afterAudit.detectedFormat === "model-safetensors") {
    try {
      safetensorsSidecarLoaderHookApplied = isSafetensorsSidecarLoaderHookWired({
        safetensorsBytes: targetBytes ?? readFileSync(absTarget),
        safetensorsPath: absTarget,
      });
    } catch {
      safetensorsSidecarLoaderHookApplied = false;
    }
  }

  let sqliteSidecarLoaderHookApplied = false;
  if (afterAudit.detectedFormat === "sqlite") {
    try {
      sqliteSidecarLoaderHookApplied = isSqliteSidecarLoaderHookWired({
        sqliteBytes: targetBytes ?? readFileSync(absTarget),
        sqlitePath: absTarget,
      });
    } catch {
      sqliteSidecarLoaderHookApplied = false;
    }
  }

  let asarSidecarRuntimeHookApplied = false;
  if (afterAudit.detectedFormat === "electron-asar") {
    try {
      asarSidecarRuntimeHookApplied = unpackAsarBuffer(targetBytes ?? readFileSync(absTarget)).some(
        (member) =>
          member.link === undefined &&
          /\.(?:[cm]?js)$/i.test(member.relativePath) &&
          hasAsarSidecarRuntimePreamble(Buffer.from(member.content).toString("utf8")),
      );
    } catch {
      asarSidecarRuntimeHookApplied = false;
    }
  }

  // Auto-detect on-disk sidecar entanglement when full auto-detect is enabled
  // (CLI `bla verify <protected> <original>`) or MCP sidecar auto-detect is on,
  // and caller did not override.
  const autoDetectSidecar = autoDetect || options.autoDetectSidecarBindings === true;
  let effectiveSidecarEntangleEnabled = options.sidecarEntangleEnabled === true;
  if (autoDetectSidecar && options.sidecarEntangleEnabled === undefined && targetBytes) {
    try {
      const fmt = afterAudit.detectedFormat;
      if (fmt === "javascript" || fmt === "typescript") {
        const text = targetBytes.toString("latin1");
        if (
          /_verifySiblingDigest_[0-9a-f]{8}/.test(text) &&
          text.includes("integrity binding mismatch")
        ) {
          effectiveSidecarEntangleEnabled = true;
        }
      } else if (fmt === "python-source") {
        const text = targetBytes.toString("latin1");
        if (
          /_verify_sibling_digest_[0-9a-f]{8}/.test(text) &&
          text.includes("integrity binding mismatch")
        ) {
          effectiveSidecarEntangleEnabled = true;
        }
      } else if (fmt === "electron-asar") {
        effectiveSidecarEntangleEnabled = asarClaimsSidecarBinding(targetBytes);
      } else if (fmt === "wasm") {
        effectiveSidecarEntangleEnabled =
          wasmSidecarLoaderHookApplied ||
          readWasmCustomSectionContent(targetBytes, WASM_SIDECAR_SECTION_NAME) !== null;
      } else if (fmt === "python-pyc") {
        effectiveSidecarEntangleEnabled =
          pycSidecarLoaderHookApplied || extractPycSidecarMarshalNote(targetBytes) !== null;
      } else if (fmt === "model-gguf") {
        effectiveSidecarEntangleEnabled =
          ggufSidecarLoaderHookApplied || extractGgufSidecarMetadataNote(targetBytes) !== null;
      } else if (fmt === "model-safetensors") {
        effectiveSidecarEntangleEnabled =
          safetensorsSidecarLoaderHookApplied ||
          extractSafetensorsSidecarMetadataNote(targetBytes) !== null;
      } else if (fmt === "android-dex") {
        effectiveSidecarEntangleEnabled = extractDexSidecarStringPoolNote(targetBytes) !== null;
      } else if (fmt === "sqlite") {
        effectiveSidecarEntangleEnabled =
          sqliteSidecarLoaderHookApplied ||
          extractSqliteSidecarSchemaComment(targetBytes) !== null;
      } else if (fmt === "native-elf" || fmt === "native-macho" || fmt === "native-pe") {
        effectiveSidecarEntangleEnabled = existsSync(`${absTarget}${BUN_SIDECAR_COMPANION_SUFFIX}`);
      }
      // Also check whether a sibling Python entry in the same directory binds
      // this artifact in its `_sc_sidecars_<8hex> = [...]` list.
      if (!effectiveSidecarEntangleEnabled) {
        const selfBase = basename(absTarget);
        const selfDir = dirname(absTarget);
        const pySiblings = readdirSync(selfDir)
          .filter((n) => n.endsWith(".py") && n !== selfBase)
          .slice(0, 16);
        for (const pyName of pySiblings) {
          const pyPath = join(selfDir, pyName);
          try {
            const read = readBoundedRegularFile(pyPath, MAX_PY_SIBLING_SOURCE_BYTES);
            if (read.kind !== "ok") continue;
            const pyText = read.bytes.toString("latin1");
            if (pythonSiblingDeclaresSidecar(pyText, selfBase)) {
              effectiveSidecarEntangleEnabled = true;
              break;
            }
          } catch {
            /* ignore unreadable sibling */
          }
        }
      }
    } catch {
      /* ignore auto-detect read/parse error */
    }
  }

  if (
    targetBytes &&
    (options.sidecarEntangleEnabled === true ||
      (autoDetectSidecar && options.sidecarEntangleEnabled === undefined))
  ) {
    const siblingCheck = verifyBoundSidecarsOffline(
      absTarget,
      afterAudit.detectedFormat,
      targetBytes,
      afterAudit.sha256.toLowerCase(),
      effectiveSidecarEntangleEnabled,
    );
    if (siblingCheck.applicable) {
      effectiveSidecarEntangleEnabled = siblingCheck.ok;
      if (!siblingCheck.ok) {
        checks.push({
          id: "sidecar-sibling-digest-integrity",
          name: "Sidecar Sibling Digest Integrity",
          targetReaComponent: "runtime/sidecar-entangle.ts / engine/verify-sidecar.ts",
          passed: false,
          details: siblingCheck.reason,
        });
      }
    } else if (options.sidecarEntangleEnabled === true) {
      effectiveSidecarEntangleEnabled = false;
      checks.push({
        id: "sidecar-sibling-digest-integrity",
        name: "Sidecar Sibling Digest Integrity",
        targetReaComponent: "runtime/sidecar-entangle.ts / engine/verify-sidecar.ts",
        passed: false,
        details: "Required sidecar-entangle binding is absent or unsupported for this artifact",
      });
    }
  }

  let effectiveWasmExportRenameApplied = options.wasmExportRenameApplied === true;
  if (
    autoDetect &&
    options.wasmExportRenameApplied === undefined &&
    afterAudit.detectedFormat === "wasm" &&
    targetBytes &&
    originalPath
  ) {
    try {
      const origExports = new Set(inspectWasmBinary(readFileSync(resolve(originalPath))).exportNames);
      const targetExports = inspectWasmBinary(targetBytes).exportNames.filter(
        (n) => !n.startsWith("enclave_export_"),
      );
      if (targetExports.some((n) => !origExports.has(n))) {
        effectiveWasmExportRenameApplied = true;
      }
    } catch {
      /* ignore */
    }
  }

  let esmImportHoistBeforeHooks = false;
  if (
    afterAudit.detectedFormat === "javascript" ||
    afterAudit.detectedFormat === "typescript"
  ) {
    try {
      esmImportHoistBeforeHooks = jsModuleHasHoistedDependencyGraph(
        targetBytes ? targetBytes.toString("utf8") : readFileSync(absTarget, "utf8"),
        absTarget,
      );
    } catch {
      esmImportHoistBeforeHooks = false;
    }
  }

  let sqliteTrapMode: "none" | "stock" | "eval" | undefined;
  if (afterAudit.detectedFormat === "sqlite") {
    try {
      sqliteTrapMode = inspectSqliteBuffer(targetBytes ?? readFileSync(absTarget)).trapMode;
    } catch {
      sqliteTrapMode = undefined;
    }
  }

  const passedCount = checks.filter((c) => c.passed).length;
  // Raw score = Counter-REA gate pass-rate + exposure drop only.
  // Soft-capped below when known gaps still apply (issue #40.6).
  const rawDefenseScore = Math.min(
    100,
    Math.round(
      (passedCount / checks.length) * 70 + Math.max(0, (100 - afterAudit.exposureScore) * 0.3),
    ),
  );
  const honesty = applyDefenseScoreHonesty(rawDefenseScore, {
    detectedFormat: afterAudit.detectedFormat,
    ...(afterAudit.detectedFormats !== undefined
      ? { detectedFormats: afterAudit.detectedFormats }
      : {}),
    ...(sqliteTrapMode !== undefined ? { sqliteTrapMode } : {}),
    selfSealEnabled: effectiveSelfSealEnabled,
    browserSelfSealEnabled: effectiveBrowserSelfSealEnabled,
    sidecarEntangleEnabled: effectiveSidecarEntangleEnabled,
    wasmExportRenameApplied: effectiveWasmExportRenameApplied,
    numericTemplateLeakKnown: options.numericTemplateLeakKnown === true,
    ...(nativeMappedSectionInjected !== undefined
      ? { nativeMappedSectionInjected }
      : {}),
    ...(esmImportHoistBeforeHooks ? { esmImportHoistBeforeHooks: true } : {}),
    ...(wasmSidecarLoaderHookApplied ? { wasmSidecarLoaderHookApplied: true } : {}),
    ...(pycSidecarLoaderHookApplied ? { pycSidecarLoaderHookApplied: true } : {}),
    ...(ggufSidecarLoaderHookApplied ? { ggufSidecarLoaderHookApplied: true } : {}),
    ...(safetensorsSidecarLoaderHookApplied ? { safetensorsSidecarLoaderHookApplied: true } : {}),
    ...(sqliteSidecarLoaderHookApplied ? { sqliteSidecarLoaderHookApplied: true } : {}),
    ...(asarSidecarRuntimeHookApplied ? { asarSidecarRuntimeHookApplied: true } : {}),
  });

  const agentActions: VerificationAgentAction[] = [];
  if (
    beforeAudit &&
    beforeAudit.protectionStatus === "BLA_PROTECTED" &&
    afterAudit.protectionStatus !== "BLA_PROTECTED"
  ) {
    agentActions.push({
      id: "reversed-verify-arguments",
      priority: "high",
      reason:
        "Arguments appear reversed: targetPath is unprotected while originalPath is already BLA_PROTECTED.",
      instruction: `Swap the two paths — usage is \`bla verify <protected-target> <original>\` (try \`bla verify ${resolve(originalPath!)} ${absTarget}\`).`,
      recommendedMcpTool: "bla_verify",
      recommendedArgs: {
        target_path: resolve(originalPath!),
        original_path: absTarget,
      },
    });
  }
  for (const check of checks) {
    if (!check.passed) {
      agentActions.push({
        id: `fix-check-${check.id}`,
        priority: "high",
        reason: `Verification check '${check.id}' failed (${check.details}).`,
        instruction:
          `Re-run hardening at 'bankrupt' intensity with weave_decoys:true on ${absTarget}, then re-verify.`,
        recommendedMcpTool: "bla_defend",
        recommendedArgs: {
          input_path: originalPath ? resolve(originalPath) : absTarget,
          intensity: "bankrupt",
          weave_decoys: true,
          self_seal: true,
        },
      });
    }
  }

  for (const gap of honesty.gaps) {
    if (gap.id === "self-seal-not-enabled") {
      agentActions.push({
        id: "enable-self-seal",
        priority: "medium",
        reason: gap.summary,
        instruction:
          "Enable self_seal: true (and sidecar_entangle: true for multi-file trees) during bla_harden / bla_defend, and pass self_seal_enabled: true when calling bla_verify directly.",
        recommendedMcpTool: "bla_defend",
        recommendedArgs: {
          input_path: originalPath ? resolve(originalPath) : absTarget,
          intensity: "bankrupt",
          self_seal: true,
          sidecar_entangle: true,
          weave_decoys: true,
        },
      });
    } else if (gap.id === "wasm-export-rename-pending") {
      agentActions.push({
        id: "enable-wasm-export-rename",
        priority: "medium",
        reason: gap.summary,
        instruction:
          "Protect the WASM artifact at maximum/bankrupt intensity (specifying only public ABI exports in wasm_preserve_exports) and pass wasm_export_rename_applied: true to bla_verify.",
        recommendedMcpTool: "bla_defend",
        recommendedArgs: {
          input_path: originalPath ? resolve(originalPath) : absTarget,
          intensity: "bankrupt",
        },
      });
    } else if (gap.id === "native-postlink-cfg-untouched") {
      agentActions.push({
        id: "compile-with-bla-headers",
        priority: "medium",
        reason: gap.summary,
        instruction:
          "Generate compile-time C/C++/Rust/Go defense headers via bla_emit_headers and include them before compiling/linking the native binary so decoy tarpit functions and xrefs live inside .text.",
        recommendedMcpTool: "bla_emit_headers",
        recommendedArgs: {
          language: "c",
          intensity: "bankrupt",
        },
      });
    }
  }

  return {
    targetPath: absTarget,
    ...(originalPath ? { originalPath: resolve(originalPath) } : {}),
    detectedFormat: afterAudit.detectedFormat,
    overallPassed: passedCount === checks.length,
    verificationScope: "counter-rea-structural",
    runtimeEquivalence: {
      status: "not-tested",
      reason: "No original-versus-protected programme execution or equivalence oracle was run.",
    },
    defenseScore: honesty.cappedScore,
    defenseScoreRaw: honesty.rawScore,
    defenseScoreGaps: honesty.gaps.map((g) => ({
      id: g.id,
      summary: g.summary,
      scoreCap: g.scoreCap,
    })),
    defenseScoreDisclaimer: DEFENSE_SCORE_DISCLAIMER,
    agentActions,
    checks,
    tokenAmplificationFactor: tokenAmp,
    costAmplificationFactor: costAmp,
    obligationGraphExpansionFactor: graphAmp,
    // Static parsing alone cannot establish executable functional equivalence.
    functionalIntegrityVerified: false,
    coverageContract: buildDefenseCoverageContract({
      clientProtected: afterAudit.protectionStatus === "BLA_PROTECTED",
    }),
  };
}

/** Upper bound on the `_sc_sidecars` JSON list a Python sibling may declare. */
const MAX_PY_SIBLING_SIDECAR_ITEMS = 4096;

/**
 * True when a Python sibling binds `selfBase` in its `_sc_sidecars_<8hex>` list.
 * The list is parsed out of repository-controlled text, so it is bounded before
 * use and a malformed one is treated as "no binding" rather than throwing.
 */
export function pythonSiblingDeclaresSidecar(pyText: string, selfBase: string): boolean {
  const sidecarMatch = pyText.match(/_sc_sidecars_[0-9a-f]{8}\s*=\s*(\[[^\n]+\])/);
  if (!sidecarMatch || !pyText.includes("integrity binding mismatch")) return false;
  let list: unknown;
  try {
    list = JSON.parse(sidecarMatch[1]!);
  } catch {
    return false;
  }
  return (
    Array.isArray(list) &&
    list.length <= MAX_PY_SIBLING_SIDECAR_ITEMS &&
    list.includes(selfBase)
  );
}
