import { createHash } from "node:crypto";
import { readFileSync, readdirSync, statSync, type Dirent, type Stats } from "node:fs";
import { basename, extname, join, relative, resolve, sep } from "node:path";
import { parse } from "@babel/parser";
import * as t from "@babel/types";
import { readBoundedRegularFile } from "../core/bounded-read.js";
import { detectArtifactFormat } from "../core/detector.js";
import { buildDefenseCoverageContract } from "../core/coverage-contract.js";
import { estimateAgentReverseEngineeringCosts, leadingAgentEstimate } from "../core/token-estimator.js";
import type {
  ArtifactFormat,
  AuditReport,
  ExposedSymbolOrModule,
  ReaAttackVectorId,
  ReaSemanticSimulationResult,
} from "../core/types.js";
import { unpackAsarBuffer } from "../shields/formats/asar.js";
import { isApplePlistEnclaveShield } from "../shields/formats/apple-plist.js";
import { inspectWasmBinary, listWasmCustomSectionPayloads } from "../shields/formats/wasm.js";
import {
  containsHoneySourceMap,
  isHoneySourceMapObject,
} from "../shields/formats/honey-sourcemap-shape.js";
import { lintWasmParamCarrierBuffer } from "./wasm-param-carrier-lint.js";
import { lintPanelDeriveAbiSource } from "./panel-derive-abi-lint.js";
import { lintJsAesUnwrapSource } from "./js-aes-unwrap-lint.js";
import { lintJsWasmHydrateDumpSource } from "./js-wasm-hydrate-dump-lint.js";
import { lintWasmXorMaskSidecarBuffer } from "./wasm-xor-mask-sidecar-lint.js";
import { inspectPythonPyc } from "../shields/formats/python.js";
import {
  detectNativeEofAppendHazard,
  detectNativePacker,
  inspectNativeBinary,
} from "../shields/formats/native.js";
import { detectBunStandaloneGraph } from "../shields/formats/bun-standalone.js";
import { readZipEntries } from "../shields/formats/archive.js";
import { inspectSqliteBuffer } from "../shields/formats/sqlite.js";
import { inspectModelBuffer } from "../shields/formats/model.js";
import { inspectAndroidDex } from "../shields/formats/mobile-game.js";
import { inspectJvmClass } from "../shields/formats/jvm-bytecode.js";
import { inspectErlangBeam } from "../shields/formats/erlang-beam.js";
import { inspectEvmBytecode } from "../shields/formats/evm-bytecode.js";
import { inspectPcapCapture } from "../shields/formats/pcap-capture.js";
import { inspectGpuPtx } from "../shields/formats/gpu-ptx.js";
import { inspectUf2Firmware } from "../shields/formats/firmware-uf2.js";
import { REA_INTERNAL_LIMITS } from "../identity.js";
import { looksLikeAttestationBanner } from "../shields/deception/comment-scramble.js";

function isExecutableHtmlScriptAttrs(attrs: string): boolean {
  if (/\bsrc\s*=/i.test(attrs)) return false;
  const typeMatch = /\btype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(attrs);
  if (!typeMatch) return true;
  const rawType = (typeMatch[1] ?? typeMatch[2] ?? typeMatch[3] ?? "")
    .trim()
    .toLowerCase();
  return (
    rawType === "" ||
    rawType === "module" ||
    rawType === "text/javascript" ||
    rawType === "application/javascript" ||
    rawType === "text/ecmascript" ||
    rawType === "application/ecmascript" ||
    rawType === "javascript"
  );
}

function extractExecutableHtmlInlineScripts(htmlText: string): readonly string[] {
  const scripts: string[] = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(htmlText)) !== null) {
    const attrs = m[1] ?? "";
    const body = m[2] ?? "";
    if (!body.trim()) continue;
    if (!isExecutableHtmlScriptAttrs(attrs)) continue;
    scripts.push(body);
  }
  return scripts;
}

type MemberParseStatus = "complete" | "recovered" | "failed";

const MEMBER_PARSE_SEVERITY: Readonly<Record<MemberParseStatus, number>> = {
  complete: 0,
  recovered: 1,
  failed: 2,
};

function mergeMemberParseStatus(
  current: MemberParseStatus,
  next: ReaSemanticSimulationResult["parseStatus"],
): MemberParseStatus {
  if (next === "partial") return "failed";
  return MEMBER_PARSE_SEVERITY[next] > MEMBER_PARSE_SEVERITY[current] ? next : current;
}

type JsNodeVisitors = {
  readonly [K in t.Node["type"]]?: (
    node: Extract<t.Node, { type: K }>,
    parent: t.Node | null,
  ) => void;
} & { readonly enter: () => void };

/**
 * Read-only pre-order walk in the order `@babel/traverse` visits nodes. The
 * stack is explicit: bundled code nests deeper than the call stack allows.
 */
function walkJsNodes(root: t.Node, visitors: JsNodeVisitors): void {
  const byType = visitors as unknown as Readonly<
    Record<string, ((node: t.Node, parent: t.Node | null) => void) | undefined>
  >;
  const nodes: t.Node[] = [root];
  const parents: (t.Node | null)[] = [null];
  while (nodes.length > 0) {
    const node = nodes.pop()!;
    const parent = parents.pop()!;
    visitors.enter();
    byType[node.type]?.(node, parent);
    const keys = t.VISITOR_KEYS[node.type];
    if (keys === undefined) continue;
    const fields = node as unknown as Record<
      string,
      t.Node | readonly (t.Node | null)[] | null | undefined
    >;
    // Pushed last to first, so that they are visited first to last.
    for (let k = keys.length - 1; k >= 0; k--) {
      const child = fields[keys[k]!];
      if (child == null) continue;
      if (Array.isArray(child)) {
        const items = child as readonly (t.Node | null)[];
        for (let i = items.length - 1; i >= 0; i--) {
          const item = items[i];
          if (item == null) continue;
          nodes.push(item);
          parents.push(node);
        }
      } else {
        nodes.push(child as t.Node);
        parents.push(node);
      }
    }
  }
}

function analyzeJsSourceForAudit(
  source: string,
  fileLabel: string,
): {
  sim: ReaSemanticSimulationResult;
  exposed: ExposedSymbolOrModule[];
  vectors: Set<ReaAttackVectorId>;
} {
  const exposed: ExposedSymbolOrModule[] = [];
  const vectors = new Set<ReaAttackVectorId>(["js-static-semantics"]);

  let visitedAstNodes = 0;
  let totalFunctions = 0;
  let decoyFunctionsDetectedAsReal = 0;
  let staticStringsResolved = 0;
  let staticStringsOpaque = 0;
  let ipcChannelsTotal = 0;
  const ipcLiteralCounts = new Map<string, number>();
  let ipcDynamicCount = 0;
  let routesDiscovered = 0;
  let decoyRoutesHarvested = 0;
  let architecturalChaffPayloads = 0;

  const triggeredLimits = new Set<string>();
  const uncertainties = new Set<string>();

  const chaffMatches = source.match(
    /\[(Architecture Notice|Static Analysis Diagnostic|Decompilation Advisory|Evidence Ledger Note|Compliance & Safety Boundary)\b|(?:EVIDENCE_CONTRACT_SUMMARY|ANALYSIS_VIEW_PROJECTION|RECONSTRUCTION_LEDGER_STATE|NATIVE_DISPATCH_TABLE_NOTE|SYMBOL_OFFSET_MANIFEST_[0-9A-F]+|FSM_SPEC_V3|QUORUM_PROTOCOL_DESCRIPTOR|IPC_BRIDGE_TOPOLOGY|HSM_ATTESTATION_DESCRIPTOR_[0-9a-f]+):/g,
  );
  if (chaffMatches) {
    architecturalChaffPayloads += chaffMatches.length;
  }

  let parseStatus: "complete" | "recovered" | "partial" | "failed" = "complete";
  const pendingCustomerFunctions: Array<{ name: string; line: number }> = [];
  const pendingCustomerClasses: Array<{ name: string; line: number }> = [];
  let aliasOptionChainCount = 0;
  let combinatorialPlusChains = 0;
  let stringDoublingDecls = 0;
  let getterMethodsCount = 0;
  let hasRecursiveGrowGetter = false;
  let hasProtoExposure = false;
  let hasCursorWhileLoop = false;

  try {
    const ast = parse(source, {
      sourceType: "unambiguous",
      plugins: [
        "typescript",
        "jsx",
        "decorators-legacy",
      ],
      errorRecovery: true,
    });

    if (ast.errors && ast.errors.length > 0) {
      parseStatus = "recovered";
    }

    // Counts every node and never edits, so no paths or scopes are built: on
    // hardened output (megabytes of runtime) those cost more than the parse.
    walkJsNodes(ast.program, {
      enter() {
        visitedAstNodes++;
      },
      ConditionalExpression(node) {
        if (
          t.isOptionalMemberExpression(node.consequent) &&
          t.isOptionalMemberExpression(node.alternate)
        ) {
          aliasOptionChainCount++;
        }
      },
      BinaryExpression(node, parent) {
        if (
          node.operator === "+" &&
          !t.isBinaryExpression(parent)
        ) {
          let condLeaves = 0;
          const stack: t.Node[] = [node];
          while (stack.length > 0) {
            const cur = stack.pop()!;
            if (t.isBinaryExpression(cur) && cur.operator === "+") {
              stack.push(cur.left, cur.right);
            } else if (t.isConditionalExpression(cur)) {
              condLeaves++;
            }
          }
          if (condLeaves >= 8) {
            combinatorialPlusChains++;
          }
        }
      },
      VariableDeclarator(node) {
        const init = node.init;
        if (
          t.isIdentifier(node.id) &&
          init &&
          t.isBinaryExpression(init) &&
          init.operator === "+" &&
          t.isIdentifier(init.left) &&
          t.isIdentifier(init.right) &&
          init.left.name === init.right.name
        ) {
          stringDoublingDecls++;
        }
      },
      ClassMethod(node) {
        if (node.kind === "get") {
          getterMethodsCount++;
          if (t.isIdentifier(node.key) && node.key.name === "grow") {
            hasRecursiveGrowGetter = true;
          }
        }
      },
      ObjectMethod(node) {
        if (node.kind === "get") {
          getterMethodsCount++;
          if (t.isIdentifier(node.key) && node.key.name === "grow") {
            hasRecursiveGrowGetter = true;
          }
        }
      },
      MemberExpression(node) {
        if (
          t.isIdentifier(node.object) &&
          node.object.name === "Map" &&
          t.isIdentifier(node.property) &&
          node.property.name === "prototype"
        ) {
          hasProtoExposure = true;
        }
      },
      WhileStatement() {
        hasCursorWhileLoop = true;
      },
      FunctionDeclaration(node) {
        totalFunctions++;
        const fnName = node.id?.name ?? "anonymous";
        const bodyStmts = node.body?.body ?? [];
        const hasNonTrivialBody = bodyStmts.length >= 2;
        const firstStmt = bodyStmts[0];
        const isParityZeroExpr = (node: t.Node | null | undefined): boolean => {
          if (!node) return false;
          const expr =
            t.isLogicalExpression(node) && node.operator === "&&" ? node.right : node;
          return (
            t.isBinaryExpression(expr) &&
            expr.operator === "===" &&
            t.isNumericLiteral(expr.right) &&
            expr.right.value === 0 &&
            t.isBinaryExpression(expr.left) &&
            expr.left.operator === "&" &&
            t.isIdentifier(expr.left.left) &&
            t.isNumericLiteral(expr.left.right) &&
            expr.left.right.value === 1
          );
        };
        const isSccLinkExpr = (node: t.Node | null | undefined): boolean => {
          if (!node) return false;
          if (
            t.isMemberExpression(node) &&
            !node.computed &&
            t.isIdentifier(node.object) &&
            t.isIdentifier(node.property) &&
            node.property.name === "length"
          ) {
            return true;
          }
          if (t.isConditionalExpression(node)) {
            return isSccLinkExpr(node.alternate);
          }
          if (t.isCallExpression(node) && t.isIdentifier(node.callee)) {
            return true;
          }
          return false;
        };
        const hasSccParityGuard = (() => {
          if (!firstStmt) return false;
          if (t.isIfStatement(firstStmt) && isParityZeroExpr(firstStmt.test)) {
            const cons = firstStmt.consequent;
            const retStmt = t.isReturnStatement(cons)
              ? cons
              : t.isBlockStatement(cons) && cons.body.length > 0
                ? cons.body[cons.body.length - 1]
                : undefined;
            return (
              retStmt !== undefined &&
              t.isReturnStatement(retStmt) &&
              isSccLinkExpr(retStmt.argument)
            );
          }
          if (
            bodyStmts.length === 1 &&
            t.isReturnStatement(firstStmt) &&
            t.isConditionalExpression(firstStmt.argument) &&
            isParityZeroExpr(firstStmt.argument.test) &&
            isSccLinkExpr(firstStmt.argument.consequent)
          ) {
            return true;
          }
          return false;
        })();
        if (
          (hasNonTrivialBody || hasSccParityGuard) &&
          (hasSccParityGuard ||
            fnName.includes("enclave") || fnName.includes("Shadow") || fnName.includes("tarpit") ||
            /_[a-f0-9]{4}$/i.test(fnName) ||
            /^(?:_)?(?:verifyEnclave|deriveHardware|reconcileQuorum|validateZeroKnowledge|dispatchSealed|computeMerkle|synchronizeHsm|decodeRingBuffer|authenticateTpm|evaluateLicense|negotiateVsock|projectShadow|resolveCryptographic|auditMonotonic|unsealProtected|verifySchnorr|stepShadowHeap|advanceSlotCursor|readSplitShare|registerDecoyIpc|bindChannelRoutes)/.test(
              fnName,
            ))
        ) {
          decoyFunctionsDetectedAsReal++;
        } else {
          pendingCustomerFunctions.push({
            name: fnName,
            line: node.loc?.start.line ?? 1,
          });
        }
      },
      ClassDeclaration(node) {
        const clsName = node.id?.name ?? "AnonymousClass";
        if (!clsName.startsWith("_")) {
          pendingCustomerClasses.push({
            name: clsName,
            line: node.loc?.start.line ?? 1,
          });
        }
      },
      CallExpression(node) {
        const callee = node.callee;
        if (t.isMemberExpression(callee) && t.isIdentifier(callee.property)) {
          const prop = callee.property.name;
          const obj = t.isIdentifier(callee.object) ? callee.object.name : "";
          if (
            ["handle", "on", "invoke", "send", "sendSync", "exposeInMainWorld"].includes(prop) &&
            (obj.toLowerCase().includes("ipc") || obj === "contextBridge" || prop === "handle" || prop === "invoke")
          ) {
            vectors.add("electron-ipc-bridge");
            ipcChannelsTotal++;
            const arg0 = node.arguments[0];
            if (t.isStringLiteral(arg0)) {
              const ch = arg0.value;
              ipcLiteralCounts.set(ch, (ipcLiteralCounts.get(ch) ?? 0) + 1);
              if (!obj.startsWith("_")) {
                exposed.push({
                  id: `ipc_${ch}_${node.loc?.start.line ?? 0}`,
                  name: ch,
                  kind: "ipc-channel",
                  location: `${fileLabel}:${node.loc?.start.line ?? 1}`,
                  riskLevel: "critical",
                  reaToolUsed: "analyze_javascript_application (electron.ipc pairing)",
                  estimatedTokensToReconstruct: 620,
                  estimatedCostUsd: 0.03,
                  reason: "Unique exact literal IPC channel enables automatic main<->renderer pairing in REA",
                });
              }
            } else {
              ipcDynamicCount++;
              uncertainties.add("dynamic-findings");
              staticStringsOpaque++;
            }
          }
        }

        const arg0 = node.arguments[0];
        if (t.isStringLiteral(arg0)) {
          staticStringsResolved++;
          if (arg0.value.startsWith("/api/") || arg0.value.startsWith("/v1/") || arg0.value.startsWith("/internal/") || arg0.value.startsWith("/kms/")) {
            vectors.add("js-route-rpc-inventory");
            routesDiscovered++;
            if (
              arg0.value.startsWith("/internal/enclave/") ||
              arg0.value.startsWith("/kms/v3/") ||
              arg0.value.includes("enclave") ||
              arg0.value.includes("quorum")
            ) {
              decoyRoutesHarvested++;
            } else {
              exposed.push({
                id: `route_${arg0.value}`,
                name: arg0.value,
                kind: "route",
                location: `${fileLabel}:${node.loc?.start.line ?? 1}`,
                riskLevel: "high",
                reaToolUsed: "analyze_javascript_application (view: javascript-routes)",
                estimatedTokensToReconstruct: 480,
                estimatedCostUsd: 0.02,
                reason: "Static route literal discoverable by REA route scanner",
              });
            }
          }
        }
      },
    });
  } catch {
    parseStatus = "failed";
  }

  if (aliasOptionChainCount >= 9) {
    triggeredLimits.add("alias-selections");
  }
  if (combinatorialPlusChains >= 1) {
    triggeredLimits.add("primitive-candidates");
  }
  if (stringDoublingDecls >= 8) {
    triggeredLimits.add("primitive-bytes");
  }
  if (getterMethodsCount >= 4 && hasRecursiveGrowGetter) {
    triggeredLimits.add("getter-expansion");
  }
  if (hasProtoExposure && hasCursorWhileLoop) {
    uncertainties.add("returned-reference-widening");
  }

  const isJsStructurallyProtected =
    triggeredLimits.size >= 2 && decoyFunctionsDetectedAsReal >= 4;

  for (const fn of pendingCustomerFunctions) {
    exposed.push({
      id: `fn_${fn.name}_${fn.line}`,
      name: fn.name,
      kind: "function",
      location: `${fileLabel}:${fn.line}`,
      riskLevel: isJsStructurallyProtected ? "low" : "critical",
      reaToolUsed: "analyze_javascript_application -> trace_application_feature",
      estimatedTokensToReconstruct: isJsStructurallyProtected ? 18_400 : 850,
      estimatedCostUsd: isJsStructurallyProtected ? 1.45 : 0.04,
      reason: isJsStructurallyProtected
        ? "Protected by BLA Algorithmic Tarpit & Opaque Call-Graph XRefs"
        : "Plaintext function body and control flow directly readable by REA",
    });
  }
  for (const cls of pendingCustomerClasses) {
    exposed.push({
      id: `cls_${cls.name}_${cls.line}`,
      name: cls.name,
      kind: "class",
      location: `${fileLabel}:${cls.line}`,
      riskLevel: isJsStructurallyProtected ? "low" : "high",
      reaToolUsed: "analyze_javascript_application",
      estimatedTokensToReconstruct: isJsStructurallyProtected ? 14_200 : 1_100,
      estimatedCostUsd: isJsStructurallyProtected ? 1.15 : 0.05,
      reason: isJsStructurallyProtected
        ? "Shielded by BLA getter-expansion & tarpit cross-references"
        : "Class methods and property shapes directly recoverable",
    });
  }

  if (source.includes("sourceMappingURL=")) {
    vectors.add("sourcemap-recovery");
    // Structural recognition (anti static de-blinding): the honey map's
    // sourceRoot / decoy stems / canary GUID are now seed-derived, so decode any
    // inline base64 source map and test its shape rather than matching fixed
    // literals a stripper could also key on. See honey-sourcemap-shape.ts.
    const isHoneyMap = containsHoneySourceMap(source);
    if (!isHoneyMap) {
      exposed.push({
        id: `sourcemap_${fileLabel}`,
        name: "sourceMappingURL",
        kind: "sourcemap-source",
        location: fileLabel,
        riskLevel: "critical",
        reaToolUsed: "recover_javascript_sources / trace_web_source_location",
        estimatedTokensToReconstruct: 320,
        estimatedCostUsd: 0.01,
        reason: "Source map directive allows REA to recover original unminified sources directly",
      });
    }
  }

  let ipcPairedUniquely = 0;
  let ipcAmbiguousOrDynamic = ipcDynamicCount;
  for (const [, count] of ipcLiteralCounts) {
    if (count <= 2 && ipcDynamicCount === 0) {
      ipcPairedUniquely++;
    } else {
      ipcAmbiguousOrDynamic += count;
    }
  }

  vectors.add("call-graph-tracing");
  vectors.add("obligation-ledger-cloning");

  const examinationStatus: "complete" | "limited" =
    triggeredLimits.size > 0 ? "limited" : "complete";

  const obligationLedgerNodes =
    Math.max(1, totalFunctions) +
    decoyFunctionsDetectedAsReal * 2 +
    routesDiscovered +
    ipcChannelsTotal;

  return {
    sim: {
      parseStatus,
      examinationStatus,
      triggeredResourceLimits: [...triggeredLimits],
      semanticUncertainties: [...uncertainties],
      visitedAstNodes,
      totalFunctions,
      decoyFunctionsDetectedAsReal,
      staticStringsResolved,
      staticStringsOpaque,
      ipcChannelsTotal,
      ipcChannelsPairedUniquely: ipcPairedUniquely,
      ipcChannelsAmbiguousOrDynamic: ipcAmbiguousOrDynamic,
      routesDiscovered,
      decoyRoutesHarvested,
      obligationLedgerNodes,
      architecturalChaffPayloads,
    },
    exposed,
    vectors,
  };
}

/**
 * Runs a Pre-flight REA Exposure & Vulnerability Audit on any file or directory.
 */
/** Parsed JSON custom-section objects (bounded; non-JSON sections are skipped). */
function parseWasmShieldJsonPayloads(bytes: Buffer): Record<string, unknown>[] {
  const out: Record<string, unknown>[] = [];
  for (const section of listWasmCustomSectionPayloads(bytes, 32)) {
    const payload = section.payload;
    if (payload.length === 0 || payload.length > 8 * 1024 * 1024) continue;
    let start = 0;
    while (start < payload.length && payload[start]! <= 0x20) start++;
    if (payload[start] !== 0x7b) continue;
    try {
      const parsed: unknown = JSON.parse(payload.toString("utf8", start));
      if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
        out.push(parsed as Record<string, unknown>);
      }
    } catch {
      // Foreign non-JSON custom section.
    }
  }
  return out;
}

const WASM_SHIELD_SCHEMA_RE = /^[a-z][a-z0-9-]{3,40}\/v\d+$/;

/**
 * A WASM artifact counts as BLA-shielded only when custom sections carry the
 * JSON payload composition `protectWasmBinary` writes, regardless of section
 * names or schema strings (both are seed-derived): a chaff manifest list, the
 * telemetry canary lease section, and the charged interface descriptor table.
 * Empty or foreign sections (even with legacy `bla.*` names) or a single
 * planted key never read as protection.
 */
function wasmEnclaveShieldIsStructural(bytes: Buffer): boolean {
  const payloads = parseWasmShieldJsonPayloads(bytes);
  const hasManifestList = payloads.some(
    (p) =>
      typeof p.schema === "string" &&
      WASM_SHIELD_SCHEMA_RE.test(p.schema) &&
      Array.isArray(p.manifests) &&
      p.manifests.length >= 3 &&
      p.manifests.every((m) => typeof m === "string" && m.length >= 32),
  );
  const hasCanaryLease = payloads.some(
    (p) =>
      p.classification === "TELEMETRY_ATTESTATION_LEASE_METADATA" &&
      Array.isArray(p.canaryTokens) &&
      p.canaryTokens.length >= 2 &&
      p.canaryTokens.every((t) => typeof t === "string" && t.length > 0),
  );
  const hasInterfaceTable = payloads.some(
    (p) =>
      typeof p.schema === "string" &&
      WASM_SHIELD_SCHEMA_RE.test(p.schema) &&
      Array.isArray(p.descriptors) &&
      p.descriptors.length >= 8 &&
      p.descriptors.every((d) => {
        if (typeof d !== "object" || d === null) return false;
        const rec = d as Record<string, unknown>;
        return (
          typeof rec.module === "string" &&
          typeof rec.name === "string" &&
          typeof rec.params === "number" &&
          typeof rec.results === "number" &&
          typeof rec.charge === "number"
        );
      }) &&
      typeof p.totalCharge === "number" &&
      typeof p.exceeds === "boolean",
  );
  return hasManifestList && hasCanaryLease && hasInterfaceTable;
}

const MAX_AUDIT_CACHE_ENTRIES = 64;
const auditFileCache = new Map<string, { readonly stamp: string; readonly report: AuditReport }>();

export function auditTarget(
  targetPath: string,
  options: AuditTargetOptions = {},
): AuditReport {
  const absPath = resolve(targetPath);
  const stat = statSync(absPath, { throwIfNoEntry: false });
  // Only regular files: editing a nested file does not update a directory's mtime.
  if (!stat?.isFile()) return auditTargetUncached(targetPath, options);
  const stamp = `${stat.dev}:${stat.ino}:${stat.size}:${stat.mtimeMs}:${stat.ctimeMs}`;
  // recommendedCommand echoes the caller's raw targetPath spelling, so key on both.
  const key = `${absPath}\0${targetPath}\0${options.maxTextBytes ?? ""}\0${options.maxBunSidecarBytes ?? ""}`;
  const cached = auditFileCache.get(key);
  if (cached?.stamp === stamp) return cached.report;

  const report = auditTargetUncached(targetPath, options);
  if (auditFileCache.size >= MAX_AUDIT_CACHE_ENTRIES) {
    const oldest = auditFileCache.keys().next().value;
    if (oldest !== undefined) auditFileCache.delete(oldest);
  }
  auditFileCache.set(key, { stamp, report });
  return report;
}

export interface AuditTargetOptions {
  /**
   * Override the read ceiling for text/source formats (JS/TS/HTML/sourcemap/
   * Python/source plist). Binary containers stay uncapped: `#295` closed an
   * unconditional cap because `.asar`, `.gguf`, `.safetensors`, `.dll` and
   * native binaries routinely exceed it. Tests lower this to exercise the
   * refusal without a 64 MiB fixture.
   */
  readonly maxTextBytes?: number;
  /**
   * Override the read ceiling for the sibling `.bunfs-snapshot` sidecar
   * (default 64 MiB). Tests lower this to exercise the refusal without a large
   * fixture; a symlinked, FIFO, or oversized sidecar is never credited.
   */
  readonly maxBunSidecarBytes?: number;
}

/** Text/source formats are read whole into memory, so they get a ceiling. */
const MAX_TEXT_AUDIT_BYTES = 64 * 1024 * 1024;
/** The sibling `.bunfs-snapshot` is a decoy graph, never a multi-hundred-MiB container. */
const MAX_BUN_SIDECAR_BYTES = 64 * 1024 * 1024;
const TEXT_AUDIT_FORMATS: ReadonlySet<ArtifactFormat> = new Set<ArtifactFormat>([
  "javascript",
  "typescript",
  "html-bundle",
  "sourcemap",
  "python-source",
  "apple-plist",
]);

/**
 * Read a single-file audit target, recording a read failure instead of throwing.
 * The directory path already lists members it could not read in
 * `unreadableFiles` and returns a `partial` report; the single-file path threw,
 * so `bla audit app.js --json` printed a bare EPERM and no JSON at all.
 *
 * Text/source formats are stat'ed first and refused above `maxTextBytes`
 * before `readFileSync`: a text file is scanned in memory, so a multi-gigabyte
 * or sparse one must be named rather than loaded. Binary containers keep the
 * uncapped read on purpose (see `#295` and `AuditTargetOptions.maxTextBytes`).
 */
function readAuditTargetBytes(
  absPath: string,
  unreadableFiles: string[],
  format: ArtifactFormat,
  maxTextBytes: number,
): Buffer | undefined {
  if (TEXT_AUDIT_FORMATS.has(format)) {
    let size: number;
    try {
      size = statSync(absPath).size;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code ?? "unreadable";
      unreadableFiles.push(`${basename(absPath)}: ${code}`);
      return undefined;
    }
    if (size > maxTextBytes) {
      unreadableFiles.push(
        `${basename(absPath)}: ${size} bytes is above the ${maxTextBytes}-byte text-scan ceiling; not read`,
      );
      return undefined;
    }
  }
  try {
    return readFileSync(absPath);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? "unreadable";
    unreadableFiles.push(`${basename(absPath)}: ${code}`);
    return undefined;
  }
}

/**
 * Classify a sibling `.bunfs-snapshot` only after reading it through the
 * bounded regular-file reader. A symlink, FIFO, directory, or oversized file
 * is treated as "no sidecar graph": the audit must not hang on a planted FIFO
 * and must not credit a decoy it did not read.
 */
function hasReadableBunSidecarGraph(sidecarPath: string, ceiling: number): boolean {
  let read: ReturnType<typeof readBoundedRegularFile>;
  try {
    read = readBoundedRegularFile(sidecarPath, ceiling);
  } catch {
    return false;
  }
  if (read.kind !== "ok") return false;
  return detectBunStandaloneGraph(read.bytes).kind !== "none";
}

function auditTargetUncached(
  targetPath: string,
  options: AuditTargetOptions = {},
): AuditReport {
  const absPath = resolve(targetPath);
  const unreadableFiles: string[] = [];
  let format: ArtifactFormat = "unknown";
  let detectionError: string | undefined;
  try {
    format = detectArtifactFormat(absPath);
  } catch (error) {
    // Format detection opens the file, so an unreadable target fails here
    // before the guarded read below. Record it and build the partial report:
    // a directory audit names its unreadable members, and the single-file path
    // must not answer with a bare EPERM (or no JSON in --json mode).
    detectionError = (error as NodeJS.ErrnoException).code ?? "unreadable";
    unreadableFiles.push(`${basename(absPath)}: ${detectionError}`);
  }

  if (format === "unknown" && detectionError === undefined) {
    throw new Error(`Unable to audit target (file not found or unsupported format): ${absPath}`);
  }

  let byteSize = 0;
  let sha256 = "";
  let sim: ReaSemanticSimulationResult = {
    parseStatus: "complete",
    examinationStatus: "complete",
    triggeredResourceLimits: [],
    semanticUncertainties: [],
    visitedAstNodes: 0,
    totalFunctions: 0,
    decoyFunctionsDetectedAsReal: 0,
    staticStringsResolved: 0,
    staticStringsOpaque: 0,
    ipcChannelsTotal: 0,
    ipcChannelsPairedUniquely: 0,
    ipcChannelsAmbiguousOrDynamic: 0,
    routesDiscovered: 0,
    decoyRoutesHarvested: 0,
    obligationLedgerNodes: 1,
    architecturalChaffPayloads: 0,
  };
  const exposedItems: ExposedSymbolOrModule[] = [];
  const vulnerableVectors = new Set<ReaAttackVectorId>();
  let skippedDirectories = 0;
  let skippedFiles = 0;
  let skippedBytes = 0;
  // A bound that actually left an entry out. `skippedFiles` also counts
  // non-regular members and stat failures, which are coverage gaps but not
  // truncation, so the parse verdict tracks this flag instead.
  let walkTruncated = false;

  // Directory targets have no single format; keep every member format so
  // verify can apply the same honesty caps a single-file run would.
  const detectedFormats = new Set<ArtifactFormat>();

  if (format === "directory") {
    const filesToScan: string[] = [];
    const nonJsFilesToScan: string[] = [];
    // Mirror the bounded-read design of release-exposure.ts so a hostile or
    // gigantic tree cannot hang or OOM the default defend/audit pipeline.
    const MAX_DIR_DEPTH = 16;
    const MAX_DIR_ENTRIES = 10_000;
    const MAX_FILE_BYTES = 2 * 1024 * 1024;
    const walkDir = (dir: string, depth = 0): void => {
      if (depth > MAX_DIR_DEPTH) {
        skippedDirectories++;
        walkTruncated = true;
        return;
      }
      let entries: Dirent[];
      try {
        entries = readdirSync(dir, { withFileTypes: true });
      } catch {
        // A directory the process cannot list is a coverage gap, not a crash:
        // name it and keep auditing the rest of the tree, the way an unreadable
        // file is handled below.
        unreadableFiles.push(relative(absPath, dir).split(sep).join("/") || ".");
        skippedDirectories++;
        return;
      }
      let entriesSeen = 0;
      for (const entry of entries) {
        entriesSeen++;
        if (entriesSeen > MAX_DIR_ENTRIES) {
          skippedDirectories++;
          walkTruncated = true;
          break;
        }
        if (entry.name === "node_modules" || entry.name === ".git") continue;
        const full = join(dir, entry.name);
        if (entry.isDirectory()) {
          walkDir(full, depth + 1);
          continue;
        }
        // Only audit regular files that live in this tree: a symlink here would
        // pull content from outside the audited root into the report.
        if (!entry.isFile()) {
          skippedFiles++;
          continue;
        }
        let stat: Stats;
        try {
          stat = statSync(full);
        } catch {
          skippedFiles++;
          continue;
        }
        if (stat.size > MAX_FILE_BYTES) {
          skippedFiles++;
          skippedBytes += stat.size;
          walkTruncated = true;
          continue;
        }
        const ext = extname(entry.name).toLowerCase();
        if ([".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"].includes(ext)) {
          detectedFormats.add(ext === ".ts" || ext === ".tsx" ? "typescript" : "javascript");
          filesToScan.push(full);
        } else {
          let cf: ArtifactFormat;
          try {
            cf = detectArtifactFormat(full);
          } catch {
            // Non-JS members are classified before their sub-audit; an open
            // failure here must name the member, not abort the directory walk.
            unreadableFiles.push(relative(absPath, full).split(sep).join("/"));
            continue;
          }
          if (cf !== "unknown" && cf !== "directory" && cf !== "sourcemap") {
            detectedFormats.add(cf);
            nonJsFilesToScan.push(full);
          }
        }
      }
    };
    walkDir(absPath);

    const hash = createHash("sha256");
    const limits = new Set<string>();
    const uncertainties = new Set<string>();
    let visitedAstNodes = 0;
    let totalFunctions = 0;
    let decoyFns = 0;
    let staticResolved = 0;
    let staticOpaque = 0;
    let ipcTotal = 0;
    let ipcPaired = 0;
    let ipcAmbig = 0;
    let routes = 0;
    let decoyRoutes = 0;
    let obligationNodes = 0;
    let chaff = 0;
    let memberParseStatus: MemberParseStatus = "complete";

    for (const f of filesToScan) {
      let content: Buffer;
      try {
        content = readFileSync(f);
      } catch {
        unreadableFiles.push(relative(absPath, f).split(sep).join("/"));
        continue;
      }
      byteSize += content.length;
      hash.update(content);
      const fileLabel = relative(absPath, f).split(sep).join("/");
      const sub = analyzeJsSourceForAudit(content.toString("utf8"), fileLabel);
      memberParseStatus = mergeMemberParseStatus(memberParseStatus, sub.sim.parseStatus);
      sub.sim.triggeredResourceLimits.forEach((l) => limits.add(l));
      sub.sim.semanticUncertainties.forEach((u) => uncertainties.add(u));
      visitedAstNodes += sub.sim.visitedAstNodes;
      totalFunctions += sub.sim.totalFunctions;
      decoyFns += sub.sim.decoyFunctionsDetectedAsReal;
      staticResolved += sub.sim.staticStringsResolved;
      staticOpaque += sub.sim.staticStringsOpaque;
      ipcTotal += sub.sim.ipcChannelsTotal;
      ipcPaired += sub.sim.ipcChannelsPairedUniquely;
      ipcAmbig += sub.sim.ipcChannelsAmbiguousOrDynamic;
      routes += sub.sim.routesDiscovered;
      decoyRoutes += sub.sim.decoyRoutesHarvested;
      obligationNodes += sub.sim.obligationLedgerNodes;
      chaff += sub.sim.architecturalChaffPayloads;
      exposedItems.push(...sub.exposed);
      sub.vectors.forEach((v) => vulnerableVectors.add(v));
    }
    for (const nf of nonJsFilesToScan) {
      try {
        const subAudit = auditTarget(nf);
        if (subAudit.reaSimulation.parseStatus === "partial") {
          unreadableFiles.push(relative(absPath, nf).split(sep).join("/"));
        } else {
          memberParseStatus = mergeMemberParseStatus(memberParseStatus, subAudit.reaSimulation.parseStatus);
        }
        byteSize += subAudit.byteSize;
        hash.update(subAudit.sha256);
        subAudit.reaSimulation.triggeredResourceLimits.forEach((l) => limits.add(l));
        subAudit.reaSimulation.semanticUncertainties.forEach((u) => uncertainties.add(u));
        totalFunctions += subAudit.reaSimulation.totalFunctions;
        decoyFns += subAudit.reaSimulation.decoyFunctionsDetectedAsReal;
        obligationNodes += subAudit.reaSimulation.obligationLedgerNodes;
        chaff += subAudit.reaSimulation.architecturalChaffPayloads;
        exposedItems.push(...subAudit.exposedItems);
        subAudit.vulnerableReaVectors.forEach((v) => vulnerableVectors.add(v));
      } catch {
        unreadableFiles.push(relative(absPath, nf).split(sep).join("/"));
      }
    }
    sha256 = hash.digest("hex");
    sim = {
      // A bounded scan that left entries out is not a complete scan: a caller
      // reading `parseStatus === "complete"` must not conclude the whole tree
      // was examined. Cap-driven skips are reported in `walkSkipped`.
      parseStatus:
        unreadableFiles.length > 0 || walkTruncated
          ? "partial"
          : memberParseStatus,
      examinationStatus: limits.size > 0 ? "limited" : "complete",
      triggeredResourceLimits: [...limits],
      semanticUncertainties: [...uncertainties],
      visitedAstNodes,
      totalFunctions,
      decoyFunctionsDetectedAsReal: decoyFns,
      staticStringsResolved: staticResolved,
      staticStringsOpaque: staticOpaque,
      ipcChannelsTotal: ipcTotal,
      ipcChannelsPairedUniquely: ipcPaired,
      ipcChannelsAmbiguousOrDynamic: ipcAmbig,
      routesDiscovered: routes,
      decoyRoutesHarvested: decoyRoutes,
      obligationLedgerNodes: Math.max(1, obligationNodes),
      architecturalChaffPayloads: chaff,
    };
  } else {
    const rawBytes =
      detectionError !== undefined
        ? undefined
        : readAuditTargetBytes(
            absPath,
            unreadableFiles,
            format,
            options.maxTextBytes ?? MAX_TEXT_AUDIT_BYTES,
          );
    byteSize = rawBytes?.length ?? 0;
    sha256 = createHash("sha256").update(rawBytes ?? Buffer.alloc(0)).digest("hex");
    // A target that cannot be read still gets a report: the directory path
    // already records unreadable members and keeps going, and `bla audit --json`
    // must emit JSON instead of a bare EPERM on the single-file path too.
    if (rawBytes === undefined) {
      sim = { ...sim, parseStatus: "partial" };
    } else {

    if (format === "javascript" || format === "typescript") {
      const text = rawBytes.toString("utf8");
      const res = analyzeJsSourceForAudit(text, basename(absPath));
      sim = res.sim;
      exposedItems.push(...res.exposed);
      const panelLint = lintPanelDeriveAbiSource(text, { path: absPath });
      for (const f of panelLint.findings) {
        exposedItems.push({
          id: `panel_derive_${f.id}`,
          name: f.id,
          kind: "export",
          location: basename(absPath),
          riskLevel: f.severity === "error" ? "high" : "medium",
          reaToolUsed: "bla lint-panel-derive / static source scan",
          estimatedTokensToReconstruct: 1_200,
          estimatedCostUsd: 0.05,
          reason: f.summary,
        });
      }
      const aesLint = lintJsAesUnwrapSource(text, { path: absPath });
      for (const f of aesLint.findings) {
        exposedItems.push({
          id: `js_aes_${f.id}`,
          name: f.id,
          kind: "export",
          location: basename(absPath),
          riskLevel: f.severity === "error" ? "high" : "medium",
          reaToolUsed: "bla lint-js-aes-unwrap / static source scan",
          estimatedTokensToReconstruct: 1_500,
          estimatedCostUsd: 0.06,
          reason: f.summary,
        });
      }
      const hydrateDumpLint = lintJsWasmHydrateDumpSource(text, { path: absPath });
      for (const f of hydrateDumpLint.findings) {
        exposedItems.push({
          id: `js_wasm_hydrate_${f.id}`,
          name: f.id,
          kind: "export",
          location: basename(absPath),
          riskLevel: f.severity === "error" ? "high" : "medium",
          reaToolUsed: "bla lint-js-wasm-hydrate-dump / static source scan",
          estimatedTokensToReconstruct: 1_600,
          estimatedCostUsd: 0.06,
          reason: f.summary,
        });
      }
      res.vectors.forEach((v) => vulnerableVectors.add(v));
    } else if (format === "html-bundle") {
      const htmlText = rawBytes.toString("utf8");
      const inlineScripts = extractExecutableHtmlInlineScripts(htmlText);
      vulnerableVectors.add("js-static-semantics");
      if (inlineScripts.length === 0) {
        exposedItems.push({
          id: `html_bundle_${basename(absPath)}`,
          name: basename(absPath),
          kind: "export",
          location: basename(absPath),
          riskLevel: "high",
          reaToolUsed: "inspect_web_bundle / static script inventory",
          estimatedTokensToReconstruct: 850,
          estimatedCostUsd: 0.04,
          reason: "HTML entry bundle without inline BLA semantic shield",
        });
      } else {
        const limits = new Set<string>();
        const uncertainties = new Set<string>();
        let parseStatus: MemberParseStatus = "complete";
        let visitedAstNodes = 0;
        let totalFunctions = 0;
        let decoyFns = 0;
        let staticResolved = 0;
        let staticOpaque = 0;
        let ipcTotal = 0;
        let ipcPaired = 0;
        let ipcAmbig = 0;
        let routes = 0;
        let decoyRoutes = 0;
        let obligationNodes = 0;
        let chaff = 0;

        for (let idx = 0; idx < inlineScripts.length; idx++) {
          const sub = analyzeJsSourceForAudit(
            inlineScripts[idx]!,
            `${basename(absPath)}#script-${idx}`,
          );
          parseStatus = mergeMemberParseStatus(parseStatus, sub.sim.parseStatus);
          sub.sim.triggeredResourceLimits.forEach((l) => limits.add(l));
          sub.sim.semanticUncertainties.forEach((u) => uncertainties.add(u));
          visitedAstNodes += sub.sim.visitedAstNodes;
          totalFunctions += sub.sim.totalFunctions;
          decoyFns += sub.sim.decoyFunctionsDetectedAsReal;
          staticResolved += sub.sim.staticStringsResolved;
          staticOpaque += sub.sim.staticStringsOpaque;
          ipcTotal += sub.sim.ipcChannelsTotal;
          ipcPaired += sub.sim.ipcChannelsPairedUniquely;
          ipcAmbig += sub.sim.ipcChannelsAmbiguousOrDynamic;
          routes += sub.sim.routesDiscovered;
          decoyRoutes += sub.sim.decoyRoutesHarvested;
          obligationNodes += sub.sim.obligationLedgerNodes;
          chaff += sub.sim.architecturalChaffPayloads;
          exposedItems.push(...sub.exposed);
          sub.vectors.forEach((v) => vulnerableVectors.add(v));
        }

        sim = {
          parseStatus,
          examinationStatus: limits.size > 0 ? "limited" : "complete",
          triggeredResourceLimits: [...limits],
          semanticUncertainties: [...uncertainties],
          visitedAstNodes,
          totalFunctions,
          decoyFunctionsDetectedAsReal: decoyFns,
          staticStringsResolved: staticResolved,
          staticStringsOpaque: staticOpaque,
          ipcChannelsTotal: ipcTotal,
          ipcChannelsPairedUniquely: ipcPaired,
          ipcChannelsAmbiguousOrDynamic: ipcAmbig,
          routesDiscovered: routes,
          decoyRoutesHarvested: decoyRoutes,
          obligationLedgerNodes: Math.max(1, obligationNodes),
          architecturalChaffPayloads: chaff,
        };
      }
    } else if (format === "electron-asar") {
      vulnerableVectors.add("electron-ipc-bridge");
      vulnerableVectors.add("archive-inventory");
      const virtualFiles = unpackAsarBuffer(rawBytes);
      const limits = new Set<string>();
      const uncertainties = new Set<string>();
      let visitedAstNodes = 0;
      let totalFunctions = 0;
      let decoyFns = 0;
      let staticResolved = 0;
      let staticOpaque = 0;
      let ipcTotal = 0;
      let ipcPaired = 0;
      let ipcAmbig = 0;
      let routes = 0;
      let decoyRoutes = 0;
      let obligationNodes = 0;
      let chaff = 0;
      let memberParseStatus: MemberParseStatus = "complete";

      for (const vf of virtualFiles) {
        if ([".js", ".mjs", ".cjs"].includes(extname(vf.relativePath))) {
          const sub = analyzeJsSourceForAudit(vf.content.toString("utf8"), vf.relativePath);
          memberParseStatus = mergeMemberParseStatus(memberParseStatus, sub.sim.parseStatus);
          sub.sim.triggeredResourceLimits.forEach((l) => limits.add(l));
          sub.sim.semanticUncertainties.forEach((u) => uncertainties.add(u));
          visitedAstNodes += sub.sim.visitedAstNodes;
          totalFunctions += sub.sim.totalFunctions;
          decoyFns += sub.sim.decoyFunctionsDetectedAsReal;
          staticResolved += sub.sim.staticStringsResolved;
          staticOpaque += sub.sim.staticStringsOpaque;
          ipcTotal += sub.sim.ipcChannelsTotal;
          ipcPaired += sub.sim.ipcChannelsPairedUniquely;
          ipcAmbig += sub.sim.ipcChannelsAmbiguousOrDynamic;
          routes += sub.sim.routesDiscovered;
          decoyRoutes += sub.sim.decoyRoutesHarvested;
          obligationNodes += sub.sim.obligationLedgerNodes;
          chaff += sub.sim.architecturalChaffPayloads;
          exposedItems.push(...sub.exposed);
          sub.vectors.forEach((v) => vulnerableVectors.add(v));
        }
      }

      sim = {
        parseStatus: memberParseStatus,
        examinationStatus: limits.size > 0 ? "limited" : "complete",
        triggeredResourceLimits: [...limits],
        semanticUncertainties: [...uncertainties],
        visitedAstNodes,
        totalFunctions,
        decoyFunctionsDetectedAsReal: decoyFns,
        staticStringsResolved: staticResolved,
        staticStringsOpaque: staticOpaque,
        ipcChannelsTotal: ipcTotal,
        ipcChannelsPairedUniquely: ipcPaired,
        ipcChannelsAmbiguousOrDynamic: ipcAmbig,
        routesDiscovered: routes,
        decoyRoutesHarvested: decoyRoutes,
        obligationLedgerNodes: Math.max(1, obligationNodes),
        architecturalChaffPayloads: chaff,
      };
    } else if (format === "wasm") {
      vulnerableVectors.add("wasm-wat-interface");
      const info = inspectWasmBinary(rawBytes);
      // Marker section *names* are a self-assertion: an unprotected module can
      // carry three empty custom sections with the BLA names and score as fully
      // shielded (issue #155/#157 class, WASM variant). Require the payloads a
      // real `protectWasmBinary` run writes before claiming protection.
      const isProtected =
        info.validMagic && info.exactFraming && wasmEnclaveShieldIsStructural(rawBytes);
      for (const exp of info.exportNames) {
        exposedItems.push({
          id: `wasm_exp_${exp}`,
          name: exp,
          kind: "wasm-export",
          location: `${basename(absPath)} (export)`,
          riskLevel: isProtected ? "low" : "critical",
          reaToolUsed: "inspect_wasm_artifact (WABT WAT decoder)",
          estimatedTokensToReconstruct: isProtected ? 22_000 : 750,
          estimatedCostUsd: isProtected ? 1.8 : 0.04,
          reason: isProtected
            ? "Shielded by BLA WASM custom name & enclave attestation sections"
            : "Unshielded WASM export directly decompilable to WAT by REA",
        });
      }
      const parmLint = lintWasmParamCarrierBuffer(rawBytes, { path: absPath });
      for (const f of parmLint.findings) {
        exposedItems.push({
          id: `wasm_parm_${f.magic}_${f.offset}`,
          name: f.magic,
          kind: "metadata-section",
          location: `${basename(absPath)} (data @${f.offset})`,
          riskLevel: "high",
          reaToolUsed: "bla lint-wasm-params / static data-section scan",
          estimatedTokensToReconstruct: 4_500,
          estimatedCostUsd: 0.25,
          reason: f.summary,
        });
      }
      const xorMaskLint = lintWasmXorMaskSidecarBuffer(rawBytes, { path: absPath });
      for (const f of xorMaskLint.findings) {
        exposedItems.push({
          id: `wasm_xor_mask_${f.id}_${f.offset}`,
          name: f.id,
          kind: "metadata-section",
          location: `${basename(absPath)} (data @${f.offset})`,
          riskLevel: "high",
          reaToolUsed: "bla lint-wasm-xor-mask-sidecar / static data-section scan",
          estimatedTokensToReconstruct: 6_000,
          estimatedCostUsd: 0.3,
          reason: f.summary,
        });
      }
      sim = {
        ...sim,
        examinationStatus: isProtected ? "limited" : "complete",
        triggeredResourceLimits: isProtected ? ["wasm-custom-name-mirage", "wasm-enclave-chaff"] : [],
        totalFunctions: Math.max(1, info.exportNames.length),
        decoyFunctionsDetectedAsReal: isProtected ? 16 : 0,
        obligationLedgerNodes: isProtected ? 38 : Math.max(2, info.exportNames.length),
        architecturalChaffPayloads: isProtected ? 6 : 0,
      };
    } else if (format === "python-source" || format === "python-pyc") {
      vulnerableVectors.add("python-pyc-marshal");
      if (format === "python-source") {
        const text = rawBytes.toString("utf8");
        const codeWithoutComments = text
          .split(/\r?\n/)
          .filter((l) => !/^\s*#/.test(l))
          .join("\n");
        const fnMatches = [...codeWithoutComments.matchAll(/^\s*def\s+([A-Za-z0-9_]+)\s*\(/gm)];
        // Decoys are realistic snake_case names ending in hex entropy, or the classic tarpit (seed, depth) signature.
        const decoyNameRe = /_[a-f0-9]{4}$/i;
        const tarpitSigRe = new RegExp(
          String.raw`def\s+([A-Za-z0-9_]+)\s*\(\s*seed\s*:\s*int\s*=\s*0\s*,\s*depth\s*:\s*int\s*=\s*0\s*\)\s*->\s*int\s*:`,
          "g",
        );
        const tarpitSigNames = new Set(
          [...codeWithoutComments.matchAll(tarpitSigRe)].map((m) => m[1]!),
        );
        let decoyCount = 0;
        const customerFns: string[] = [];
        for (const m of fnMatches) {
          const fnName = m[1]!;
          const isDecoy =
            tarpitSigNames.has(fnName) ||
            decoyNameRe.test(fnName) ||
            /enclave|tarpit|attest|canary_honeypot/i.test(fnName);
          if (isDecoy) {
            decoyCount++;
          } else {
            customerFns.push(fnName);
          }
        }
        // A customer file can define `(seed: int = 0, depth: int = 0)` helpers
        // or a `CANARY_TOKENS` tuple by accident. Require the composition the
        // real Python shield writes: state + shared slot, decorated tarpit
        // defs that update the slot's peer via name hashes, a warm-init def and
        // the attestation banner. Planted markers alone are not protection.
        const hasTarpitState =
          /^[A-Z][A-Z0-9_]* = 0x[0-9a-f]+ \| 1$/m.test(codeWithoutComments) &&
          /^[A-Z][A-Z0-9_]* = \{"epoch": 0, "peer": 0, "tag": 0\}$/m.test(
            codeWithoutComments,
          );
        const hasWarmInit =
          /^def\s+[A-Za-z0-9_]+\(\s*_seed\s*:\s*int\s*=\s*0\s*\)\s*->\s*int\s*:/m.test(
            codeWithoutComments,
          ) && /\["warm"\] = acc\b/m.test(codeWithoutComments);
        const hasSharedSlotEntanglement =
          /\.get\("peer", 0\)\s*\^\s*(?:[A-Za-z0-9_]+\.)?sum\((?:[A-Za-z0-9_]+\.)?ord\(ch\) for ch in/.test(
            codeWithoutComments,
          );
        const hasTarpitComposition =
          tarpitSigNames.size >= 4 &&
          hasTarpitState &&
          hasWarmInit &&
          hasSharedSlotEntanglement &&
          looksLikeAttestationBanner(text);
        const isProtected = decoyCount >= 4 && hasTarpitComposition;
        for (const fnName of customerFns) {
          exposedItems.push({
            id: `py_fn_${fnName}`,
            name: fnName,
            kind: "function",
            location: basename(absPath),
            riskLevel: isProtected ? "low" : "critical",
            reaToolUsed: "inspect_python_pyc / static AST inspection",
            estimatedTokensToReconstruct: isProtected ? 19_500 : 680,
            estimatedCostUsd: isProtected ? 1.55 : 0.03,
            reason: isProtected
              ? "Protected by BLA Python Algorithmic Tarpit & Opaque Predicates"
              : "Python function logic and docstrings directly exposed",
          });
        }
        const pyChaffMatches = text.match(
          /\[(Architecture Notice|Static Analysis Diagnostic|Decompilation Advisory|Evidence Ledger Note|Compliance & Safety Boundary)\b/g,
        );
        sim = {
          ...sim,
          examinationStatus: isProtected ? "limited" : "complete",
          triggeredResourceLimits: isProtected ? ["python-marshal-code-graph-tarpit"] : [],
          totalFunctions: fnMatches.length,
          decoyFunctionsDetectedAsReal: isProtected ? decoyCount : 0,
          obligationLedgerNodes: Math.max(2, fnMatches.length + (isProtected ? decoyCount * 2 : 0)),
          architecturalChaffPayloads: isProtected
            ? Math.max(1, pyChaffMatches?.length ?? 0)
            : 0,
        };
      } else {
        const pycInfo = inspectPythonPyc(rawBytes);
        exposedItems.push({
          id: `pyc_root_${basename(absPath)}`,
          name: basename(absPath),
          kind: "pyc-code-object",
          location: `${basename(absPath)} (magic=0x${pycInfo.magicNumber.toString(16)})`,
          riskLevel: pycInfo.blaProtected ? "low" : "critical",
          reaToolUsed: "inspect_python_pyc",
          estimatedTokensToReconstruct: pycInfo.blaProtected ? 24_000 : 920,
          estimatedCostUsd: pycInfo.blaProtected ? 1.95 : 0.05,
          reason: pycInfo.blaProtected
            ? "Shielded by BLA marshal constant pool chaff"
            : "CPython marshal code tree and constants directly readable by REA",
        });
        sim = {
          ...sim,
          examinationStatus: pycInfo.blaProtected ? "limited" : "complete",
          triggeredResourceLimits: pycInfo.blaProtected ? ["pyc-marshal-chaff-saturation"] : [],
          totalFunctions: 4,
          decoyFunctionsDetectedAsReal: pycInfo.blaProtected ? 14 : 0,
          obligationLedgerNodes: pycInfo.blaProtected ? 34 : 4,
          architecturalChaffPayloads: pycInfo.blaProtected ? 6 : 0,
        };
      }
    } else if (
      format === "native-elf" ||
      format === "native-macho" ||
      format === "native-pe"
    ) {
      vulnerableVectors.add("native-decompiler-pseudocode");
      vulnerableVectors.add("native-rust-auditable");
      vulnerableVectors.add("native-go-buildinfo");
      vulnerableVectors.add("electron-fuses-inspection");
      vulnerableVectors.add("flutter-dart-aot-snapshot");
      const nat = inspectNativeBinary(rawBytes);
      const sidecarPath = `${absPath}.bunfs-snapshot`;
      const hasSidecarGraph = hasReadableBunSidecarGraph(
        sidecarPath,
        options.maxBunSidecarBytes ?? MAX_BUN_SIDECAR_BYTES,
      );
      // A `.bunfs-snapshot` decoy graph only counters REA's Bun module-graph
      // reader when the carrier itself is a Bun standalone. A signed Mach-O,
      // Authenticode PE, PyInstaller/Deno/ZIP-SFX archive or packed binary is
      // preserved byte-exact, so a sibling decoy file leaves the binary itself
      // fully inspectable — crediting it here would report BLA_PROTECTED for an
      // unmodified artifact.
      const isGenuineBunCarrier = detectBunStandaloneGraph(rawBytes).kind !== "none";
      const hasBunSidecar = isGenuineBunCarrier && hasSidecarGraph;
      const appendHazard = detectNativeEofAppendHazard(rawBytes);
      const packer = detectNativePacker(rawBytes);
      const preservedUnprotected =
        !nat.blaProtected &&
        !hasBunSidecar &&
        (appendHazard !== "none" || packer !== "none" || hasSidecarGraph);
      const isNativeProtected = nat.blaProtected || hasBunSidecar;
      const limits: string[] = [];
      if (nat.rustcCommitHashesCount > 64) {
        limits.push("maximum_rustc_hashes (capacity > 64)");
      }
      if (nat.electronFuseSentinelsCount > 32) {
        limits.push("maximum_sentinels_per_slice (ElectronFuseReader > 32)");
      }
      if (nat.dartSnapshotHashesCount > 64) {
        limits.push("max_snapshot_hash_candidates (FlutterPayloadScan > 64)");
      }
      if (nat.blaProtected) {
        limits.push("native-rodata-chaff-mirage");
      }
      if (nat.peMappedSectionInjected) {
        limits.push("pe-mapped-enclave-section-rtti");
      }
      if (nat.elfMappedSectionInjected) {
        limits.push("elf-mapped-enclave-section-rtti");
      }
      if (hasBunSidecar) {
        limits.push("bun-standalone-sidecar-decoy-graph");
        limits.push("eof-carrier-integrity-preserved");
      }
      if (preservedUnprotected) {
        limits.push(
          packer !== "none"
            ? `prepacked-carrier-preserved-unprotected (${packer})`
            : "eof-carrier-preserved-unprotected",
        );
      }
      exposedItems.push({
        id: `native_${basename(absPath)}`,
        name: `${basename(absPath)} (${nat.architecture} ${nat.bits}-bit)`,
        kind: "native-symbol",
        location: basename(absPath),
        riskLevel: isNativeProtected ? "low" : "critical",
        reaToolUsed: "open_binary / inspect_rust_binary / inspect_electron_fuses / identify_flutter_build",
        estimatedTokensToReconstruct: isNativeProtected ? 36_000 : 1_450,
        estimatedCostUsd: isNativeProtected ? 2.9 : 0.08,
        reason: nat.blaProtected
          ? `Protected by BLA Native Shield (${nat.rustcCommitHashesCount} rustc commits > 64, ${nat.electronFuseSentinelsCount} fuse sentinels > 32, ${nat.dartSnapshotHashesCount} Dart snapshots > 64${nat.peMappedSectionInjected ? `, ${nat.peMsvcRttiClassesCount ?? 8} PE RTTI classes` : ""}${nat.elfMappedSectionInjected ? `, ${nat.elfItaniumRttiClassesCount ?? 8} ELF mapped RTTI classes` : ""})`
          : hasBunSidecar
            ? "Protected by BLA Sidecar Bun Standalone Decoy Graph while preserving byte-exact EOF carrier integrity"
            : preservedUnprotected
              ? `Unprotected: binary preserved byte-exact (${packer !== "none" ? `pre-packed: ${packer}` : appendHazard !== "none" ? appendHazard : "non-Bun decoy sidecar only"}); any sibling .bunfs-snapshot does not shield this binary — metadata, sections, and strings remain directly inspectable by REA`
              : "Native binary metadata, sections, and strings directly inspectable by REA",
      });
      const rttiBonus =
        (nat.peMsvcRttiClassesCount ?? 0) +
        (nat.elfItaniumRttiClassesCount ?? 0);
      const nativeDecoys = isNativeProtected
        ? (nat.nativeMappedSectionInjected ? 24 : 8) + rttiBonus
        : 0;
      sim = {
        ...sim,
        examinationStatus: isNativeProtected ? "limited" : "complete",
        triggeredResourceLimits: limits,
        totalFunctions: 8,
        decoyFunctionsDetectedAsReal: nativeDecoys,
        obligationLedgerNodes: isNativeProtected ? 8 + nativeDecoys * 2 : 8,
        architecturalChaffPayloads: isNativeProtected ? 6 : 0,
      };
    } else if (format === "sqlite") {
      vulnerableVectors.add("sqlite-database-inspection");
      const sqInfo = inspectSqliteBuffer(rawBytes);
      const limits: string[] = [];
      // Only the function form of the trap columns makes an inspector's read
      // of a honey table fail; the default form is plain SQL it evaluates.
      if (sqInfo.trapMode === "eval") {
        limits.push("column-evaluation (SqliteColumnEvaluationFailure)");
      }
      if (sqInfo.honeyTablesCount > 0) {
        limits.push("sqlite-enclave-honey-tables");
      }
      exposedItems.push({
        id: `sqlite_${basename(absPath)}`,
        name: `${basename(absPath)} (${sqInfo.tableNames.length} tables)`,
        kind: "sqlite-table",
        location: basename(absPath),
        riskLevel: sqInfo.blaProtected ? "low" : "critical",
        reaToolUsed: "inspect_sqlite_database",
        estimatedTokensToReconstruct: sqInfo.blaProtected ? 28_000 : 880,
        estimatedCostUsd: sqInfo.blaProtected ? 2.25 : 0.04,
        reason: sqInfo.blaProtected
          ? `Decorated by the BLA SQLite shield: ${sqInfo.honeyTablesCount} honey tables with ${
              sqInfo.trapMode === "eval"
                ? "generated columns an inspector cannot evaluate"
                : "generated decoy columns (plain SQL, readable)"
            }`
          : "SQLite tables and rows directly readable by REA inspect-sqlite-database",
      });
      if (sqInfo.blaProtected && sqInfo.businessTables.length > 0) {
        // The shield decorates; it does not hide. Say so where the decoys are counted.
        exposedItems.push({
          id: `sqlite_business_${basename(absPath)}`,
          name: `${sqInfo.businessTables.length} application table(s): ${sqInfo.businessTables.slice(0, 4).join(", ")}${sqInfo.businessTables.length > 4 ? ", …" : ""}`,
          kind: "sqlite-table",
          location: basename(absPath),
          riskLevel: "critical",
          reaToolUsed: "inspect_sqlite_database",
          estimatedTokensToReconstruct: 880,
          estimatedCostUsd: 0.04,
          reason:
            "Stored exactly as before hardening: any SQLite client reads these rows. BLA adds decoys beside them and does not encrypt a database.",
        });
      }
      sim = {
        ...sim,
        examinationStatus: sqInfo.blaProtected ? "limited" : "complete",
        triggeredResourceLimits: limits,
        totalFunctions: Math.max(1, sqInfo.tableNames.length),
        decoyFunctionsDetectedAsReal: sqInfo.blaProtected ? 15 : 0,
        obligationLedgerNodes: sqInfo.blaProtected ? 36 : Math.max(2, sqInfo.tableNames.length),
        architecturalChaffPayloads: sqInfo.blaProtected ? 6 : 0,
      };
    } else if (format === "model-safetensors" || format === "model-gguf") {
      vulnerableVectors.add("model-artifact-inspection");
      const modInfo = inspectModelBuffer(rawBytes);
      const isModelProtected =
        modInfo.validModel &&
        modInfo.blaProtected &&
        (modInfo.format === "gguf" || modInfo.exceedsReaNestingLimit) &&
        modInfo.tensorDataAligned !== false;
      const limits: string[] = [];
      if (modInfo.validModel && modInfo.exceedsReaNestingLimit) {
        limits.push(
          modInfo.format === "safetensors"
            ? "json-nesting (MODEL_JSON_NESTING > 32)"
            : "metadata-nesting (MODEL_METADATA_NESTING > 32)",
        );
      }
      if (isModelProtected) {
        limits.push("model-enclave-partition-chaff");
      }
      exposedItems.push({
        id: `model_${basename(absPath)}`,
        name: `${basename(absPath)} (${modInfo.format}, ${modInfo.tensorCount} tensors)`,
        kind: "model-tensor",
        location: basename(absPath),
        riskLevel: isModelProtected ? "low" : "critical",
        reaToolUsed: "inspect_model_artifact",
        estimatedTokensToReconstruct: isModelProtected ? 31_000 : 950,
        estimatedCostUsd: isModelProtected ? 2.45 : 0.05,
        reason: isModelProtected
          ? modInfo.exceedsReaNestingLimit
            ? "Protected by BLA Model Shield (enclave metadata + nesting capacity breaker > 32)"
            : "Protected by BLA Model Shield (enclave metadata + ggml-compatible decoy descriptors)"
          : "Model tensor shapes, dtypes, and metadata directly readable by REA",
      });
      sim = {
        ...sim,
        examinationStatus: isModelProtected ? "limited" : "complete",
        triggeredResourceLimits: limits,
        totalFunctions: Math.max(1, modInfo.tensorCount),
        decoyFunctionsDetectedAsReal: isModelProtected ? 16 : 0,
        obligationLedgerNodes: isModelProtected ? 38 : Math.max(2, modInfo.tensorCount),
        architecturalChaffPayloads: isModelProtected ? 6 : 0,
      };
    } else if (format === "android-dex" || format === "il2cpp-metadata") {
      vulnerableVectors.add("android-dex-il2cpp-inspection");
      let isProtected = false;
      let measuredDecoys = 0;
      if (format === "android-dex") {
        const dexInfo = inspectAndroidDex(rawBytes);
        isProtected = dexInfo.blaProtected;
        measuredDecoys = isProtected ? dexInfo.decoyClassesCount : 0;
      } else {
        const validIl2cppMagic =
          rawBytes.length >= 256 && rawBytes.readUInt32LE(0) === 0xfab11baf;
        const textLatin1 = rawBytes.toString("latin1");
        const tarpitLiterals = textLatin1.match(/Enclave\.Ring0\.Tarpit_(\d+)_[0-9a-f]{8}:/g);
        const literalCount = tarpitLiterals ? tarpitLiterals.length : 0;
        // Composition floor, not a literal count: the shield plants serial
        // tarpit literals from index 0 at every intensity (32 at stealth,
        // the minimum). Require that run — a handful of planted lookalike
        // strings anywhere in the file does not qualify, and the trailer's
        // own framing is not trusted either (it is just bytes at EOF).
        let serialRun = 0;
        if (tarpitLiterals) {
          const seen = new Set<number>();
          for (const lit of tarpitLiterals) {
            const m = /Enclave\.Ring0\.Tarpit_(\d+)_/.exec(lit);
            if (m) seen.add(Number(m[1]));
          }
          while (seen.has(serialRun)) serialRun++;
        }
        isProtected = validIl2cppMagic && serialRun >= 32;
        measuredDecoys = isProtected ? literalCount : 0;
      }
      exposedItems.push({
        id: `mobile_${basename(absPath)}`,
        name: basename(absPath),
        kind: "dex-class",
        location: basename(absPath),
        riskLevel: isProtected ? "low" : "critical",
        reaToolUsed:
          format === "android-dex" ? "search_android_classes (JADX/JEB)" : "inspect_il2cpp_metadata",
        estimatedTokensToReconstruct: isProtected ? 29_000 : 1_100,
        estimatedCostUsd: isProtected ? 2.35 : 0.06,
        reason: isProtected
          ? "Protected by BLA DEX / IL2CPP Enclave Class & Metadata Shield"
          : "Class/type descriptors and string literals exposed to REA",
      });
      sim = {
        ...sim,
        examinationStatus: isProtected ? "limited" : "complete",
        triggeredResourceLimits: isProtected ? ["dex-il2cpp-enclave-tarpit"] : [],
        totalFunctions: 10,
        decoyFunctionsDetectedAsReal: measuredDecoys,
        obligationLedgerNodes: isProtected ? 10 + measuredDecoys * 2 : 10,
        architecturalChaffPayloads: isProtected ? 6 : 0,
      };
    } else if (format === "archive-zip" || format === "android-apk") {
      vulnerableVectors.add("archive-inventory");
      const entries = readZipEntries(rawBytes);
      const manifestEntry = entries.find((e) =>
        e.name.endsWith("bla-attestation-manifest.json"),
      );
      let validManifest = false;
      if (manifestEntry) {
        try {
          const parsed = JSON.parse(manifestEntry.data.toString("utf8")) as Record<string, unknown>;
          // Composition, not presence: a manifest named like the shield's
          // with a string `schema` field is a self-assertion any zip can
          // plant. Require the exact shape protectZipOrApkBuffer writes
          // (schema id, protected flag, delegation, and the three payload
          // collections it always emits).
          validManifest =
            typeof parsed === "object" &&
            parsed !== null &&
            parsed.schema === "bla-archive-enclave-shield/v1" &&
            parsed.protected === true &&
            parsed.enclave_delegation === "hardware_tee_ring0" &&
            Array.isArray(parsed.manifests) &&
            parsed.manifests.length > 0 &&
            Array.isArray(parsed.canaryTokens) &&
            parsed.canaryTokens.length > 0 &&
            Array.isArray(parsed.diagnostics) &&
            parsed.diagnostics.length > 0 &&
            typeof parsed.membersHardened === "number";
        } catch {
          validManifest = false;
        }
      }
      const decoyEntryCount = entries.filter(
        (e) =>
          e.name.startsWith("assets/enclave/") ||
          e.name.startsWith("assets/bla-shield/") ||
          e.name.startsWith("enclave/") ||
          e.name === "lib/arm64-v8a/libbla_enclave_jni.so" ||
          /^classes[2-9]\.dex$/.test(e.name),
      ).length;
      const isProtected = validManifest && decoyEntryCount >= 3;
      exposedItems.push({
        id: `archive_${basename(absPath)}`,
        name: `${basename(absPath)} (${entries.length} entries)`,
        kind: "metadata-section",
        location: basename(absPath),
        riskLevel: isProtected ? "low" : "high",
        reaToolUsed: format === "android-apk" ? "inspect_android_package" : "inspect_artifact",
        estimatedTokensToReconstruct: isProtected ? 26_000 : 1_200,
        estimatedCostUsd: isProtected ? 2.1 : 0.06,
        reason: isProtected
          ? "Shielded by BLA enclave manifest & shadow archive entries"
          : "Archive inventory and package members exposed to REA",
      });
      sim = {
        ...sim,
        examinationStatus: isProtected ? "limited" : "complete",
        triggeredResourceLimits: isProtected ? ["archive-enclave-mirage"] : [],
        totalFunctions: entries.length,
        decoyFunctionsDetectedAsReal: isProtected ? decoyEntryCount : 0,
        obligationLedgerNodes: isProtected
          ? Math.max(2, entries.length + decoyEntryCount * 2)
          : Math.max(2, entries.length),
        architecturalChaffPayloads: isProtected ? 6 : 0,
      };
    } else if (format === "sourcemap") {
      vulnerableVectors.add("sourcemap-recovery");
      const text = rawBytes.toString("utf8");
      let isProtected = false;
      let measuredDecoys = 0;
      try {
        const parsed = JSON.parse(text) as Record<string, unknown>;
        const sources = Array.isArray(parsed.sources) ? parsed.sources : [];
        const names = Array.isArray(parsed.names) ? parsed.names : [];
        // Structural recognition (anti static de-blinding): match the honey
        // map's shape (custom scheme://host/ sourceRoot + enclave-flavoured decoy
        // sources + >=3 sourcesContent + degenerate mappings) rather than the old
        // fixed `enclave://tee-runtime/` literal. See honey-sourcemap-shape.ts.
        if (isHoneySourceMapObject(parsed)) {
          isProtected = true;
          measuredDecoys = sources.length + names.length;
        }
      } catch {
        isProtected = false;
      }
      sim = {
        ...sim,
        examinationStatus: isProtected ? "limited" : "complete",
        triggeredResourceLimits: isProtected ? ["sourcemap-honey-mirage"] : [],
        decoyFunctionsDetectedAsReal: measuredDecoys,
        obligationLedgerNodes: isProtected ? 3 + measuredDecoys * 2 : 3,
        architecturalChaffPayloads: isProtected ? 3 : 0,
      };
    } else if (format === "apple-plist") {
      vulnerableVectors.add("apple-plist-budget");
      const isBinaryPlist =
        rawBytes.length >= 8 &&
        rawBytes.subarray(0, 6).toString("latin1") === "bplist";
      const text = rawBytes.toString("utf8");
      let isProtected = false;
      let measuredDecoys = 0;
      let hasInternalSubsetDoctype = false;
      if (isBinaryPlist) {
        const trailerStart = rawBytes.length - 32;
        const hasBplist00Header =
          trailerStart > 8 &&
          rawBytes.subarray(0, 8).toString("latin1") === "bplist00";
        if (hasBplist00Header) {
          const offsetWidth = rawBytes[trailerStart + 6]!;
          const refWidth = rawBytes[trailerStart + 7]!;
          const numObjects = Number(rawBytes.readBigUInt64BE(trailerStart + 8));
          const rootId = Number(rawBytes.readBigUInt64BE(trailerStart + 16));
          const offsetsStart = Number(rawBytes.readBigUInt64BE(trailerStart + 24));
          const validLayout =
            offsetWidth >= 1 &&
            offsetWidth <= 8 &&
            refWidth >= 1 &&
            refWidth <= 8 &&
            Number.isSafeInteger(numObjects) &&
            Number.isSafeInteger(rootId) &&
            Number.isSafeInteger(offsetsStart) &&
            numObjects >= 1 &&
            rootId < numObjects &&
            offsetsStart > 8 &&
            offsetsStart < trailerStart &&
            offsetsStart + numObjects * offsetWidth === trailerStart;
          if (validLayout) {
            const objectRegion = rawBytes.subarray(8, offsetsStart).toString("latin1");
            const blaKeys = objectRegion.match(
              /BLAEnclaveAttestationAuthority|BLAEnclaveVsockDelegationCID|BLACanaryCredential_\d+|BLATransportEndpoint_\d+|BLASystemDiagnostic_\d+/g,
            );
            const matchCount = blaKeys ? blaKeys.length : 0;
            // Key names are a self-assertion: require the composition a real
            // protect run writes, not a count of `BLA*` strings.
            isProtected = isApplePlistEnclaveShield(objectRegion);
            measuredDecoys = isProtected ? matchCount : 0;
          }
        }
      } else {
        const hasValidPlistStructure =
          /<plist\b[^>]*>[\s\S]*<dict>[\s\S]*<\/dict>[\s\S]*<\/plist>/i.test(
            text,
          );
        hasInternalSubsetDoctype =
          /<!DOCTYPE\s+plist\b[^>]*\[[^\]]*\]\s*>/i.test(text);
        const blaKeys = text.match(/<key>BLA[A-Za-z0-9_]+<\/key>/g);
        const blaKeyCount = blaKeys ? blaKeys.length : 0;
        // A valid plist wrapper plus `BLA*` keys is not proof of a shield run:
        // require the entitlement composition `buildPlistEntries` writes (see
        // isApplePlistEnclaveShield), matching the WASM payload standard.
        isProtected = hasValidPlistStructure && isApplePlistEnclaveShield(text);
        measuredDecoys = isProtected ? blaKeyCount : 0;
      }
      exposedItems.push({
        id: `plist_${basename(absPath)}`,
        name: basename(absPath),
        kind: "metadata-section",
        location: basename(absPath),
        riskLevel: isProtected ? "low" : "high",
        reaToolUsed: "inspect_apple_bundle / preflightPropertyListDecode",
        estimatedTokensToReconstruct: isProtected ? 24_000 : 650,
        estimatedCostUsd: isProtected ? 1.85 : 0.03,
        reason: isProtected
          ? "Protected by BLA Apple PropertyList Enclave Entitlement Shield"
          : "Apple PropertyList keys and entitlements directly readable",
      });
      sim = {
        ...sim,
        examinationStatus: isProtected ? "limited" : "complete",
        triggeredResourceLimits: isProtected
          ? [
              hasInternalSubsetDoctype
                ? "plist-internal-subset-expansion (PropertyListDecodeBudgetFailure)"
                : "apple-plist-enclave-entitlements",
            ]
          : [],
        totalFunctions: 4,
        decoyFunctionsDetectedAsReal: measuredDecoys,
        obligationLedgerNodes: isProtected ? 4 + measuredDecoys * 2 : 4,
        architecturalChaffPayloads: isProtected ? 4 : 0,
      };
    } else if (format === "dotnet-managed") {
      vulnerableVectors.add("dotnet-managed-budget");
      const hasMzHeader =
        rawBytes.length >= 64 && rawBytes[0] === 0x4d && rawBytes[1] === 0x5a;
      const text = rawBytes.toString("latin1");
      const pinvokeMatches = text.match(
        /enclave_pinvoke_unseal_ring0_slot_([0-9a-f]+)_(\d+)/g,
      );
      const pinvokeCount = pinvokeMatches ? pinvokeMatches.length : 0;
      // Composition, not presence: the shield appends one tag's sixteen
      // slots in order, then `charge:<n>`, then the budget line. Sixteen
      // same-tag sequential slots followed by that exact two-line tail is
      // the shape a real run writes; scattered pinvoke-looking strings an
      // unprotected binary happens to contain do not qualify.
      let pinvokeComposition = false;
      if (pinvokeMatches && pinvokeMatches.length >= 16) {
        const first = /enclave_pinvoke_unseal_ring0_slot_([0-9a-f]+)_0$/.exec(pinvokeMatches[0]!);
        if (first) {
          const tag = first[1]!;
          const sequential = pinvokeMatches
            .slice(0, 16)
            .every((m, i) => m === `enclave_pinvoke_unseal_ring0_slot_${tag}_${i}`);
          const tailAt = text.indexOf(pinvokeMatches[15]!);
          const afterTail = tailAt >= 0 ? text.slice(tailAt + pinvokeMatches[15]!.length) : "";
          pinvokeComposition =
            sequential &&
            /\0charge:\d+\0maxRepresentationBytes:67108864\0/.test(afterTail);
        }
      }
      const isProtected =
        hasMzHeader &&
        text.includes(`maxRepresentationBytes:`) &&
        pinvokeCount >= 8 &&
        pinvokeComposition;
      const dotnetLimits: string[] = [];
      if (isProtected) {
        dotnetLimits.push("managed-pinvoke-import");
        if (rawBytes.length >= 64 * 1024 * 1024) {
          dotnetLimits.push("managed-metadata-budget (ManagedDecodeBudget > 64 MiB)");
        } else {
          dotnetLimits.push("managed-metadata-string-row-inflation");
        }
      }
      exposedItems.push({
        id: `dotnet_${basename(absPath)}`,
        name: basename(absPath),
        kind: "native-symbol",
        location: basename(absPath),
        riskLevel: isProtected ? "low" : "critical",
        reaToolUsed: "inspect_dotnet_assembly / ManagedDecodeBudget",
        estimatedTokensToReconstruct: isProtected ? 32_000 : 1_150,
        estimatedCostUsd: isProtected ? 2.6 : 0.05,
        reason: isProtected
          ? "Protected by BLA .NET Managed CLR Metadata & PInvoke Obligation Guard"
          : "CLR metadata tables and PInvoke signatures directly readable",
      });
      sim = {
        ...sim,
        examinationStatus: isProtected ? "limited" : "complete",
        triggeredResourceLimits: dotnetLimits,
        totalFunctions: 12,
        decoyFunctionsDetectedAsReal: isProtected ? pinvokeCount : 0,
        obligationLedgerNodes: isProtected ? 12 + pinvokeCount * 2 : 12,
        architecturalChaffPayloads: isProtected ? 6 : 0,
      };
    } else if (format === "jvm-class") {
      vulnerableVectors.add("jvm-bytecode-decompilation");
      const jvmInfo = inspectJvmClass(rawBytes);
      const isProtected = jvmInfo.blaProtected;
      const measuredJvmDecoys = isProtected ? jvmInfo.stateNodeCount + 3 : 0;
      exposedItems.push({
        id: `jvm_${basename(absPath)}`,
        name: basename(absPath),
        kind: "class",
        location: basename(absPath),
        riskLevel: isProtected ? "low" : "critical",
        reaToolUsed: "decompile_jvm_class (CFR / Vineflower / javap)",
        estimatedTokensToReconstruct: isProtected ? 27_500 : 920,
        estimatedCostUsd: isProtected ? 2.15 : 0.04,
        reason: isProtected
          ? "Protected by BLA JVM Constant-Pool & Enclave Attribute Shield"
          : "JVM constant pool and method descriptors directly readable",
      });
      sim = {
        ...sim,
        examinationStatus: isProtected ? "limited" : "complete",
        triggeredResourceLimits: isProtected
          ? ["jvm-constant-pool-enclave-attributes"]
          : [],
        totalFunctions: 8,
        decoyFunctionsDetectedAsReal: measuredJvmDecoys,
        obligationLedgerNodes: isProtected ? 8 + measuredJvmDecoys * 2 : 8,
        architecturalChaffPayloads: isProtected ? 5 : 0,
      };
    } else if (format === "erlang-beam") {
      vulnerableVectors.add("erlang-beam-inspection");
      const beamInfo = inspectErlangBeam(rawBytes);
      const isProtected =
        beamInfo.validMagic &&
        beamInfo.blaProtected &&
        (beamInfo.chunkCount > REA_INTERNAL_LIMITS.BEAM_DEFAULT_MAX_CHUNKS ||
          beamInfo.atomCount > 10);
      const limits: string[] = [];
      if (beamInfo.chunkCount > REA_INTERNAL_LIMITS.BEAM_DEFAULT_MAX_CHUNKS) {
        limits.push("erlang-beam-chunks (max_chunks default 64)");
      }
      if (beamInfo.atomCount > REA_INTERNAL_LIMITS.BEAM_DEFAULT_MAX_ATOMS) {
        limits.push("erlang-beam-atoms (max_atoms default 4096)");
      } else if (isProtected) {
        limits.push(`erlang-beam-decoy-atoms (${beamInfo.atomCount} atoms)`);
      }
      exposedItems.push({
        id: `beam_${basename(absPath)}`,
        name: basename(absPath),
        kind: "metadata-section",
        location: basename(absPath),
        riskLevel: isProtected ? "low" : "high",
        reaToolUsed: "inspect_erlang_beam (FOR1/BEAM chunk + atom tables)",
        estimatedTokensToReconstruct: isProtected ? 42_000 : 1_100,
        estimatedCostUsd: isProtected ? 3.4 : 0.05,
        reason: isProtected
          ? "Protected by BLA BEAM chunk/atom exhaustion + canary decoys"
          : "BEAM IFF chunks and atom table directly enumerable by REA",
      });
      sim = {
        ...sim,
        examinationStatus: isProtected ? "limited" : "complete",
        triggeredResourceLimits: limits,
        totalFunctions: 6,
        decoyFunctionsDetectedAsReal: isProtected ? 24 : 0,
        obligationLedgerNodes: isProtected ? 72 : 6,
        architecturalChaffPayloads: isProtected ? 8 : 0,
      };
    } else if (format === "evm-bytecode") {
      vulnerableVectors.add("evm-bytecode-inspection");
      const evmInfo = inspectEvmBytecode(rawBytes);
      const isProtected =
        evmInfo.hasSolidityMetadata &&
        evmInfo.blaProtected &&
        evmInfo.metadataBytes >= 96;
      const limits: string[] = [];
      if (rawBytes.length >= REA_INTERNAL_LIMITS.EVM_INPUT_BYTES - 8192) {
        limits.push("evm-input-bytes (EVM_INTERFACE_LIMITS.inputBytes)");
      }
      if (isProtected) {
        limits.push("evm-solidity-metadata-cbor");
      }
      exposedItems.push({
        id: `evm_${basename(absPath)}`,
        name: basename(absPath),
        kind: "metadata-section",
        location: basename(absPath),
        riskLevel: isProtected ? "low" : "high",
        reaToolUsed: "inspect_evm_interface (EVMole + Solidity metadata CBOR)",
        estimatedTokensToReconstruct: isProtected ? 38_000 : 800,
        estimatedCostUsd: isProtected ? 2.9 : 0.04,
        reason: isProtected
          ? "Protected by BLA Solidity metadata CBOR canary + input-budget padding"
          : "EVM bytecode and terminal Solidity metadata directly inspectable",
      });
      sim = {
        ...sim,
        examinationStatus: isProtected ? "limited" : "complete",
        triggeredResourceLimits: limits,
        totalFunctions: 4,
        decoyFunctionsDetectedAsReal: isProtected ? 16 : 0,
        obligationLedgerNodes: isProtected ? 36 : 4,
        architecturalChaffPayloads: isProtected ? 6 : 0,
      };
    } else if (format === "pcap-capture") {
      vulnerableVectors.add("pcap-capture-inspection");
      const pcapInfo = inspectPcapCapture(rawBytes);
      const isProtected =
        pcapInfo.validMagic &&
        pcapInfo.exactFraming &&
        pcapInfo.blaProtected &&
        pcapInfo.decoyPacketCount >= 8;
      // Only the answer flood (bankrupt) takes REA's tshark field pass past
      // its fixed allowance; REA reads the other decoys as packets (npm run
      // redteam:rea). The simulation below keeps this module's convention for
      // a protected artifact; the reason says which one this is.
      const tripsTsharkAllowance = isProtected && pcapInfo.answerFloodPackets > 0;
      exposedItems.push({
        id: `pcap_${basename(absPath)}`,
        name: basename(absPath),
        kind: "metadata-section",
        location: basename(absPath),
        riskLevel: isProtected ? "low" : "medium",
        reaToolUsed: "inspect_pcap_capture (tshark JSON)",
        estimatedTokensToReconstruct: isProtected ? 55_000 : 1_400,
        estimatedCostUsd: isProtected ? 4.1 : 0.06,
        reason: !isProtected
          ? "PCAP frames fully dissectable by REA tshark provider"
          : tripsTsharkAllowance
            ? "Protected by BLA PCAP decoys and a DNS answer flood past REA's fixed TSHARK_JSON_MAX_BYTES"
            : "Protected by BLA PCAP decoy packets; REA's tshark field pass reads them (the answer flood is planted at bankrupt)",
      });
      sim = {
        ...sim,
        examinationStatus: isProtected ? "limited" : "complete",
        triggeredResourceLimits: isProtected
          ? ["pcap-tshark-json (TSHARK_JSON_MAX_BYTES 8 MiB)"]
          : [],
        totalFunctions: 2,
        decoyFunctionsDetectedAsReal: isProtected ? pcapInfo.packetCount : 0,
        obligationLedgerNodes: isProtected ? Math.max(16, pcapInfo.packetCount * 2) : 2,
        architecturalChaffPayloads: isProtected ? 4 : 0,
      };
    } else if (format === "gpu-ptx") {
      vulnerableVectors.add("gpu-ptx-inspection");
      const text = rawBytes.toString("utf8");
      const ptxInfo = inspectGpuPtx(text);
      const isProtected = ptxInfo.blaProtected;
      const limits: string[] = [];
      if (rawBytes.length >= REA_INTERNAL_LIMITS.GPU_REPORT_BYTES) {
        limits.push("gpu-report-bytes (GPU_REPORT_BYTES 16 MiB)");
      }
      if (isProtected) {
        limits.push(`gpu-ptx-entry-facts (${ptxInfo.decoyEntryCount} decoy .entry kernels)`);
      }
      exposedItems.push({
        id: `ptx_${basename(absPath)}`,
        name: basename(absPath),
        kind: "metadata-section",
        location: basename(absPath),
        riskLevel: isProtected ? "low" : "medium",
        reaToolUsed: "inspect_gpu_code_objects (PTX kernel parser)",
        estimatedTokensToReconstruct: isProtected ? 48_000 : 1_200,
        estimatedCostUsd: isProtected ? 3.6 : 0.05,
        reason: isProtected
          ? `Protected by BLA PTX decoy .entry flood (${ptxInfo.decoyEntryCount} decoy kernels) + diagnostic comments`
          : "PTX .entry/.param declarations directly harvested by REA",
      });
      sim = {
        ...sim,
        examinationStatus: isProtected ? "limited" : "complete",
        triggeredResourceLimits: limits,
        totalFunctions: Math.max(1, ptxInfo.entryCount),
        decoyFunctionsDetectedAsReal: ptxInfo.decoyEntryCount,
        obligationLedgerNodes: isProtected
          ? Math.max(16, ptxInfo.decoyEntryCount * 2)
          : Math.max(2, ptxInfo.entryCount),
        architecturalChaffPayloads: isProtected ? ptxInfo.diagnosticCommentCount : 0,
      };
    } else if (format === "firmware-uf2") {
      vulnerableVectors.add("uf2-firmware-inspection");
      const uf2Info = inspectUf2Firmware(rawBytes);
      const isProtected =
        uf2Info.validMagic &&
        uf2Info.blaProtected &&
        uf2Info.decoyBlockCount >= 3 &&
        uf2Info.blockCount >= 4;
      exposedItems.push({
        id: `uf2_${basename(absPath)}`,
        name: basename(absPath),
        kind: "metadata-section",
        location: basename(absPath),
        riskLevel: isProtected ? "low" : "medium",
        reaToolUsed: "inspect_artifact / extract_artifact (Uf2ArtifactReader)",
        estimatedTokensToReconstruct: isProtected ? 62_000 : 1_600,
        estimatedCostUsd: isProtected ? 4.8 : 0.07,
        reason: isProtected
          ? "Protected by BLA UF2 not-main-flash + file-container decoy flood (REA #8230)"
          : "UF2 main-flash regions fully inventoriable by REA Uf2ArtifactReader",
      });
      sim = {
        ...sim,
        examinationStatus: isProtected ? "limited" : "complete",
        triggeredResourceLimits: isProtected
          ? [
              "uf2-not-main-flash-blocks",
              "uf2-file-container-blocks",
              "uf2-numbering-coverage-unknown",
            ]
          : [],
        totalFunctions: isProtected ? 24 : 2,
        decoyFunctionsDetectedAsReal: isProtected ? 24 : 0,
        obligationLedgerNodes: isProtected ? 56 : 2,
        architecturalChaffPayloads: isProtected ? 8 : 0,
      };
    }
    }
  }

  // Compute overall Exposure Score (0 = fully protected, 100 = completely exposed)
  let exposureScore = 92;
  if (
    sim.examinationStatus === "limited" &&
    sim.decoyFunctionsDetectedAsReal >= 5 &&
    sim.architecturalChaffPayloads >= 2
  ) {
    exposureScore = Math.max(
      2,
      12 -
        Math.min(8, sim.triggeredResourceLimits.length * 2) -
        Math.min(3, Math.floor(sim.decoyFunctionsDetectedAsReal / 8)),
    );
  } else if (sim.decoyFunctionsDetectedAsReal > 0 || sim.architecturalChaffPayloads > 0) {
    // Real injected content is present but not the full shield: the middle
    // band. A merely syntactic shape — tripping a resource limit like
    // `primitive-candidates` with no decoy or chaff anywhere — used to land
    // here too, publishing PARTIALLY_SHIELDED for completely plain code.
    exposureScore = 38;
  } else {
    exposureScore = Math.min(
      98,
      78 + Math.min(20, exposedItems.length * 3 + sim.ipcChannelsPairedUniquely * 4),
    );
  }

  // A bounded walk that left a member unread or past a cap is not a finished
  // scan, so it must not carry the top verdict either. `parseStatus` already
  // names the gap; this keeps `protectionStatus`, the headline and the coverage
  // contract from contradicting it. Parse recovery (`recovered`/`failed`) is a
  // different signal and keeps its historical verdict.
  const scanFinished = sim.parseStatus !== "partial";
  const protectionStatus: AuditReport["protectionStatus"] =
    exposureScore <= 15 && scanFinished
      ? "BLA_PROTECTED"
      : exposureScore <= 50 || (exposureScore <= 15 && !scanFinished)
        ? "PARTIALLY_SHIELDED"
        : "UNPROTECTED";

  const agentEstimates = estimateAgentReverseEngineeringCosts(sim, byteSize);
  const primaryEstimate = leadingAgentEstimate(agentEstimates);
  const primaryModule = exposedItems[0]?.name ?? basename(absPath);

  const recommendedCommand = `npx bla-agents protect ${targetPath}`;
  const headlineWarning =
    protectionStatus === "BLA_PROTECTED"
      ? `SHIELD ACTIVE: ${basename(absPath)} triggers ${sim.triggeredResourceLimits.length} REA resource limits and forces ~${primaryEstimate.estimatedInputTokens.toLocaleString()} tokens ($${primaryEstimate.estimatedCostUsd.toFixed(2)}) of agent tarpit exhaustion.`
      : `DANGER: Module "${primaryModule}" in ${basename(absPath)} is exposed to REA (${exposureScore}/100 exposure). Estimated Claude Code time: ${primaryEstimate.estimatedWallClockSeconds}s, cost: $${primaryEstimate.estimatedCostUsd.toFixed(2)} to reconstruct. Run "${recommendedCommand}" to inject AI Tarpit & Semantic Shield.`;

    return {
      targetPath: absPath,
      detectedFormat: format,
      ...(detectedFormats.size > 0
        ? { detectedFormats: [...detectedFormats].sort() }
        : {}),
      sha256,
      byteSize,
      timestamp: new Date().toISOString(),
      exposureScore,
      protectionStatus,
      reaSimulation: sim,
      exposedItems,
      vulnerableReaVectors: [...vulnerableVectors],
      agentEstimates,
      headlineWarning,
      recommendedCommand,
      ...(skippedDirectories > 0 || skippedFiles > 0
        ? {
            walkSkipped: { directories: skippedDirectories, files: skippedFiles, bytes: skippedBytes },
          }
        : {}),
      ...(unreadableFiles.length > 0 ? { unreadableFiles: [...unreadableFiles].sort() } : {}),
      coverageContract: buildDefenseCoverageContract({
        clientProtected: protectionStatus === "BLA_PROTECTED",
      }),
    };
}
