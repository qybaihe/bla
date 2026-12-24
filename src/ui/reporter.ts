import { BLA_IDENTITY } from "../identity.js";
import { sanitizeTerminalText } from "../core/terminal-text.js";
import { leadingAgentEstimate } from "../core/token-estimator.js";
import type {
  AuditReport,
  BenchmarkReport,
  HardenSmokeReport,
  ProtectionResult,
  VerificationReport,
} from "../core/types.js";
import type { DoctorDiagnosticReport, EngineHealthStatus } from "../setup/doctor.js";
import type { SetupRunResult } from "../setup/setup.js";
import type { OneClickDefenseReport } from "../engine/defender.js";

const ANSI = {
  reset: "\x1b[0m",
  bold: "\x1b[1m",
  dim: "\x1b[2m",
  red: "\x1b[31m",
  green: "\x1b[32m",
  yellow: "\x1b[33m",
  blue: "\x1b[34m",
  magenta: "\x1b[35m",
  cyan: "\x1b[36m",
  white: "\x1b[37m",
};

/**
 * Re-exported so existing consumers (and tests) keep importing it from the
 * reporter; the implementation lives in `src/core/terminal-text.ts` because
 * engine-level formatters need it too.
 */
export { sanitizeTerminalText };

export function formatBanner(): string {
  return [
    `${ANSI.bold}${ANSI.cyan}╔══════════════════════════════════════════════════════════════════════════════╗${ANSI.reset}`,
    `${ANSI.bold}${ANSI.cyan}║  🛡️  BLA: Blind LLM Agents (${BLA_IDENTITY.packageName} v${BLA_IDENTITY.version})                             ║${ANSI.reset}`,
    `${ANSI.bold}${ANSI.cyan}║  ${ANSI.yellow}Poison -> Exhaust -> Hallucinate. Make Reverse Engineering Bankrupt Again.${ANSI.cyan}  ║${ANSI.reset}`,
    `${ANSI.bold}${ANSI.cyan}╚══════════════════════════════════════════════════════════════════════════════╝${ANSI.reset}`,
  ].join("\n");
}

export function formatAuditReport(report: AuditReport): string {
  const statusColor =
    report.protectionStatus === "BLA_PROTECTED"
      ? ANSI.green
      : report.protectionStatus === "PARTIALLY_SHIELDED"
        ? ANSI.yellow
        : ANSI.red;

  const est = leadingAgentEstimate(report.agentEstimates);
  const lines: string[] = [
    formatBanner(),
    "",
    `${ANSI.bold}Target Artifact:${ANSI.reset}    ${sanitizeTerminalText(report.targetPath)}`,
    `${ANSI.bold}Detected Format:${ANSI.reset}    ${ANSI.cyan}${report.detectedFormat}${ANSI.reset} (${report.byteSize.toLocaleString()} bytes, sha256: ${report.sha256.slice(0, 16)}...)`,
    `${ANSI.bold}Protection Status:${ANSI.reset}  ${statusColor}${ANSI.bold}${report.protectionStatus}${ANSI.reset} (REA Exposure Score: ${statusColor}${report.exposureScore}/100${ANSI.reset})`,
    `${ANSI.bold}REA Examination:${ANSI.reset}    ${report.reaSimulation.examinationStatus === "limited" ? `${ANSI.green}LIMITED (Semantic Budgets Exhausted)${ANSI.reset}` : `${ANSI.red}COMPLETE (100% Exposed to Static Pass)${ANSI.reset}`}`,
  ];

  if (report.reaSimulation.triggeredResourceLimits.length > 0) {
    lines.push(
      `${ANSI.bold}Triggered Limits:${ANSI.reset}   ${ANSI.green}${report.reaSimulation.triggeredResourceLimits.join(", ")}${ANSI.reset}`,
    );
  }
  if (report.walkSkipped && (report.walkSkipped.files > 0 || report.walkSkipped.directories > 0)) {
    lines.push(
      `${ANSI.bold}Walk Skipped:${ANSI.reset}      ${ANSI.yellow}${report.walkSkipped.files} file(s) over size cap + ${report.walkSkipped.directories} directory subtree(s) over depth/entry cap (results are partial)${ANSI.reset}`,
    );
  }

  lines.push(
    `${ANSI.bold}Obligation Graph:${ANSI.reset}   ${report.reaSimulation.obligationLedgerNodes} nodes (${report.reaSimulation.decoyFunctionsDetectedAsReal} decoy tarpit nodes, ${report.reaSimulation.architecturalChaffPayloads} chaff manifests)`,
    "",
    `${ANSI.bold}${ANSI.magenta}── Estimated REA + Coding Agent Reconstruction Cost ───────────────────────────${ANSI.reset}`,
  );

  for (const agent of report.agentEstimates) {
    const verdictColor =
      agent.outcomeVerdict === "AGENT_HALLUCINATION_AND_BANKRUPTCY"
        ? ANSI.green
        : agent.outcomeVerdict === "TRIVIAL_CLONE"
          ? ANSI.red
          : ANSI.yellow;
    lines.push(
      `  • ${ANSI.bold}${agent.modelName.padEnd(42)}${ANSI.reset} | Tokens: ${agent.estimatedInputTokens.toLocaleString().padStart(9)} | Calls: ${String(agent.estimatedMcpToolCalls).padStart(3)} | Time: ${String(agent.estimatedWallClockSeconds + "s").padStart(5)} | Cost: ${ANSI.bold}$${agent.estimatedCostUsd.toFixed(2).padStart(6)}${ANSI.reset} | ${verdictColor}${agent.outcomeVerdict}${ANSI.reset}`,
    );
  }

  lines.push("");
  if (report.protectionStatus !== "BLA_PROTECTED") {
    lines.push(
      `${ANSI.bold}${ANSI.red}⚠️  ${sanitizeTerminalText(report.headlineWarning)}${ANSI.reset}`,
    );
    lines.push(
      `   ${ANSI.bold}Fix now:${ANSI.reset} ${ANSI.cyan}${sanitizeTerminalText(report.recommendedCommand)}${ANSI.reset}`,
    );
  } else {
    lines.push(`${ANSI.bold}${ANSI.green}✅ ${sanitizeTerminalText(report.headlineWarning)}${ANSI.reset}`);
  }

  if (est && report.exposedItems.length > 0) {
    lines.push(
      "",
      `${ANSI.bold}Top Audited Surface Items (${Math.min(6, report.exposedItems.length)} of ${report.exposedItems.length}):${ANSI.reset}`,
    );
    for (const item of report.exposedItems.slice(0, 6)) {
      const badge = item.riskLevel === "critical" ? `${ANSI.red}[CRITICAL]${ANSI.reset}` : `${ANSI.green}[SHIELDED]${ANSI.reset}`;
      lines.push(`  ${badge} ${ANSI.bold}${sanitizeTerminalText(item.name)}${ANSI.reset} (${item.kind}) — ${sanitizeTerminalText(item.reason)}`);
    }
  }

  return lines.join("\n");
}

export function formatProtectionResult(res: ProtectionResult): string {
  const bEst = leadingAgentEstimate(res.beforeAudit.agentEstimates);
  const aEst = leadingAgentEstimate(res.afterAudit.agentEstimates);
  const tokenMult = (aEst.estimatedInputTokens / Math.max(1, bEst.estimatedInputTokens)).toFixed(1);
  const costMult = (aEst.estimatedCostUsd / Math.max(0.01, bEst.estimatedCostUsd)).toFixed(1);
  const protectionHeadline = res.protectionSkipped !== undefined
    ? `${ANSI.bold}${ANSI.red}🛡️  BLA Protection Skipped${ANSI.reset}`
    : `${ANSI.bold}${ANSI.green}🛡️  BLA Adversarial Shield Successfully Injected!${ANSI.reset}`;

  return [
    formatBanner(),
    "",
    `${protectionHeadline} (${res.elapsedMs} ms)`,
    "",
    `  ${ANSI.bold}Input Target:${ANSI.reset}      ${sanitizeTerminalText(res.inputPath)}`,
    `  ${ANSI.bold}Protected Output:${ANSI.reset}  ${ANSI.cyan}${sanitizeTerminalText(res.outputPath)}${ANSI.reset}`,
    `  ${ANSI.bold}Format / Preset:${ANSI.reset}   ${sanitizeTerminalText(res.detectedFormat)} / ${ANSI.magenta}${res.intensity}${ANSI.reset} (seed: ${sanitizeTerminalText(res.seed)})`,
    "",
    `${ANSI.bold}${ANSI.yellow}── Counter-REA Defense Metrics ─────────────────────────────────────────────────${ANSI.reset}`,
    `  • Decoy Tarpit Functions Injected:    ${ANSI.bold}${res.metrics.decoyFunctionsInjected}${ANSI.reset} (${res.metrics.fakeCrossReferencesCreated} fake cross-references)`,
    `  • Primitive Candidate Branches:       ${ANSI.bold}${res.metrics.primitiveCandidateBranchesCreated}${ANSI.reset} (> REA's 256 candidate limit)`,
    `  • Alias Selection States:             ${ANSI.bold}${res.metrics.aliasSelectionStatesCreated.toLocaleString()}${ANSI.reset} (> REA's 512 state limit)`,
    `  • IPC Ambiguity Sites / Decoy Routes: ${ANSI.bold}${res.metrics.ipcAmbiguitySitesInjected}${ANSI.reset} IPC sites / ${ANSI.bold}${res.metrics.decoyRoutesInjected}${ANSI.reset} decoy routes`,
    `  • Enclave Chaff Manifests Embedded:   ${ANSI.bold}${res.metrics.chaffPayloadsEmbedded}${ANSI.reset}`,
    ...(res.metrics.inlineScriptsFailed > 0
      ? [`  ${ANSI.red}⚠ ${res.metrics.inlineScriptsFailed} inline <script> body(ies) shipped UNPROTECTED (AST shield failed on them)${ANSI.reset}`]
      : []),
    ...(res.protectionWarnings ?? []).map(
      (warning) => `  ${ANSI.yellow}⚠ ${sanitizeTerminalText(warning)}${ANSI.reset}`,
    ),
    ...(res.protectionSkipped
      ? [`  ${ANSI.red}⚠ Protection skipped: ${sanitizeTerminalText(res.protectionSkipped)}${ANSI.reset}`]
      : []),
    ...(res.weaveSkipReason
      ? [`  ${ANSI.yellow}⚠ Weave skipped: ${sanitizeTerminalText(res.weaveSkipReason)}${ANSI.reset}`]
      : []),
    "",
    `${ANSI.bold}${ANSI.cyan}── Before vs. After BLA Impact (Claude Opus 4 / REA Loop) ──────────────────────${ANSI.reset}`,
    `  • REA Exposure Score:       ${ANSI.red}${res.beforeAudit.exposureScore}/100 (${res.beforeAudit.protectionStatus})${ANSI.reset}  -->  ${ANSI.green}${ANSI.bold}${res.afterAudit.exposureScore}/100 (${res.afterAudit.protectionStatus})${ANSI.reset}`,
    `  • REA Examination Status:   ${ANSI.red}${res.beforeAudit.reaSimulation.examinationStatus.toUpperCase()}${ANSI.reset}                   -->  ${ANSI.green}${ANSI.bold}${res.afterAudit.reaSimulation.examinationStatus.toUpperCase()} (${res.afterAudit.reaSimulation.triggeredResourceLimits.join(", ")})${ANSI.reset}`,
    `  • Obligation Graph Nodes:   ${res.beforeAudit.reaSimulation.obligationLedgerNodes} nodes                    -->  ${ANSI.bold}${res.afterAudit.reaSimulation.obligationLedgerNodes} nodes${ANSI.reset}`,
    `  • Attacker Token Burn:      ${bEst.estimatedInputTokens.toLocaleString()} tokens                -->  ${ANSI.yellow}${ANSI.bold}${aEst.estimatedInputTokens.toLocaleString()} tokens (${tokenMult}x amplification)${ANSI.reset}`,
    `  • Attacker API Bill:        $${bEst.estimatedCostUsd.toFixed(2)}                      -->  ${ANSI.yellow}${ANSI.bold}$${aEst.estimatedCostUsd.toFixed(2)} (${costMult}x bankruptcy multiplier)${ANSI.reset}`,
    `  • Agent Verdict:            ${ANSI.red}${bEst.outcomeVerdict}${ANSI.reset}              -->  ${ANSI.green}${ANSI.bold}${aEst.outcomeVerdict}${ANSI.reset}`,
  ].join("\n");
}

export function formatVerificationReport(report: VerificationReport): string {
  const lines: string[] = [
    formatBanner(),
    "",
    `${ANSI.bold}Verification Target:${ANSI.reset} ${sanitizeTerminalText(report.targetPath)}`,
    `${ANSI.bold}Defense Score:${ANSI.reset}       ${report.overallPassed ? ANSI.green : ANSI.yellow}${ANSI.bold}${report.defenseScore}/100${ANSI.reset} (${report.overallPassed ? "ALL COUNTER-REA GATES PASSED" : "PARTIAL PASS"})`,
    `${ANSI.bold}Amplification:${ANSI.reset}       ${ANSI.cyan}${report.tokenAmplificationFactor}x tokens${ANSI.reset} | ${ANSI.cyan}${report.costAmplificationFactor}x API cost${ANSI.reset} | ${ANSI.cyan}${report.obligationGraphExpansionFactor}x call-graph expansion${ANSI.reset}`,
    `${ANSI.dim}${report.defenseScoreDisclaimer ?? "Score scope: Counter-REA gates + exposure drop — not a preimage-hardness claim (see issue #40)."}${ANSI.reset}`,
    `${ANSI.bold}Runtime equivalence:${ANSI.reset} NOT VERIFIED (no original-versus-protected execution test was run)`,
    `${ANSI.dim}The overall pass/fail verdict covers Counter-REA structural checks only.${ANSI.reset}`,
  ];

  if (
    report.defenseScoreRaw !== undefined &&
    report.defenseScoreRaw !== report.defenseScore
  ) {
    lines.push(
      `${ANSI.yellow}Honesty cap:${ANSI.reset}         raw ${report.defenseScoreRaw}/100 → reported ${report.defenseScore}/100 (known gaps; score ≠ preimage hardness)`,
    );
  }
  if (report.defenseScoreGaps && report.defenseScoreGaps.length > 0) {
    lines.push(`${ANSI.bold}Known gaps (score honesty):${ANSI.reset}`);
    for (const gap of report.defenseScoreGaps) {
      lines.push(`  • ${ANSI.yellow}${gap.id}${ANSI.reset} (cap ≤${gap.scoreCap}): ${sanitizeTerminalText(gap.summary)}`);
    }
  }

  lines.push("", `${ANSI.bold}Counter-REA Invariant Checks:${ANSI.reset}`);

  for (const check of report.checks) {
    const icon = check.passed ? `${ANSI.green}✓ PASS${ANSI.reset}` : `${ANSI.red}✗ FAIL${ANSI.reset}`;
    lines.push(`  [${icon}] ${ANSI.bold}${check.name}${ANSI.reset} (${ANSI.dim}${check.targetReaComponent}${ANSI.reset})`);
    lines.push(`         ${sanitizeTerminalText(check.details)}`);
  }

  return lines.join("\n");
}

export function formatBenchmarkReport(bench: BenchmarkReport): string {
  const lines: string[] = [
    formatBanner(),
    "",
    `${ANSI.bold}${ANSI.magenta}⚡ BLA vs. REA — ${bench.cases.length}-Target Counter-Showcase Benchmark Suite${ANSI.reset}`,
    "",
    `${ANSI.bold}Showcase Target                          | Before BLA (REA Alone)        | After BLA Shield (Poison + Tarpit)       | Token Mult | Fixture Check${ANSI.reset}`,
    `─────────────────────────────────────────┼───────────────────────────────┼──────────────────────────────────────────┼────────────┼──────────────`,
  ];

  const skippedCaseIds = bench.skippedCaseIds ?? [];
  if (bench.suiteComplete === false || skippedCaseIds.length > 0) {
    lines.push(
      `${ANSI.yellow}Skipped targets: ${sanitizeTerminalText(skippedCaseIds.join(", ") || "unnamed")} (suite incomplete)${ANSI.reset}`,
    );
  }

  for (const c of bench.cases) {
    const beforeCol = `${String(c.before.exposureScore).padStart(2)}/100 | ${c.before.estimatedTokens.toLocaleString().padStart(6)} tok | $${c.before.estimatedCostUsd.toFixed(2).padStart(5)}`;
    // Derive the After column's status from the case, not a constant. A shield
    // that failed to trip the resource limits has `examinationStatus: "complete"`
    // and must not be rendered as if REA was budget-limited; the word would
    // otherwise claim an exhaustion outcome the run did not produce.
    const afterStatus = c.after.examinationStatus === "limited" ? "LIMITED" : "COMPLETE";
    const afterCol = `${ANSI.green}${String(c.after.exposureScore).padStart(2)}/100 | ${c.after.estimatedTokens.toLocaleString().padStart(7)} tok | $${c.after.estimatedCostUsd.toFixed(2).padStart(6)} | ${afterStatus}${ANSI.reset}`;
    const multCol = `${ANSI.yellow}${ANSI.bold}${String(c.tokenMultiplier + "x").padStart(8)}${ANSI.reset}`;
    const fnCol = c.functionalCheckPassed ? `${ANSI.green}✓ PASS${ANSI.reset}` : `${ANSI.red}✗ FAILED${ANSI.reset}`;
    lines.push(
      `${c.title.padEnd(40)} | ${beforeCol.padEnd(29)} | ${afterCol} | ${multCol}   | ${fnCol}`,
    );
  }

  const failed = bench.cases.filter((entry) => entry.functionalCheckPassed === false).length;
  const fixtureSummary = failed
    ? `${ANSI.red}${failed} of ${bench.cases.length} fixture checks failed${ANSI.reset}`
    : `${ANSI.green}All ${bench.cases.length} fixture-specific execution, query, or structural checks passed${ANSI.reset}`;
  lines.push(
    `─────────────────────────────────────────┴───────────────────────────────┴──────────────────────────────────────────┴────────────┴──────────────`,
    `${ANSI.bold}Aggregate Token Amplification:${ANSI.reset} ${ANSI.yellow}${ANSI.bold}${bench.aggregateTokenMultiplier}x${ANSI.reset}   |   ${ANSI.bold}Aggregate Cost Multiplier:${ANSI.reset} ${ANSI.yellow}${ANSI.bold}${bench.aggregateCostMultiplier}x${ANSI.reset}   |   ${fixtureSummary}`,
  );

  return lines.join("\n");
}

function formatReadiness(status: DoctorDiagnosticReport["status"]): string {
  if (status === "pass") return `${ANSI.green}HEALTHY${ANSI.reset}`;
  if (status === "warn") return `${ANSI.yellow}HEALTHY WITH WARNINGS${ANSI.reset}`;
  return `${ANSI.red}UNHEALTHY${ANSI.reset}`;
}

function formatEngineStatus(status: EngineHealthStatus): string {
  if (status === "ready") return `${ANSI.green}${status}${ANSI.reset}`;
  if (status === "degraded") return `${ANSI.yellow}${status}${ANSI.reset}`;
  return `${ANSI.red}${status}${ANSI.reset}`;
}

export function formatDoctorReport(doc: DoctorDiagnosticReport): string {
  const lines: string[] = [
    formatBanner(),
    "",
    `${ANSI.bold}BLA Doctor Readiness:${ANSI.reset} ${formatReadiness(doc.status)} (v${doc.blaVersion} on Node ${doc.nodeVersion}, ${doc.platform})`,
    "",
    `${ANSI.bold}Protection Subsystems:${ANSI.reset}`,
    `  • JavaScript/TypeScript AST & Semantic Budget Breaker: ${formatEngineStatus(doc.engines.javascriptAstShield)}`,
    `  • Electron .asar Unpacker & Integrity Repacker:        ${formatEngineStatus(doc.engines.electronAsarPacker)}`,
    `  • WebAssembly (.wasm) Custom & Name Section Shield:    ${formatEngineStatus(doc.engines.wasmBinaryShield)}`,
    `  • Python (.py / CPython .pyc) Marshal Tarpit Shield:   ${formatEngineStatus(doc.engines.pythonPycMarshalShield)}`,
    `  • Native Binary (ELF / Mach-O / PE) Section Shield:    ${formatEngineStatus(doc.engines.nativeElfMachoPeShield)}`,
    `  • Android DEX / R8 Exhaustion & Layout Shield:         ${formatEngineStatus(doc.engines.androidDexR8Shield)}`,
    `  • Archive (ZIP / Android APK) Enclave Shield:          ${formatEngineStatus(doc.engines.zipApkArchiveShield)}`,
    `  • AI Model (Safetensors / GGUF) Nesting Breaker:       ${formatEngineStatus(doc.engines.aiModelShield)}`,
    `  • Erlang BEAM Chunk & Atom Exhaustion Shield:          ${formatEngineStatus(doc.engines.erlangBeamShield)}`,
    `  • EVM Bytecode Interface-Budget Shield:                ${formatEngineStatus(doc.engines.evmBytecodeShield)}`,
    `  • JVM Class File Constant-Pool & Attribute Shield:     ${formatEngineStatus(doc.engines.jvmClassShield)}`,
    `  • PCAP Capture Dissection & Answer-Flood Shield:       ${formatEngineStatus(doc.engines.pcapCaptureShield)}`,
    `  • GPU PTX Kernel Tarpit Shield:                        ${formatEngineStatus(doc.engines.gpuPtxShield)}`,
    `  • Apple Property List Entitlement Shield:              ${formatEngineStatus(doc.engines.applePlistShield)}`,
    `  • .NET Managed Assembly Budget Shield:                 ${formatEngineStatus(doc.engines.dotnetManagedShield)}`,
    `  • UF2 Firmware Container Shield:                       ${formatEngineStatus(doc.engines.uf2FirmwareShield)}`,
    `  • Unity IL2CPP Metadata Shield:                        ${formatEngineStatus(doc.engines.il2cppMetadataShield)}`,
    `  • Packaging Gates Lint Engine:                         ${formatEngineStatus(doc.engines.packagingGatesLint)}`,
    `  • Weave Structural Verifier:                           ${formatEngineStatus(doc.engines.weaveVerifier)}`,
    `  • SQLite Honey-Table & Trap-Column Runtime:            ${formatEngineStatus(doc.engines.sqliteRuntime)}`,
    "",
    `${ANSI.bold}Detected Coding Agent Integrations:${ANSI.reset}`,
  ];

  for (const c of doc.agentClients) {
    const det = c.detected ? `${ANSI.green}detected${ANSI.reset}` : `${ANSI.dim}not found${ANSI.reset}`;
    const mcp = c.mcpRegistered
      ? c.versionSkew
        ? `${ANSI.yellow}MCP registered (pinned ${c.pinnedVersion ?? "?"})${ANSI.reset}`
        : `${ANSI.green}MCP registered${ANSI.reset}`
      : `${ANSI.yellow}MCP not registered${ANSI.reset}`;
    const skill = c.skillInstalled ? `${ANSI.green}Skill installed${ANSI.reset}` : `${ANSI.dim}Skill not installed${ANSI.reset}`;
    lines.push(`  • ${c.displayName.padEnd(22)} (${c.id.padEnd(15)}) : ${det} | ${mcp} | ${skill}`);
  }

  if (doc.projectRegistrations !== undefined && doc.projectRegistrations.length > 0) {
    lines.push("", `${ANSI.bold}Registered In This Project:${ANSI.reset}`);
    for (const r of doc.projectRegistrations) {
      const state =
        r.status === "pass"
          ? `${ANSI.green}MCP registered${ANSI.reset}`
          : r.status === "warn"
            ? r.versionSkew
              ? `${ANSI.yellow}MCP registered (pinned ${r.pinnedVersion ?? "?"})${ANSI.reset}`
              : `${ANSI.yellow}not checked (file could not be parsed)${ANSI.reset}`
            : `${ANSI.red}entry is broken${ANSI.reset}`;
      lines.push(
        `  • ${sanitizeTerminalText(r.relativePath).padEnd(22)} (${r.client.padEnd(15)}) : ${state}`,
      );
    }
  }

  if (doc.localMcpHandshake !== undefined) {
    const passed = doc.localMcpHandshake === "verified";
    lines.push("", `${ANSI.bold}Local BLA MCP self-test:${ANSI.reset} ${passed ? "VERIFIED" : "FAILED"}`);
  }

  if (doc.issues.length > 0) {
    lines.push("", `${ANSI.bold}Issues (${doc.issues.length}):${ANSI.reset}`);
    for (const issue of doc.issues) {
      lines.push(`  • ${ANSI.red}${sanitizeTerminalText(issue)}${ANSI.reset}`);
    }
  }

  if (doc.nextSteps !== undefined && doc.nextSteps.length > 0) {
    lines.push("", `${ANSI.bold}Next:${ANSI.reset}`);
    doc.nextSteps.forEach((step, index) => {
      lines.push(`  ${index + 1}. ${sanitizeTerminalText(step)}`);
    });
  }

  return lines.join("\n");
}

export function formatSetupReport(res: SetupRunResult): string {
  const status = res.status === "planned" ? "PLANNED (Preview)" : res.status.toUpperCase();
  const statusColor = res.status === "applied" ? ANSI.green : res.status === "planned" ? ANSI.yellow : ANSI.red;
  const lines: string[] = [
    formatBanner(),
    "",
    `${ANSI.bold}Setup Status:${ANSI.reset} ${statusColor}${status}${ANSI.reset}`,
    `  ${sanitizeTerminalText(res.message)}`,
    "",
    `${ANSI.bold}Agent Registrations (${res.actions.length}):${ANSI.reset}`,
  ];

  for (const a of res.actions) {
    const status = a.mcpEnabled === false && a.applied ? "DISABLED (preserved)" : a.status.toUpperCase();
    lines.push(`  • ${ANSI.bold}${a.displayName}${ANSI.reset} (${a.clientId}) — ${status}`);
    lines.push(`      Config: ${sanitizeTerminalText(a.configPath)}`);
    lines.push(`      Skill:  ${sanitizeTerminalText(a.skillPath)}`);
    lines.push(`      MCP:    ${sanitizeTerminalText(a.mcpCommand)} ${sanitizeTerminalText(a.mcpArgs.join(" "))}`);
    if (a.error) lines.push(`      Error:  ${sanitizeTerminalText(a.error)}`);
  }

  return lines.join("\n");
}

export function formatOneClickDefenseReport(rep: OneClickDefenseReport): string {
  const defenseHeadline = rep.protection.protectionSkipped !== undefined
    ? `${ANSI.bold}${ANSI.red}⚡ BLA One-Click Counter-REA Defense Protection Skipped${ANSI.reset}`
    : rep.overallSuccess
      ? `${ANSI.bold}${ANSI.blue}⚡ BLA One-Click Counter-REA Defense Hardening Complete!${ANSI.reset}`
      : `${ANSI.bold}${ANSI.yellow}⚡ BLA One-Click Counter-REA Defense Hardening Completed with Warnings${ANSI.reset}`;
  const lines: string[] = [
    formatBanner(),
    "",
    defenseHeadline,
    "",
    `  ${ANSI.bold}Input Target:${ANSI.reset}      ${sanitizeTerminalText(rep.inputPath)}`,
    `  ${ANSI.bold}Hardened Output:${ANSI.reset}   ${ANSI.cyan}${sanitizeTerminalText(rep.outputPath)}${ANSI.reset}`,
    `  ${ANSI.bold}Intensity Preset:${ANSI.reset}  ${ANSI.magenta}${rep.intensity.toUpperCase()}${ANSI.reset} (Defense Score: ${ANSI.green}${ANSI.bold}${rep.verification.defenseScore}/100${ANSI.reset})`,
    `  ${ANSI.dim}${rep.verification.defenseScoreDisclaimer ?? "Score scope: Counter-REA gates + exposure drop — not a preimage-hardness claim (see issue #40)."}${ANSI.reset}`,
    `  ${ANSI.bold}Overall success scope:${ANSI.reset} Hardening + Counter-REA structural gates only`,
    `  ${ANSI.bold}Runtime equivalence:${ANSI.reset} NOT VERIFIED (no original-versus-protected execution evidence)`,
    ...(rep.verification.defenseScoreRaw !== undefined &&
    rep.verification.defenseScoreRaw !== rep.verification.defenseScore
      ? [
          `  ${ANSI.yellow}Honesty cap:${ANSI.reset}        raw ${rep.verification.defenseScoreRaw}/100 → reported ${rep.verification.defenseScore}/100`,
        ]
      : []),
    ...(rep.verification.defenseScoreGaps !== undefined &&
    rep.verification.defenseScoreGaps.length > 0
      ? [
          `  ${ANSI.bold}Known gaps (score honesty):${ANSI.reset}`,
          ...rep.verification.defenseScoreGaps.map(
            (gap) =>
              `  • ${ANSI.yellow}${gap.id}${ANSI.reset} (cap ≤${gap.scoreCap}): ${sanitizeTerminalText(gap.summary)}`,
          ),
        ]
      : []),
    "",
    `${ANSI.bold}${ANSI.blue}── 5-Stage Automated Counter-REA Pipeline ──────────────────────────────────────${ANSI.reset}`,
  ];

  for (const st of rep.stages) {
    const badge =
      st.status === "passed"
        ? `${ANSI.green}✓ PASS${ANSI.reset}`
        : `${ANSI.yellow}! WARN${ANSI.reset}`;
    lines.push(`  [${badge}] ${ANSI.bold}${st.stage}${ANSI.reset}: ${sanitizeTerminalText(st.headline)}`);
  }

  for (const warning of rep.protection.protectionWarnings ?? []) {
    lines.push(`  ${ANSI.yellow}⚠ ${sanitizeTerminalText(warning)}${ANSI.reset}`);
  }

  lines.push(
    "",
    `${ANSI.bold}${ANSI.yellow}── Resource Exhaustion (耗尽对方算力与预算) ────────────────────────────────────${ANSI.reset}`,
    `  • REA Budgets Tripped:        ${ANSI.green}${rep.exhaustionSummary.reaBudgetsTripped.join(", ") || "binary-container-limits"}${ANSI.reset}`,
    `  • Obligation Ledger Expansion:${rep.exhaustionSummary.obligationLedgerNodesBefore} nodes  -->  ${ANSI.bold}${rep.exhaustionSummary.obligationLedgerNodesAfter} nodes (${rep.verification.obligationGraphExpansionFactor}x)${ANSI.reset}`,
    `  • Token Bankruptcy Factor:    ${ANSI.yellow}${ANSI.bold}${rep.exhaustionSummary.tokenAmplificationFactor}x${ANSI.reset} (Attacker API Bill: ${ANSI.yellow}${ANSI.bold}~$${rep.exhaustionSummary.attackerEstimatedBillUsd.toFixed(2)}${ANSI.reset})`,
    "",
    `${ANSI.bold}${ANSI.cyan}── Model Misjudgment Induction (诱导大模型误判) ────────────────────────────────${ANSI.reset}`,
    `  • Shadow Logic & Honeypots:   ${ANSI.bold}${rep.deceptionSummary.decoyFunctionsInjected}${ANSI.reset} high-salience bait & shadow procedures`,
    `  • Tarjan SCC Labyrinth XRefs: ${ANSI.bold}${rep.deceptionSummary.fakeCrossReferencesCreated}${ANSI.reset} mutually-recursive call-graph edges`,
    `  • Evidence Contract Lures:    ${ANSI.bold}${rep.deceptionSummary.chaffAndEvidenceLuresEmbedded}${ANSI.reset} competing-explanation & enclave manifests`,
    `  • Decoy IPC & gRPC Routes:    ${ANSI.bold}${rep.deceptionSummary.ipcAmbiguityAndObligationSites}${ANSI.reset} obligation/IPC sites + ${ANSI.bold}${rep.deceptionSummary.decoyRoutesAndGrpcMethods}${ANSI.reset} mirage routes`,
  );

  if (rep.manifestPath) {
    lines.push(
      "",
      `  ${ANSI.bold}Manifest:${ANSI.reset}   ${ANSI.green}${sanitizeTerminalText(rep.manifestPath)}${ANSI.reset}`,
      ...(rep.manifestSigned
        ? [
            `  ${ANSI.bold}Signature:${ANSI.reset}   ${ANSI.green}ed25519${ANSI.reset}`,
          ]
        : []),
    );
  }

  return lines.join("\n");
}

/**
 * Plain-text summary lines for the opt-in post-apply smoke gate (`--smoke-cmd`),
 * rendered by `formatHardenProjectReport`. Every command-derived string passes
 * through `sanitizeTerminalText` so smoke output cannot inject terminal escapes.
 */
export function formatSmokeGateLines(smoke: HardenSmokeReport): string[] {
  const safe = sanitizeTerminalText;
  const renderedCmd = smoke.argv
    .map((arg) => (/[\s"']/.test(arg) ? JSON.stringify(arg) : arg))
    .join(" ");

  if (!smoke.rolledBack && smoke.exitCode === 0 && !smoke.timedOut && smoke.error === undefined) {
    return [
      `Smoke: PASSED (exit 0 in ${smoke.durationMs} ms) — ${safe(renderedCmd)}`,
      "  Note: a smoke command is a user-chosen probe, not a proof of equivalence (functionalIntegrityVerified remains false).",
    ];
  }

  const outcome = smoke.timedOut
    ? `TIMED OUT after ${smoke.timeoutMs} ms (child process tree killed)`
    : smoke.error !== undefined
      ? `ERROR (${safe(smoke.error)})`
      : `FAILED (exit ${smoke.exitCode === null ? "null" : smoke.exitCode}${smoke.signal !== undefined ? `, signal ${safe(smoke.signal)}` : ""})`;

  const restoredCount = smoke.rollback?.restored?.length ?? 0;
  const removedCount = smoke.rollback?.removed?.length ?? 0;
  const skippedCount = smoke.rollback?.skippedModified?.length ?? 0;
  const rollbackLine = smoke.rolledBack
    ? smoke.rollbackVerified === true
      ? `  Rollback: VERIFIED — ${restoredCount} original file(s) restored${removedCount > 0 ? `, ${removedCount} apply-created file(s) removed` : ""}`
      : `  Rollback: NOT VERIFIED — ${safe(smoke.rollback?.reason ?? (skippedCount > 0 ? `${skippedCount} file(s) changed during smoke and were left alone` : "see smoke.rollback"))}${smoke.rollback?.backupDirectory !== undefined ? ` (backups kept at ${safe(smoke.rollback.backupDirectory)})` : ""}`
    : "  Rollback: not run";

  const lines = [`Smoke: ${outcome} — ${safe(renderedCmd)}`, rollbackLine];
  if (smoke.outputTail !== undefined && smoke.outputTail.trim().length > 0) {
    lines.push(`  Output${smoke.outputTruncated === true ? " (tail)" : ""}:`);
    for (const line of smoke.outputTail.split("\n").slice(-12)) {
      lines.push(`    ${safe(line)}`);
    }
  }
  return lines;
}
