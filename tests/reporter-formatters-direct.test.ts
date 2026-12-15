import { describe, expect, it } from "vitest";
import type {
  ProtectionResult,
} from "../src/core/types.js";
import type { DoctorDiagnosticReport } from "../src/setup/doctor.js";
import type { OneClickDefenseReport } from "../src/engine/defender.js";
import {
  formatDoctorReport,
  formatOneClickDefenseReport,
  formatProtectionResult,
} from "../src/ui/reporter.js";

/**
 * Direct unit coverage for the three reporter formatters that lacked it
 * (only reached incidentally through CLI/MCP output tests):
 * - formatProtectionResult dereferences leadingAgentEstimate() on
 *   before/after audits — the zero-estimate crash shape is pinned here.
 * - formatDoctorReport renders readiness + per-engine status.
 * - formatOneClickDefenseReport renders honesty caps, gaps, stages, and
 *   the NOT VERIFIED runtime-equivalence line.
 * Terminal sanitization on crafted paths is asserted in each.
 */

const CRAFTED = "app\u001b[31m.js";

const estimate = (tokens: number, cost: number, verdict: string) => ({
  modelName: "Claude Opus 4",
  estimatedInputTokens: tokens,
  estimatedOutputTokens: 0,
  estimatedMcpToolCalls: 1,
  estimatedWallClockSeconds: 1,
  estimatedCostUsd: cost,
  contextWindowOverflowProbability: 0,
  outcomeVerdict: verdict,
});

const audit = (overrides: Record<string, unknown>) => ({
  targetPath: "app.js",
  detectedFormat: "javascript",
  sha256: "a".repeat(64),
  byteSize: 100,
  timestamp: "2026-01-01T00:00:00.000Z",
  exposureScore: 80,
  protectionStatus: "UNPROTECTED",
  reaSimulation: {
    parseStatus: "complete",
    examinationStatus: "complete",
    triggeredResourceLimits: [],
    semanticUncertainties: [],
    visitedAstNodes: 0,
    totalFunctions: 1,
    decoyFunctionsDetectedAsReal: 0,
    staticStringsResolved: 0,
    staticStringsOpaque: 0,
    ipcChannelsTotal: 0,
    ipcChannelsPairedUniquely: 0,
    ipcChannelsAmbiguousOrDynamic: 0,
    routesDiscovered: 0,
    decoyRoutesHarvested: 0,
    obligationLedgerNodes: 3,
    architecturalChaffPayloads: 0,
  },
  exposedItems: [],
  vulnerableReaVectors: [],
  agentEstimates: [estimate(1000, 0.1, "TRIVIAL_CLONE")],
  headlineWarning: "x",
  recommendedCommand: "bla protect app.js",
  ...overrides,
});

const metrics = {
  originalBytes: 100,
  protectedBytes: 200,
  decoyFunctionsInjected: 7,
  fakeCrossReferencesCreated: 11,
  primitiveCandidateBranchesCreated: 12,
  aliasSelectionStatesCreated: 520,
  ipcAmbiguitySitesInjected: 2,
  decoyRoutesInjected: 3,
  chaffPayloadsEmbedded: 4,
  honeySourceMapsGenerated: 1,
  inlineScriptsFailed: 0,
  binarySectionsPatched: 0,
};

describe("formatProtectionResult (direct)", () => {
  it("renders metrics, amplification, and sanitizes crafted paths", () => {
    const res = {
      inputPath: CRAFTED,
      outputPath: "out.js",
      detectedFormat: "javascript",
      intensity: "bankrupt",
      seed: "rep-seed",
      originalSha256: "a".repeat(64),
      protectedSha256: "b".repeat(64),
      metrics,
      counteredReaVectors: [],
      beforeAudit: audit({}),
      afterAudit: audit({
        exposureScore: 2,
        protectionStatus: "BLA_PROTECTED",
        agentEstimates: [estimate(5000, 0.5, "AGENT_HALLUCINATION_AND_BANKRUPTCY")],
        reaSimulation: {
          parseStatus: "complete",
          examinationStatus: "limited",
          triggeredResourceLimits: ["primitive-candidates"],
          semanticUncertainties: [],
          visitedAstNodes: 10,
          totalFunctions: 8,
          decoyFunctionsDetectedAsReal: 7,
          staticStringsResolved: 0,
          staticStringsOpaque: 1,
          ipcChannelsTotal: 0,
          ipcChannelsPairedUniquely: 0,
          ipcChannelsAmbiguousOrDynamic: 2,
          routesDiscovered: 3,
          decoyRoutesHarvested: 3,
          obligationLedgerNodes: 30,
          architecturalChaffPayloads: 6,
        },
      }),
      elapsedMs: 42,
    } as unknown as ProtectionResult;
    const out = formatProtectionResult(res);
    expect(out).toContain("Decoy Tarpit Functions Injected");
    expect(out).toContain("5.0x amplification");
    // sanitizeTerminalText replaces the crafted ESC with "?" (never raw),
    // while the reporter's own ANSI styling legitimately contains escape
    // sequences elsewhere — so assert on the sanitized crafted name.
    expect(out).not.toContain("\u001b[31m.js");
    expect(out).toContain("app?[31m.js");
  });

  it("throws loudly on a zero-estimate audit instead of rendering NaN factors", () => {
    const res = {
      inputPath: "app.js",
      outputPath: "out.js",
      detectedFormat: "javascript",
      intensity: "balanced",
      seed: "rep-seed",
      originalSha256: "a".repeat(64),
      protectedSha256: "b".repeat(64),
      metrics,
      counteredReaVectors: [],
      beforeAudit: audit({ agentEstimates: [] }),
      afterAudit: audit({}),
      elapsedMs: 1,
    } as unknown as ProtectionResult;
    expect(() => formatProtectionResult(res)).toThrow(/no estimates|returned no estimates/i);
  });

  it("does not announce successful injection when the engine skipped protection", () => {
    const res = {
      inputPath: "app.plist",
      outputPath: "out.plist",
      detectedFormat: "apple-plist",
      intensity: "bankrupt",
      seed: "rep-seed",
      originalSha256: "a".repeat(64),
      protectedSha256: "a".repeat(64),
      metrics,
      counteredReaVectors: [],
      protectionSkipped: "XML plist root element is not a <dict>",
      beforeAudit: audit({}),
      afterAudit: audit({}),
      elapsedMs: 1,
    } as unknown as ProtectionResult;
    const out = formatProtectionResult(res);
    expect(out).toContain("Protection Skipped");
    expect(out).not.toContain("Successfully Injected");
  });
});

describe("formatDoctorReport (direct)", () => {
  it("renders readiness and engine statuses", () => {
    const ready = "ready" as const;
    const doc = {
      status: "pass",
      healthy: true,
      exitCode: 0,
      blaVersion: "3.10.9",
      nodeVersion: "v24.0.0",
      platform: "win32",
      engines: {
        javascriptAstShield: ready,
        electronAsarPacker: ready,
        wasmBinaryShield: "degraded" as const,
        pythonPycMarshalShield: ready,
        nativeElfMachoPeShield: "unavailable" as const,
        androidDexR8Shield: ready,
        sqliteDatabaseShield: ready,
        modelArtifactShield: ready,
        erlangBeamShield: ready,
        evmBytecodeShield: ready,
        gpuPtxShield: ready,
        firmwareUf2Shield: ready,
        jvmBytecodeShield: ready,
        pcapCaptureShield: ready,
      },
      clients: [],
      agentClients: [],
      checks: [],
      issues: [],
    } as unknown as DoctorDiagnosticReport;
    const out = formatDoctorReport(doc);
    expect(out).toContain("HEALTHY");
    expect(out).toContain("degraded");
    expect(out).toContain("unavailable");
  });
});

describe("formatOneClickDefenseReport (direct)", () => {
  it("renders honesty cap, gaps, stages, and NOT VERIFIED equivalence", () => {
    const rep = {
      blaVersion: "3.10.9",
      inputPath: CRAFTED,
      outputPath: "out.js",
      intensity: "bankrupt",
      weaveDecoys: false,
      selfSeal: false,
      sidecarEntangle: false,
      overallSuccess: true,
      overallSuccessScope: "hardening-and-structural-checks",
      stages: [
        { stage: "1-release-exposure-scan", status: "passed", headline: "ok" },
        { stage: "3-exhaustion-and-deception-shield", status: "warn", headline: "partial" },
      ],
      releaseExposure: null,
      beforeAudit: audit({}),
      protection: {},
      verification: {
        targetPath: "app.js",
        detectedFormat: "javascript",
        overallPassed: true,
        verificationScope: "counter-rea-structural",
        runtimeEquivalence: { status: "not-tested", reason: "none" },
        defenseScore: 88,
        defenseScoreRaw: 95,
        defenseScoreGaps: [{ id: "self-seal-not-enabled", summary: "enable self-seal", scoreCap: 88 }],
        defenseScoreDisclaimer: "score ≠ hardness",
        checks: [],
        tokenAmplificationFactor: 10,
        costAmplificationFactor: 12,
        obligationGraphExpansionFactor: 6,
        functionalIntegrityVerified: false,
      },
      exhaustionSummary: {
        reaBudgetsTripped: ["primitive-candidates"],
        obligationLedgerNodesBefore: 3,
        obligationLedgerNodesAfter: 30,
        tokenAmplificationFactor: 10,
        costAmplificationFactor: 12,
        attackerEstimatedBillUsd: 1.5,
      },
      deceptionSummary: {
        decoyFunctionsInjected: 7,
        fakeCrossReferencesCreated: 11,
        chaffAndEvidenceLuresEmbedded: 4,
        ipcAmbiguityAndObligationSites: 2,
        decoyRoutesAndGrpcMethods: 3,
      },
    } as unknown as OneClickDefenseReport;
    const out = formatOneClickDefenseReport(rep);
    expect(out).toContain("Honesty cap:");
    expect(out).toContain("Known gaps (score honesty):");
    expect(out).toContain("NOT VERIFIED");
    expect(out).toContain("WARN");
    expect(out).not.toContain("\u001b[31m.js");

    const skippedOut = formatOneClickDefenseReport({
      ...rep,
      overallSuccess: false,
      protection: { protectionSkipped: "unsupported artifact" },
    } as unknown as OneClickDefenseReport);
    expect(skippedOut).toContain("Protection Skipped");
    expect(skippedOut).not.toContain("Hardening Complete");
  });
});
