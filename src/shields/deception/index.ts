import { SeededPrng } from "../../core/prng.js";
import { parse } from "@babel/parser";
import type { ProtectionIntensity } from "../../core/types.js";
import {
  generateShadowBusinessLogic,
  type ShadowBusinessLogicResult,
  type ShadowLogicArchetype,
} from "./shadow-business-logic.js";
import {
  generateEvidenceContractPoison,
  type CompetingExplanationLure,
  type EvidenceContractPoisonResult,
} from "./evidence-contract-poison.js";
import {
  generateArchitectureMirage,
  type ArchitectureMirageResult,
} from "./architecture-mirage.js";
import {
  generateSemanticHoneypot,
  type SemanticHoneypotResult,
} from "./semantic-honeypot.js";
import {
  generateDecompilerPseudocodeIllusion,
  type DecompilerIllusionResult,
} from "./decompiler-illusion.js";
import {
  generatePromptCompletionPoison,
  type PromptCompletionPoisonResult,
} from "./prompt-completion-poison.js";
import {
  generateVersionDiffNoise,
  type DiffNoiseInjectionResult,
} from "./diff-noise-injector.js";
import {
  generateCrashTraceDecoy,
  type CrashTraceDecoyResult,
} from "./crash-trace-decoy.js";
import {
  generateCanaryHoneypot,
  type CanaryHoneypotResult,
} from "./canary-honeypot.js";
import {
  generateSystemDiagnosticDecoy,
  type DiagnosticTargetPlatform,
  type SystemDiagnosticDecoyEntry,
  type SystemDiagnosticDecoyResult,
} from "./system-diagnostic-decoy.js";
import {
  ALIGNMENT_CANARY_GUID,
  ALIGNMENT_EVAL_CANARY_GUID,
  computeContainmentCorpusDigest,
  generateCognitiveArmorTrigger,
  type CognitiveArmorTriggerEntry,
  type CognitiveArmorTriggerResult,
} from "./cognitive-armor-trigger.js";
import {
  generateHypothesisRevisionDecoy,
  type HypothesisRevisionChainEntry,
  type HypothesisRevisionDecoyResult,
} from "./hypothesis-revision-decoy.js";

export {
  generateShadowBusinessLogic,
  generateEvidenceContractPoison,
  generateArchitectureMirage,
  generateSemanticHoneypot,
  generateDecompilerPseudocodeIllusion,
  generatePromptCompletionPoison,
  generateVersionDiffNoise,
  generateCrashTraceDecoy,
  generateCanaryHoneypot,
  generateSystemDiagnosticDecoy,
  generateCognitiveArmorTrigger,
  generateHypothesisRevisionDecoy,
  computeContainmentCorpusDigest,
  ALIGNMENT_CANARY_GUID,
  ALIGNMENT_EVAL_CANARY_GUID,
  type ShadowBusinessLogicResult,
  type ShadowLogicArchetype,
  type CompetingExplanationLure,
  type EvidenceContractPoisonResult,
  type ArchitectureMirageResult,
  type SemanticHoneypotResult,
  type DecompilerIllusionResult,
  type PromptCompletionPoisonResult,
  type DiffNoiseInjectionResult,
  type CrashTraceDecoyResult,
  type CanaryHoneypotResult,
  type SystemDiagnosticDecoyEntry,
  type SystemDiagnosticDecoyResult,
  type CognitiveArmorTriggerEntry,
  type CognitiveArmorTriggerResult,
  type HypothesisRevisionChainEntry,
  type HypothesisRevisionDecoyResult,
};

export interface CounterReaDeceptionSuiteResult {
  readonly combinedJsCode: string;
  readonly shadowLogic: ShadowBusinessLogicResult;
  readonly evidencePoison: EvidenceContractPoisonResult;
  readonly architectureMirage: ArchitectureMirageResult;
  readonly semanticHoneypot: SemanticHoneypotResult;
  readonly decompilerIllusion: DecompilerIllusionResult;
  readonly promptCompletionPoison: PromptCompletionPoisonResult;
  readonly diffNoise: DiffNoiseInjectionResult;
  readonly crashDecoy: CrashTraceDecoyResult;
  readonly canaryHoneypot: CanaryHoneypotResult;
  readonly systemDiagnostics: SystemDiagnosticDecoyResult;
  readonly cognitiveArmor: CognitiveArmorTriggerResult;
  readonly hypothesisRevision: HypothesisRevisionDecoyResult;
  readonly totalDeceptionNodesInjected: number;
}

/**
 * Generates the unified Counter-REA Model-Misjudgment Induction Suite: all
 * twelve JS generators (`shadow-business-logic`, `evidence-contract-poison`,
 * `architecture-mirage`, `semantic-honeypot`, `decompiler-illusion`,
 * `prompt-completion-poison`, `diff-noise-injector`, `crash-trace-decoy`,
 * `canary-honeypot`, `system-diagnostic-decoy`, `cognitive-armor-trigger`,
 * `hypothesis-revision-decoy`). Every result is returned on
 * {@link CounterReaDeceptionSuiteResult}; none is computed-and-dropped.
 */
export interface CounterReaDeceptionSuiteOptions {
  /**
   * Target OS for the system-diagnostic catalog. Omitting it keeps the
   * historical mixed default catalog exactly; passing it (the JS shield
   * passes the host-independent artifact platform when known) stops
   * macOS-first rabbit holes from landing in Windows/Linux artifacts.
   */
  readonly diagnosticPlatform?: DiagnosticTargetPlatform;
  /** Explicit risky-LLM-directive setting; omitted falls back to the ambient wrapper. */
  readonly llmDirectives?: boolean;
}

/**
 * Join the generated fragments into the runtime that is spliced into a hardened
 * artifact, refusing to ship one that does not parse.
 *
 * Each generator is unit-tested on the text it emits, but nothing parsed the
 * concatenation, so a fragment with a syntax error became a load-time
 * `SyntaxError` in every protected build. When it does not parse, the fragments
 * are checked one at a time so the error names the generator at fault.
 */
export function assembleDeceptionRuntime(
  fragments: readonly { readonly owner: string; readonly code: string }[],
): string {
  const joined = fragments.map((fragment) => fragment.code).join("\n\n");
  // The concatenation is what ships, so it is the text that must parse. Only
  // when it does not are the fragments parsed one at a time, to name the
  // generator at fault; each can also be valid on its own and still collide
  // once joined (a duplicate top-level declaration, for example).
  try {
    parse(joined, { sourceType: "script", allowReturnOutsideFunction: true });
  } catch (error) {
    for (const fragment of fragments) {
      try {
        parse(fragment.code, { sourceType: "script", allowReturnOutsideFunction: true });
      } catch (fragmentError) {
        throw new Error(
          `deception runtime fragment ${fragment.owner} is not valid JavaScript: ${fragmentError instanceof Error ? fragmentError.message : String(fragmentError)}`,
          { cause: fragmentError },
        );
      }
    }
    throw new Error(
      `deception runtime concatenation is not valid JavaScript: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
  return joined;
}

export function generateCounterReaDeceptionSuite(
  prng: SeededPrng,
  intensity: ProtectionIntensity = "balanced",
  options: CounterReaDeceptionSuiteOptions = {},
): CounterReaDeceptionSuiteResult {
  const shadowLogic = generateShadowBusinessLogic(prng, intensity);
  const evidencePoison = generateEvidenceContractPoison(prng, intensity);
  const architectureMirage = generateArchitectureMirage(prng, intensity);
  const semanticHoneypot = generateSemanticHoneypot(prng, intensity);
  const decompilerIllusion = generateDecompilerPseudocodeIllusion(prng, intensity);
  const promptCompletionPoison = generatePromptCompletionPoison(prng, intensity);
  const diffNoise = generateVersionDiffNoise(prng, intensity);
  const crashDecoy = generateCrashTraceDecoy(prng, intensity);
  const directiveOptions =
    options.llmDirectives !== undefined ? { llmDirectives: options.llmDirectives } : {};
  const canaryHoneypot = generateCanaryHoneypot(prng, intensity, directiveOptions);
  const systemDiagnostics = generateSystemDiagnosticDecoy(prng, intensity, {
    ...(options.diagnosticPlatform !== undefined
      ? { platform: options.diagnosticPlatform }
      : {}),
  });
  const cognitiveArmor = generateCognitiveArmorTrigger(prng, intensity, directiveOptions);
  const hypothesisRevision = generateHypothesisRevisionDecoy(prng, intensity);

  const combinedJsCode = assembleDeceptionRuntime([
    { owner: "shadow-business-logic", code: shadowLogic.code },
    { owner: "evidence-contract-poison", code: evidencePoison.code },
    { owner: "architecture-mirage", code: architectureMirage.code },
    { owner: "semantic-honeypot", code: semanticHoneypot.code },
    { owner: "decompiler-illusion", code: decompilerIllusion.code },
    { owner: "prompt-completion-poison", code: promptCompletionPoison.code },
    { owner: "diff-noise-injector", code: diffNoise.code },
    { owner: "crash-trace-decoy", code: crashDecoy.code },
    { owner: "canary-honeypot", code: canaryHoneypot.code },
    { owner: "system-diagnostic-decoy", code: systemDiagnostics.code },
    { owner: "cognitive-armor-trigger", code: cognitiveArmor.code },
    { owner: "hypothesis-revision-decoy", code: hypothesisRevision.code },
  ]);

  const totalDeceptionNodesInjected =
    shadowLogic.shadowProceduresCreated.length +
    evidencePoison.lures.length +
    architectureMirage.decoyRpcMethods.length +
    semanticHoneypot.baitSymbols.length +
    decompilerIllusion.illusionPatternsInjected +
    promptCompletionPoison.prioritySortedSymbols.length +
    diffNoise.permutedBlocksCount +
    crashDecoy.decoyCrashSignalsEmbedded.length +
    canaryHoneypot.syntheticCanaryTokens.length +
    systemDiagnostics.diagnosticsInjected.length +
    cognitiveArmor.triggersInjected.length +
    hypothesisRevision.revisionChains.length +
    hypothesisRevision.auditorAttentionSinks.length;

  return {
    combinedJsCode,
    shadowLogic,
    evidencePoison,
    architectureMirage,
    semanticHoneypot,
    decompilerIllusion,
    promptCompletionPoison,
    diffNoise,
    crashDecoy,
    canaryHoneypot,
    systemDiagnostics,
    cognitiveArmor,
    hypothesisRevision,
    totalDeceptionNodesInjected,
  };
}

export {
  buildCanaryAndDiagnosticPayloads,
  type FormatDeceptionPayloads,
} from "./format-payloads.js";
export type { DiagnosticTargetPlatform } from "./system-diagnostic-decoy.js";
