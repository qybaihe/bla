import { parse } from "@babel/parser";
import { SeededPrng } from "../../core/prng.js";
import type { ProtectionIntensity } from "../../core/types.js";
import {
  REA_BUDGET_BREAKER_MATRIX,
  computeReaCartesianStringByteCharge,
  computeReaWasmInterfaceCharge,
  getExhaustionProfileForIntensity,
  type ReaSubsystemBudgetSpec,
} from "./rea-budget-matrix.js";
import {
  REA_OBLIGATION_FAMILIES,
  generateObligationLedgerFlood,
  type ObligationFloodResult,
} from "./obligation-flooder.js";
import {
  generateCallGraphLabyrinth,
  type CallGraphLabyrinthResult,
} from "./callgraph-labyrinth.js";
import {
  generateBpeTokenAmplifier,
  type BpeTokenAmplifierResult,
} from "./bpe-token-amplifier.js";
import {
  planWasmInterfaceBudgetExhaustion,
  type WasmInterfaceExhaustionPlan,
} from "./wasm-interface-exhaustion.js";
import {
  generateCdpShapeBudgetBreaker,
  type CdpShapeBudgetBreakerResult,
} from "./cdp-shape-budget-breaker.js";
import {
  REA_FRIDA_CAPTURE_LIMITS,
  generateFridaCaptureSaturation,
  type FridaCaptureSaturationResult,
} from "./frida-capture-saturation.js";
import {
  REA_REGEX_WORKER_LIMITS,
  generateRegexWorkerTarpit,
  type RegexWorkerTarpitResult,
} from "./regex-worker-tarpit.js";
import {
  REA_ASAR_HEADER_LIMITS,
  generateAsarHeaderDecoyFiles,
  planAsarHeaderAmplification,
  type AsarHeaderAmplificationPlan,
} from "./asar-header-amplifier.js";

export {
  REA_BUDGET_BREAKER_MATRIX,
  REA_OBLIGATION_FAMILIES,
  REA_FRIDA_CAPTURE_LIMITS,
  REA_REGEX_WORKER_LIMITS,
  REA_ASAR_HEADER_LIMITS,
  computeReaCartesianStringByteCharge,
  computeReaWasmInterfaceCharge,
  getExhaustionProfileForIntensity,
  generateObligationLedgerFlood,
  generateCallGraphLabyrinth,
  generateBpeTokenAmplifier,
  planWasmInterfaceBudgetExhaustion,
  generateCdpShapeBudgetBreaker,
  generateFridaCaptureSaturation,
  generateRegexWorkerTarpit,
  generateAsarHeaderDecoyFiles,
  planAsarHeaderAmplification,
  type AsarHeaderAmplificationPlan,
  type ReaSubsystemBudgetSpec,
  type ObligationFloodResult,
  type CallGraphLabyrinthResult,
  type BpeTokenAmplifierResult,
  type WasmInterfaceExhaustionPlan,
  type CdpShapeBudgetBreakerResult,
  type FridaCaptureSaturationResult,
  type RegexWorkerTarpitResult,
};

export interface CounterReaExhaustionSuiteResult {
  readonly combinedJsCode: string;
  readonly obligationFlood: ObligationFloodResult;
  readonly callGraphLabyrinth: CallGraphLabyrinthResult;
  readonly bpeAmplifier: BpeTokenAmplifierResult;
  readonly cdpBreaker: CdpShapeBudgetBreakerResult;
  readonly fridaSaturation: FridaCaptureSaturationResult;
  readonly regexTarpit: RegexWorkerTarpitResult;
  readonly totalDecoyObligations: number;
  readonly mandatoryVerificationCasesInduced: number;
  readonly totalLabyrinthNodes: number;
  readonly totalCrossReferenceEdges: number;
  readonly estimatedBpeTokensAdded: number;
}

/**
 * Join the generated fragments into the runtime spliced into a hardened
 * artifact, refusing to ship one that does not parse.
 *
 * Mirrors `assembleDeceptionRuntime` in the deception suite: each generator is
 * unit-tested on the text it emits, but the concatenation is what reaches the
 * AST shield. A failure names the generator that produced broken code instead of
 * a load-time SyntaxError in every build.
 */
export function assembleExhaustionRuntime(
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
          `exhaustion runtime fragment ${fragment.owner} is not valid JavaScript: ${fragmentError instanceof Error ? fragmentError.message : String(fragmentError)}`,
          { cause: fragmentError },
        );
      }
    }
    throw new Error(
      `exhaustion runtime concatenation is not valid JavaScript: ${error instanceof Error ? error.message : String(error)}`,
      { cause: error },
    );
  }
  return joined;
}

/**
 * Generates the unified Counter-REA Resource Exhaustion suite (`obligation-flooder` +
 * `callgraph-labyrinth` + `bpe-token-amplifier`) for injection into JavaScript/TypeScript
 * and Electron bundles.
 */
export function generateCounterReaExhaustionSuite(
  prng: SeededPrng,
  intensity: ProtectionIntensity = "balanced",
): CounterReaExhaustionSuiteResult {
  const obligationFlood = generateObligationLedgerFlood(prng, intensity);
  const callGraphLabyrinth = generateCallGraphLabyrinth(prng, intensity);
  const bpeAmplifier = generateBpeTokenAmplifier(prng, intensity);
  const cdpBreaker = generateCdpShapeBudgetBreaker(prng, intensity);
  const fridaSaturation = generateFridaCaptureSaturation(prng, intensity);
  const regexTarpit = generateRegexWorkerTarpit(prng, intensity);

  const combinedJsCode = assembleExhaustionRuntime([
    { owner: "obligation-flooder", code: obligationFlood.code },
    { owner: "callgraph-labyrinth", code: callGraphLabyrinth.code },
    { owner: "bpe-token-amplifier", code: bpeAmplifier.code },
    { owner: "cdp-shape-budget-breaker", code: cdpBreaker.code },
    { owner: "frida-capture-saturation", code: fridaSaturation.code },
    { owner: "regex-worker-tarpit", code: regexTarpit.code },
  ]);

  return {
    combinedJsCode,
    obligationFlood,
    callGraphLabyrinth,
    bpeAmplifier,
    cdpBreaker,
    fridaSaturation,
    regexTarpit,
    totalDecoyObligations: obligationFlood.totalDecoyObligations,
    mandatoryVerificationCasesInduced:
      obligationFlood.mandatoryVerificationCasesInduced,
    totalLabyrinthNodes: callGraphLabyrinth.totalLabyrinthNodes,
    totalCrossReferenceEdges: callGraphLabyrinth.crossReferenceEdgesCreated,
    estimatedBpeTokensAdded: bpeAmplifier.estimatedBpeTokens,
  };
}
