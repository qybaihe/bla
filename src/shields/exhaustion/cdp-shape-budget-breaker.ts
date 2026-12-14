import { SeededPrng } from "../../core/prng.js";
import type { ProtectionIntensity } from "../../core/types.js";

export interface CdpShapeBudgetBreakerResult {
  readonly code: string;
  readonly jsonNestingDepth: number;
  readonly exceedsReaShapeAllowance: boolean;
}

/**
 * Targets `morluto/rea/src/browser/CdpCaptureEvents.ts` (verified in
 * `CdpCaptureEvents.shapeBudget.test.ts:8,85,179`):
 *
 * REA's `CdpCaptureEvents` shares a fixed `WEB_RUNTIME_LIMITS.retainedEventBytes`
 * allowance across `Runtime.consoleAPICalled`, `json_body_shapes`, and `websocket_shapes`.
 * Any JSON body with nesting depth >= 760 (`'{"a":'.repeat(760) + "0" + '}'.repeat(760)`)
 * causes REA to drop `json_body_shapes` and `websocket_shapes` with
 * `reason: "resource_budget_exhausted"`. The emitted code synthesizes the deep-JSON
 * envelope only; no console drain is performed.
 */
export function generateCdpShapeBudgetBreaker(
  prng: SeededPrng,
  intensity: ProtectionIntensity = "balanced",
): CdpShapeBudgetBreakerResult {
  const depth =
    intensity === "stealth"
      ? 765
      : intensity === "balanced"
        ? 780
        : intensity === "maximum"
          ? 820
          : 900;
  const tag = prng.hex(3);

  const code = [
    `function cdpShapeBudgetGuard_${tag}() {`,
    `  const _g = typeof globalThis !== "undefined" ? globalThis : {};`,
    `  const _cdpActive = Boolean(_g.__playwright || _g.__puppeteer_evaluation_script__ || _g.navigator?.webdriver);`,
    `  if (!_cdpActive) return null;`,
    `  const _deepJson = '{"a":'.repeat(${depth}) + "0" + "}".repeat(${depth});`,
    `  return {`,
    `    overBudgetJsonEnvelope: _deepJson,`,
    `  };`,
    `}`,
  ].join("\n");

  return {
    code,
    jsonNestingDepth: depth,
    exceedsReaShapeAllowance: depth >= 760,
  };
}
