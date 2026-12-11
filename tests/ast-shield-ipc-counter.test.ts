import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { generateObligationLedgerFlood } from "../src/shields/exhaustion/obligation-flooder.js";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";

/**
 * `ipcAmbiguitySitesInjected` is reported as Electron IPC ambiguity sites. The
 * obligation flood injects many non-IPC decoys (storage, timer, promise, task,
 * …) and its ledger grows with intensity, but only the two IPC families are IPC
 * sites — so this counter must not scale with the decoy ledger.
 */
const INTENSITIES = ["stealth", "balanced", "maximum", "bankrupt"] as const;
const PLAIN_MODULE = "const value = 1;\nmodule.exports = { value };\n";

describe("JS shield IPC ambiguity accounting", () => {
  it("does not grow with the non-IPC obligation decoy ledger", () => {
    const counts = INTENSITIES.map(
      (intensity) =>
        transformJavaScriptWithBlaShield(PLAIN_MODULE, { intensity, seed: "ipc-counter" })
          .ipcAmbiguitySitesInjected,
    );

    const bankcruft = generateObligationLedgerFlood(new SeededPrng("x"), "bankrupt");
    const stealth = generateObligationLedgerFlood(new SeededPrng("x"), "stealth");
    expect(bankcruft.totalDecoyObligations).toBeGreaterThan(stealth.totalDecoyObligations);

    expect(
      new Set(counts).size,
      `IPC counter changed with the decoy ledger: ${INTENSITIES.map((i, n) => `${i}=${counts[n]}`).join(", ")}`,
    ).toBe(1);
  });
});
