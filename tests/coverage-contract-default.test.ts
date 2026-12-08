import { describe, expect, it } from "vitest";
import { buildDefenseCoverageContract } from "../src/core/coverage-contract.js";

/**
 * The coverage contract defaults `clientProtected` to true, so a direct caller
 * that builds it without an assessment gets an "assessed" client artifact for a
 * target nobody looked at. An unassessed artifact is not protected.
 */

describe("defense coverage contract default", () => {
  it("does not claim protection when no assessment was passed", () => {
    const contract = buildDefenseCoverageContract();
    expect(contract.clientArtifact.status).toBe("not-protected");
  });

  it("still reports the protected status when the caller assessed it", () => {
    const contract = buildDefenseCoverageContract({ clientProtected: true });
    expect(contract.clientArtifact.status).toBe(
      "assessed-static-and-heuristic-cost-amplification",
    );
  });
});
