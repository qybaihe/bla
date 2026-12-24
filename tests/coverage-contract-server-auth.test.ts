import { describe, expect, it } from "vitest";
import { buildDefenseCoverageContract } from "../src/core/coverage-contract.js";

describe("defense coverage contract serverAuthorization", () => {
  it("builds without syntax error and returns a proper serverAuthorization object", () => {
    const contract = buildDefenseCoverageContract();
    expect(contract.clientArtifact.status).toBe("not-protected");
    expect(typeof contract.serverAuthorization).toBe("object");
    expect(contract.serverAuthorization.status).toBe(
      "not-assessed/external-control-required",
    );
    expect(contract.serverAuthorization.responsibility).toBe(
      "external-application-backend",
    );
    expect(typeof contract.serverAuthorization.summary).toBe("string");
  });

  it("marks server as verified when local fixture verified", () => {
    const contract = buildDefenseCoverageContract({
      localServerFixtureVerified: true,
    });
    expect(contract.serverAuthorization.status).toBe(
      "verified-local-reference-fixture",
    );
  });
});
