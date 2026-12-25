import { describe, expect, it } from "vitest";
import { lintSealCommitmentSource } from "../src/engine/seal-commitment-lint.js";

const REVISION = "b38091d4a394ded9012846e8d4b647083b260beb6ee5ad1e42265fe6f107c660";

/**
 * A seal that declares a one-way algorithm (`sha256`) suppressed the ARX
 * findings because `oneWay` was read from the seal's own algorithm string. A
 * seal carrying numeric scheduleSalt + rounds alongside `algorithm: "sha256"`
 * is still suspicious, so it now gets its own advisory finding.
 */
describe("seal commitment declared one-way algorithm", () => {
  it("flags invertible ARX params even when the seal declares sha256", () => {
    const report = lintSealCommitmentSource(
      JSON.stringify({
        schema: "bla-entitlement-seal/v1",
        algorithm: "sha256",
        revision: REVISION,
        scheduleSalt: 1374179543,
        rounds: 28,
      }),
      { path: "/tmp/seal.json" },
    );
    const finding = report.findings.find((f) => f.id === "declared-one-way-with-arx-params");
    expect(finding).toBeDefined();
    expect(finding?.severity).toBe("warning");
  });

  it("does not flag a plain one-way seal without ARX params", () => {
    const report = lintSealCommitmentSource(
      JSON.stringify({
        schema: "bla-entitlement-seal/v1",
        algorithm: "sha256",
        revision: REVISION,
      }),
      { path: "/tmp/seal.json" },
    );
    expect(report.findings.some((f) => f.id === "declared-one-way-with-arx-params")).toBe(false);
  });
});
