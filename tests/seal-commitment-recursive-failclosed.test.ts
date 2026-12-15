import { describe, expect, it } from "vitest";
import { lintSealCommitmentSource } from "../src/engine/seal-commitment-lint.js";

// SF-03/SF-04: the gate must not trust a declared algorithm label, must see
// ARX parameters nested below the root, and must fail closed on an
// unparseable seal-named sidecar and on published seed/key-digest oracles.
describe("seal-commitment recursive + fail-closed", () => {
  it("does not let a sha256 label hide invertible ARX params", () => {
    const seal = JSON.stringify({
      schema: "bla-seal/v1",
      algorithm: "sha256",
      revision: "abcd1234",
      scheduleSalt: 305419896,
      rounds: 12,
    });
    const report = lintSealCommitmentSource(seal, { path: "custom.json" });
    expect(report.findings.some((f) => f.id === "reversible-public-commitment")).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("finds ARX params nested below the root", () => {
    const seal = JSON.stringify({
      schema: "bla-seal/v1",
      params: { revision: "abcd1234", scheduleSalt: 305419896, rounds: 12 },
    });
    const report = lintSealCommitmentSource(seal, { path: "custom.json" });
    expect(report.shouldRefuseBankrupt).toBe(true);
  });

  it("fails closed on an unparseable seal-named sidecar", () => {
    const report = lintSealCommitmentSource("{not json", { path: "seal.json" });
    expect(report.shouldRefuseBankrupt).toBe(true);
    expect(report.findings.some((f) => f.id === "seal-unparseable")).toBe(true);
  });

  it("refuses published materialization seed / key digest oracles", () => {
    const seal = JSON.stringify({
      schema: "bla-seal/v1",
      revision: "abcd1234",
      publicMaterializationSeed: "abc",
      publicKeyDigest: "def",
    });
    const report = lintSealCommitmentSource(seal, { path: "custom.json" });
    expect(report.findings.some((f) => f.id === "public-materialization-seed")).toBe(true);
    expect(report.findings.some((f) => f.id === "public-key-digest-oracle")).toBe(true);
    expect(report.shouldRefuseBankrupt).toBe(true);
  });
});
