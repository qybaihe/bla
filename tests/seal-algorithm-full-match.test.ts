import { describe, expect, it } from "vitest";
import { lintSealCommitmentSource } from "../src/engine/seal-commitment-lint.js";

/**
 * `declaredOneWay` accepted ANY algorithm string whose prefix before the
 * first `:` matched a one-way name, so `algorithm: "sha256:custom-reversible-
 * arx"` laundered a reversible ARX commitment past the bankrupt refusal
 * gate. Only known shaped suffixes (`:hex`, `:hex64`, `:hex128`, `:base64`,
 * `:b64`) may follow the one-way prefix; anything else is not one-way.
 */

function sealWithAlgorithm(algorithm: string) {
  return JSON.stringify({
    schema: "bla-entitlement-seal/v1",
    algorithm,
    rounds: 28,
    scheduleSalt: 1374179543,
    revision: "b38091d4a394ded9012846e8d4b647083b260beb6ee5ad1e42265fe6f107c660",
    product: "ok-product",
  });
}

function idsFor(algorithm: string): string[] {
  const report = lintSealCommitmentSource(sealWithAlgorithm(algorithm), {
    path: "/tmp/seal.json",
  });
  return report.findings.map((f) => f.id);
}

describe("seal-commitment declaredOneWay requires a full shaped match", () => {
  it("flags an unknown colon suffix on a one-way prefix", () => {
    expect(idsFor("sha256:custom-reversible-arx")).toContain("reversible-public-commitment");
    expect(idsFor("hmac-sha256:v1-fistel")).toContain("reversible-public-commitment");
  });

  it("still accepts bare and known shaped suffixes", () => {
    for (const algo of ["sha256", "sha256:hex64", "sha256:hex", "hmac-sha256:base64"]) {
      expect(idsFor(algo)).not.toContain("reversible-public-commitment");
    }
  });
});
