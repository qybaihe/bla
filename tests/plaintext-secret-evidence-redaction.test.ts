import { describe, expect, it } from "vitest";
import { lintPlaintextSecretsSource } from "../src/engine/plaintext-secret-lint.js";

/**
 * Every finding carried `evidence: lit.slice(0, 120)` — the first 120 chars
 * of the flagged secret, verbatim, in a report meant to be shared (CI logs,
 * issues, SARIF uploads). For the common ≤200-char API-key shape that is
 * the whole credential. Evidence must be redacted to class + length +
 * sha-prefix; the internal `literal` field stays (harden's survivor scan
 * uses it as a needle and previews only 20 chars).
 */

const SECRET = "sk-live-51H7exampleKEYvalue0001234567890abcdef";

describe("plaintext-secret findings redact evidence", () => {
  it("never puts the secret bytes in evidence", () => {
    const report = lintPlaintextSecretsSource(`const k = "${SECRET}";\n`, { path: "app.js" });
    const hits = report.findings.filter((f) => f.id !== "plaintext-scan-truncated");
    expect(hits.length).toBeGreaterThan(0);
    for (const f of hits) {
      expect(f.evidence).not.toContain(SECRET);
      expect(f.evidence).not.toContain(SECRET.slice(0, 20));
      expect(f.evidence).toMatch(/^redacted:/);
    }
  });

  it("keeps enough to act on: classification, length, and a sha prefix", () => {
    const report = lintPlaintextSecretsSource(`const k = "${SECRET}";\n`, { path: "app.js" });
    const hit = report.findings.find((f) => f.id !== "plaintext-scan-truncated")!;
    expect(hit.evidence).toContain(String(SECRET.length));
    expect(hit.evidence).toMatch(/[0-9a-f]{8,16}/);
    // Internal literal remains available for harden's survivor needle scan.
    expect(hit.literal).toBe(SECRET);
  });
});
