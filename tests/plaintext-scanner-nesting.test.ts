import { describe, expect, it } from "vitest";
import { lintPlaintextSecretsSource } from "../src/engine/plaintext-secret-lint.js";

/**
 * When Babel rejects a file (a truncated bundle, an inline HTML script), the lint
 * falls back to a hand-written scanner in which `scanCode` and `scanTemplate`
 * call each other once per `${` nesting level. Without a budget that recursion
 * exhausts the stack and throws, and every caller turns the throw into
 * "unreadable" — hiding both the crash and the fact that the file was never
 * inspected. The report must say the scan stopped instead.
 */

describe("plaintext-secret fallback scanner nesting budget", () => {
  it("reports a bounded scan instead of throwing on deeply nested templates", () => {
    const source = `const a = ${"`${".repeat(5000)}`;

    const report = lintPlaintextSecretsSource(source, { path: "deep.js" });

    const truncated = report.findings.find((f) => f.id === "plaintext-scan-truncated");
    expect(truncated).toBeDefined();
    expect(truncated?.evidence).toMatch(/nesting/i);
  }, 20000);

  it("still scans a template that nests within the budget", () => {
    // Unterminated on purpose: that is what forces the tolerant scanner instead
    // of the Babel AST path, which is what this budget lives in.
    const source = "`outer ${`inner ${`deep ";

    const report = lintPlaintextSecretsSource(source, { path: "shallow.js" });

    expect(report.findings.some((f) => f.id === "plaintext-scan-truncated")).toBe(false);
  }, 20000);
});