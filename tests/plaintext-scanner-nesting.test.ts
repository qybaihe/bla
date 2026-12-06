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

  it("still sniffs a BOM-prefixed HTML document as markup rather than JS", () => {
    const hex = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8";
    // Quoted prose between tags (no `=`) is not an attribute or script literal
    // in HTML, whereas the JS fallback scanner would extract it as a false positive.
    const prose = `\uFEFF<!DOCTYPE html><html><body><div>"${hex}"</div></body></html>`;
    const proseReport = lintPlaintextSecretsSource(prose, { path: "bom.html" });
    expect(proseReport.findings.some((f) => f.id === "plaintext-b64-or-hex")).toBe(false);

    const attr = `\uFEFF<!DOCTYPE html><html><body><a href="https://example.test/unlock">x</a></body></html>`;
    const attrReport = lintPlaintextSecretsSource(attr, { path: "bom.html" });
    expect(attrReport.findings.map((f) => f.id)).toContain("plaintext-url-endpoint");
  });
});
