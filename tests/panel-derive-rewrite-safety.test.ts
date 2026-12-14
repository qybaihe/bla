import { describe, expect, it } from "vitest";
import {
  lintPanelDeriveAbiSource,
  rewriteStablePanelDeriveSymbols,
} from "../src/engine/panel-derive-abi-lint.js";

/**
 * The panel-derive rewrite was a raw textual replace over the whole source:
 * `code.replace(/(?<![\w$.])deriveLocal\b/g, …)` (and split/join for the
 * `__vaultPanelDerive*` globals). A UI string or comment containing the
 * word — a telemetry event name, an error label — was silently rewritten,
 * changing hardened-program behavior, in breach of "a hardened program
 * must still run". Detection also missed destructured aliases. The rewrite
 * must touch identifiers only, proven by executing the rewritten output.
 */

function run(source: string): string {
  const logs: string[] = [];
  new Function("console", source)({ log: (...a: unknown[]) => logs.push(a.map(String).join(" ")) });
  return logs.join("\n");
}

describe("panel-derive rewrite touches identifiers only", () => {
  it("leaves string literals and comments containing deriveLocal/__vaultPanelDerive intact", () => {
    const source = [
      "function deriveLocal(k) { return String(k); }",
      'const label = "deriveLocal";',
      "// telemetry event: deriveLocal __vaultPanelDerive_r3",
      'const marker = "__vaultPanelDerive_r3";',
      "console.log(label, marker, deriveLocal(7));",
    ].join("\n");

    const rw = rewriteStablePanelDeriveSymbols(source, "r4-panel-seed");
    expect(rw.rewrote).toBe(true);
    expect(rw.code).toContain('"deriveLocal"');
    expect(rw.code).toContain('"__vaultPanelDerive_r3"');
    expect(rw.code).toContain("telemetry event: deriveLocal __vaultPanelDerive_r3");
    expect(rw.code).not.toContain("function deriveLocal");
    // Behavior preserved exactly.
    expect(run(rw.code)).toBe(run(source));
  });

  it("detects a destructured deriveLocal alias", () => {
    const source = [
      "const impl = { derive: (k) => String(k) };",
      "const { derive: deriveLocal } = impl;",
      "console.log(deriveLocal(1));",
    ].join("\n");
    const report = lintPanelDeriveAbiSource(source, { path: "/tmp/x.js" });
    expect(report.localDeriveSymbols).toContain("deriveLocal");
    const rw = rewriteStablePanelDeriveSymbols(source, "r4-panel-seed");
    expect(rw.rewrote).toBe(true);
    expect(run(rw.code)).toBe(run(source));
  });

  it("does not rewrite when the source cannot be parsed (no textual fallback)", () => {
    const source = "function deriveLocal( { broken";
    const rw = rewriteStablePanelDeriveSymbols(source, "r4-panel-seed");
    expect(rw.rewrote).toBe(false);
    expect(rw.code).toBe(source);
  });
});
