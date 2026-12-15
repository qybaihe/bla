import { describe, expect, it } from "vitest";
import { formatAuditReport, formatVerificationReport } from "../src/ui/reporter.js";
import { auditTarget } from "../src/engine/auditor.js";
import { verifyTarget } from "../src/engine/verifier.js";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// SF-09: artifact-derived fields (model names, limit names, gap ids, check
// names) must be terminal-sanitized like every other field. No raw ESC from
// data may reach the rendered report (BLA's own ANSI framing is fine).
const ESC = "\x1b";
function hasDataEscape(rendered: string, marker: string): boolean {
  // BLA framing uses ESC[<code>m sequences. A data escape survives if the
  // attacker marker text appears immediately after an ESC that is not part
  // of a well-formed SGR sequence, or if OSC ]8 present at all.
  return rendered.includes(`${ESC}]8`) || rendered.includes(marker);
}

describe("reporter terminal escapes", () => {
  it("sanitizes model/limit names in the audit report", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-sf09-"));
    try {
      const file = join(dir, "app.js");
      writeFileSync(file, "export const x = 1;\n", "utf8");
      const report = auditTarget(file);
      // Inject hostile derived fields the way a crafted artifact could.
      (report.agentEstimates[0] as { modelName: string }).modelName = `evil${ESC}]8;;https://evil.example${"\u0007"}link${ESC}]8;;${"\u0007"}`;
      (report.reaSimulation.triggeredResourceLimits as string[]).push(`lim${ESC][31mRED`);
      const rendered = formatAuditReport(report);
      expect(rendered).not.toContain(`${ESC}]8`);
      expect(rendered).not.toContain(`${ESC}[31mRED`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("sanitizes gap ids and check names in the verification report", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-sf09v-"));
    try {
      const file = join(dir, "app.js");
      writeFileSync(file, "export const x = 1;\n", "utf8");
      const report = verifyTarget(file);
      for (const gap of report.defenseScoreGaps) {
        (gap as { id: string }).id = `gap${ESC}]8;;https://evil.example${"\u0007"}x`;
      }
      for (const check of report.checks) {
        (check as { name: string }).name = `chk${ESC}[31mRED`;
      }
      const rendered = formatVerificationReport(report);
      expect(rendered).not.toContain(`${ESC}]8`);
      expect(rendered).not.toContain(`${ESC}[31mRED`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
