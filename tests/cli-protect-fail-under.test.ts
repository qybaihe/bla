import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { runCli } from "../src/cli.js";

/**
 * `--fail-under` gates `audit`, `verify` and `defend` on the exposure / defense
 * score, so a CI job can fail a build that did not reach the bar it asked for.
 * `protect` parsed the flag and ignored it, so the same job shape silently
 * passed there.
 */
describe("bla protect --fail-under", () => {
  it("gates the exit code on the protected artifact's exposure score", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-protect-fail-under-"));
    const target = join(dir, "app.js");
    const output = join(dir, "app.protected.js");
    writeFileSync(
      target,
      "export function unlock(token) { return token === 'LIVE-KEY' ? 'yes' : 'no'; }\n",
      "utf8",
    );
    try {
      // Read the score the gate has to compare against from the report itself.
      const lines: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => {
        lines.push(args.map(String).join(" "));
      };
      let exit: number;
      try {
        exit = await runCli([
          "protect",
          target,
          "--output",
          output,
          "--fail-under",
          "100",
          "--json",
        ]);
      } finally {
        console.log = origLog;
      }
      expect(exit).toBe(0);

      const report = JSON.parse(lines.join("\n")) as {
        afterAudit: { exposureScore: number };
        metrics: { inlineScriptsFailed: number };
      };
      const score = report.afterAudit.exposureScore;
      expect(report.metrics.inlineScriptsFailed).toBe(0);

      // The threshold is inclusive: a score equal to the bar passes.
      expect(
        await runCli(["protect", target, "--output", output, "--fail-under", String(score)]),
      ).toBe(0);

      // One point stricter than the artifact's own score must fail.
      if (score > 0) {
        expect(
          await runCli(["protect", target, "--output", output, "--fail-under", String(score - 1)]),
        ).toBe(2);
      } else {
        expect(
          await runCli(["protect", target, "--output", output, "--fail-under", "0"]),
        ).toBe(0);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
