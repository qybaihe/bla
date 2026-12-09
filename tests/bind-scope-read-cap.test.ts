import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  discoverAndLintBindScope,
  lintBindScopeFile,
} from "../src/engine/bind-scope.js";

/**
 * `bind-scope.json` travels with the project being linted, so its size is
 * attacker-controlled. The adjacent coverage matrix already refuses an
 * oversized file instead of reading it whole; the bind-scope contract must do
 * the same, or a large file OOMs the CLI / the long-lived MCP server before the
 * scan can report anything.
 */
describe("bind-scope read cap", () => {
  it("refuses an oversized bind-scope.json instead of reading it whole", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-bind-scope-cap-"));
    try {
      const file = join(dir, "bind-scope.json");
      writeFileSync(file, `{${" ".repeat(1024 * 1024 + 1)}}`);
      const report = lintBindScopeFile(file);
      expect(report.shouldRefuseBankrupt).toBe(true);
      expect(report.reasons).toContain("oversized-contract");
      expect(discoverAndLintBindScope(dir)[0]?.reasons).toContain(
        "oversized-contract",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});