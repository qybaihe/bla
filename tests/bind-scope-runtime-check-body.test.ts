import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  BIND_SCOPE_SCHEMA,
  buildBindScopeRuntimeSnippet,
  lintBindScopeFile,
  validateBindScopeContract,
} from "../src/engine/bind-scope.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function fixture(entrySource: string): { contractPath: string; entryPath: string } {
  const dir = mkdtempSync(join(tmpdir(), "bla-bind-scope-body-"));
  dirs.push(dir);
  const validated = validateBindScopeContract({
    schema: BIND_SCOPE_SCHEMA,
    public: true,
    domains: ["app.example.com"],
  });
  if (!validated.ok || validated.contract === undefined) throw new Error("fixture contract invalid");
  const contractPath = join(dir, "bind-scope.json");
  const entryPath = join(dir, "license.cjs");
  writeFileSync(contractPath, JSON.stringify(validated.contract, null, 2));
  writeFileSync(entryPath, entrySource);
  return { contractPath, entryPath };
}

/**
 * `entryRunsBindScopeCheck` only looked for the IIFE opener and any later
 * `})();`. An emptied wrapper — the marker with nothing inside it — passed the
 * lint, and the report then claimed a runtime check that never ran.
 */
describe("bind-scope runtime check shape", () => {
  it("rejects an emptied BLA_BIND_SCOPE_CHECK wrapper", () => {
    const { contractPath, entryPath } = fixture(
      "/* BLA_BIND_SCOPE_CHECK — public bind-scope; not a covert lock */\n" +
        "(function BLA_BIND_SCOPE_CHECK(){\n" +
        "})();\n" +
        "module.exports = {};\n",
    );
    const report = lintBindScopeFile(contractPath, entryPath);
    expect(report.runtimeCheckPresent).toBe(false);
    expect(report.ok).toBe(false);
    expect(report.reasons).toContain("missing-runtime-check");
  });

  it("accepts the generated snippet that injects", () => {
    const validated = validateBindScopeContract({
      schema: BIND_SCOPE_SCHEMA,
      public: true,
      domains: ["app.example.com"],
    });
    if (!validated.ok || validated.contract === undefined) throw new Error("fixture contract invalid");
    const { contractPath, entryPath } = fixture(
      `${buildBindScopeRuntimeSnippet(validated.contract)}module.exports = {};\n`,
    );
    const report = lintBindScopeFile(contractPath, entryPath);
    expect(report.runtimeCheckPresent).toBe(true);
    expect(report.ok).toBe(true);
  });
});
