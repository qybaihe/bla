import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { lintBindScopeFile } from "../src/engine/bind-scope.js";

// RF-03 (bind part): recognition must tolerate harmless formatting variants
// (extra spaces/newlines, arrow IIFE) while still refusing marker-only text
// in comments/strings. The check is client-evaluable by design (public
// contract) â€” this fix only widens recognition, it does not claim secrecy.
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function fixture(entryBody: string) {
  const dir = mkdtempSync(join(tmpdir(), "bla-bindvar-"));
  dirs.push(dir);
  writeFileSync(
    join(dir, "bind-scope.json"),
    JSON.stringify({ schema: "bla-bind-scope/v1", public: true, domains: ["example.com"] }),
    "utf8",
  );
  const entry = join(dir, "entry.js");
  writeFileSync(entry, entryBody, "utf8");
  return { dir, entry };
}

describe("bind-scope IIFE recognition", () => {
  it("recognises a spaced IIFE variant", () => {
    const { dir, entry } = fixture("(function BLA_BIND_SCOPE_CHECK () {\n  var x = 1;\n}) ();\n");
    const report = lintBindScopeFile(join(dir, "bind-scope.json"), entry);
    expect(report.runtimeCheckPresent).toBe(true);
  });

  it("recognises an arrow IIFE variant", () => {
    const { dir, entry } = fixture("(() => { var x = 1; })(); // BLA_BIND_SCOPE_CHECK\n");
    const report = lintBindScopeFile(join(dir, "bind-scope.json"), entry);
    expect(report.runtimeCheckPresent).toBe(true);
  });

  it("still refuses marker-only text in a comment", () => {
    const { dir, entry } = fixture("// BLA_BIND_SCOPE_CHECK (function BLA_BIND_SCOPE_CHECK(){})();\nconst y = 2;\n");
    const report = lintBindScopeFile(join(dir, "bind-scope.json"), entry);
    expect(report.runtimeCheckPresent).toBe(false);
  });
});
