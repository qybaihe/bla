import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverAndLintSealSidecars } from "../src/engine/seal-commitment-lint.js";

/**
 * The seal-commitment lint used to open only `seal*.json`, so the raw harden
 * seed folded into an emitted JS/Python preamble was never seen even though the
 * same secret in a `seal.json` was rejected. These cases pin the preamble scan.
 */

const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function makeDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-seal-preamble-"));
  tempDirs.push(dir);
  return dir;
}

function preamble(tag: string): string {
  return `#!/usr/bin/env node\n"use strict";\n(function(){\n  var _c = require("node:crypto");\n  var h = _c.createHash("sha256");\n  h.update(${JSON.stringify(tag)});\n  h.digest("hex");\n})();\n`;
}

describe("seal-commitment preamble seed scan", () => {
  it("flags a raw seed tag in an emitted JS preamble", () => {
    const dir = makeDir();
    writeFileSync(join(dir, "license.cjs"), preamble("v9p-8ca583ccbef86b7fc9c61ee7f6474b8c"), "utf8");
    const reports = discoverAndLintSealSidecars(dir);
    const ids = reports.flatMap((r) => r.findings.map((f) => f.id));
    expect(ids).toContain("preamble-seed-literal");
  });

  it("flags a raw seed tag in a Python preamble too", () => {
    const dir = makeDir();
    writeFileSync(
      join(dir, "policy.py"),
      `_seed = "v8p-0123456789abcdef0123456789abcdef"\n`,
      "utf8",
    );
    const ids = discoverAndLintSealSidecars(dir).flatMap((r) => r.findings.map((f) => f.id));
    expect(ids).toContain("preamble-seed-literal");
  });

  it("does not flag the one-way public tag, nor a clean preamble", () => {
    const dir = makeDir();
    writeFileSync(join(dir, "license.cjs"), preamble("scn1-bd00af7d2aaa4ffc7320f1fc09316ef9"), "utf8");
    writeFileSync(join(dir, "clean.js"), "export function f(x){return x+1;}\n", "utf8");
    const ids = discoverAndLintSealSidecars(dir).flatMap((r) => r.findings.map((f) => f.id));
    expect(ids).not.toContain("preamble-seed-literal");
  });

  it("keeps the finding advisory (never refuses a harden on its own)", () => {
    const dir = makeDir();
    writeFileSync(join(dir, "license.cjs"), preamble("v9p-8ca583ccbef86b7fc9c61ee7f6474b8c"), "utf8");
    const gap = discoverAndLintSealSidecars(dir).find((r) =>
      r.findings.some((f) => f.id === "preamble-seed-literal"),
    );
    expect(gap?.shouldRefuseBankrupt).toBe(false);
  });
});