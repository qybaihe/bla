import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { encryptStrings } from "../src/engine/encrypt-strings.js";

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-encrypt-marker-"));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/**
 * The already-stubbed guard exists so a second pass does not re-encrypt the
 * generated `var _blaS=…;var _blaT=…;` helper. It must key on that statement,
 * not on the two names appearing anywhere: a program that merely mentions them
 * in a string literal or comment would otherwise ship cleartext while the
 * report says nothing was wrong.
 */
describe("encrypt-strings already-stubbed guard", () => {
  it("still encrypts a file that only mentions the stub names in a string", () => {
    const dir = tempDir();
    writeFileSync(
      join(dir, "license.cjs"),
      [
        'const key = "https://billing.internal.example/v1/entitlement";',
        'const note = "the stub is var _blaS=fn;var _blaT=table;";',
        "module.exports = { key, note };",
        "",
      ].join("\n"),
    );

    const report = encryptStrings({ path: dir, seed: "marker-guard-seed", dryRun: true });
    expect(report.files[0]?.encryptedCount ?? 0).toBeGreaterThan(0);
  });

  it("leaves a genuinely stubbed file untouched", () => {
    const dir = tempDir();
    writeFileSync(
      join(dir, "license.cjs"),
      'var _blaS=resolveBundleSlot;var _blaT=catalogFrameTable;\nmodule.exports = { key: _blaS(0) };\n',
    );

    const report = encryptStrings({ path: dir, seed: "marker-guard-seed", dryRun: true });
    expect(report.files[0]?.encryptedCount ?? 0).toBe(0);
    expect(report.status).toBe("noop");
  });
});
