import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { encryptStrings } from "../src/engine/encrypt-strings.js";

/**
 * The decoder stub used to hard-code its two aliases as `_blaS` / `_blaT`. A
 * target that already declares one of those names at program scope received a
 * duplicate declaration: the file failed to load with a SyntaxError while the
 * report said the pass succeeded.
 */
const roots: string[] = [];
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-encrypt-collision-"));
  roots.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const SECRET = 'const secret = "FLAG{stub_collision_canary}";';

function project(source: string): { root: string; outDir: string; target: string } {
  const root = scratch();
  const target = join(root, "license.cjs");
  writeFileSync(target, source, "utf8");
  const outDir = join(root, "out");
  mkdirSync(outDir, { recursive: true });
  return { root, outDir, target };
}

function syntaxOk(path: string): true {
  // `node --check` parses without executing: exactly what a loader would do.
  execFileSync(process.execPath, ["--check", path], { stdio: "pipe" });
  return true;
}

describe("encrypt-strings refuses a target that already owns the decoder names", () => {
  it("does not write a duplicate `_blaS` declaration over the target", () => {
    const { outDir, target } = project(`let _blaS = 1;\n${SECRET}\n`);
    const report = encryptStrings({ path: target, seed: "collision-seed", outDir });

    expect(report.status).toBe("refused");
    expect(report.error ?? "").toMatch(/_blaS/);
    expect(report.files[0]?.blocked).toMatch(/_blaS/);
    expect(report.files[0]?.written).toBe(false);
    expect(existsSync(join(outDir, "license.cjs"))).toBe(false);
  });

  it("refuses for `_blaT` too, and leaves the input untouched", () => {
    const source = `const _blaT = new Map();\n${SECRET}\n`;
    const { outDir, target } = project(source);
    const report = encryptStrings({ path: target, seed: "collision-seed", outDir });

    expect(report.status).toBe("refused");
    expect(report.files[0]?.blocked).toMatch(/_blaT/);
    expect(readFileSync(target, "utf8")).toBe(source);
  });

  it("still encrypts a target whose only `_blaS` is a nested local", () => {
    const source = `function outer() { let _blaS = 1; return _blaS; }\n${SECRET}\nmodule.exports = { outer };\n`;
    const { outDir, target } = project(source);
    const report = encryptStrings({ path: target, seed: "collision-seed", outDir });

    expect(report.status).toBe("ok");
    expect(report.files[0]?.written).toBe(true);
    const outPath = join(outDir, "license.cjs");
    expect(syntaxOk(outPath)).toBe(true);
  });
});
