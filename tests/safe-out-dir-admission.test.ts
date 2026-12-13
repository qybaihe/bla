import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, parse, resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { assertSafeOutDir } from "../src/core/output-path.js";
import { applyBindScope } from "../src/engine/bind-scope.js";
import { encryptStrings } from "../src/engine/encrypt-strings.js";

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const FILESYSTEM_ROOT = parse(resolve(".")).root;

describe("assertSafeOutDir refuses a mirror tree where nothing can read it", () => {
  it("refuses a filesystem root", () => {
    expect(() => assertSafeOutDir(FILESYSTEM_ROOT)).toThrow(/filesystem root/);
  });

  it("refuses a VCS or dependency directory segment", () => {
    const base = tempDir("bla-safedir-");
    expect(() => assertSafeOutDir(join(base, "node_modules", "mirror"))).toThrow(/node_modules/);
    expect(() => assertSafeOutDir(join(base, ".git", "mirror"))).toThrow(/\.git/);
    expect(() => assertSafeOutDir(join(base, ".hg"))).toThrow(/\.hg/);
    expect(() => assertSafeOutDir(join(base, ".svn", "x"))).toThrow(/\.svn/);
  });

  it("compares segments whole, so a similarly named project folder is allowed", () => {
    const base = tempDir("bla-safedir-");
    expect(() => assertSafeOutDir(join(base, "my-node_modules-backup", "mirror"))).not.toThrow();
    expect(() => assertSafeOutDir(join(base, "mirror"))).not.toThrow();
  });

  it("refuses a target that is an existing file", () => {
    const base = tempDir("bla-safedir-");
    const file = join(base, "not-a-dir");
    writeFileSync(file, "x", "utf8");
    expect(() => assertSafeOutDir(file)).toThrow(/not a directory/);
  });
});

describe("the write tools refuse an unsafe out_dir instead of creating it", () => {
  it("encrypt-strings reports an error and writes nothing", () => {
    const project = tempDir("bla-encrypt-project-");
    writeFileSync(join(project, "app.cjs"), 'const secret = "s3cret-value";\nmodule.exports = { secret };\n', "utf8");
    const unsafe = join(tempDir("bla-encrypt-out-"), "node_modules", "mirror");

    const report = encryptStrings({ path: project, outDir: unsafe, seed: "safe-out-dir" });
    expect(report.status).toBe("error");
    expect(report.error ?? "").toMatch(/node_modules/);

    const ok = encryptStrings({
      path: project,
      outDir: join(tempDir("bla-encrypt-out-"), "mirror"),
      seed: "safe-out-dir",
    });
    expect(ok.status).not.toBe("error");
  });

  it("bind-scope refuses an unsafe out_dir", () => {
    const base = tempDir("bla-bind-project-");
    mkdirSync(base, { recursive: true });
    const unsafe = join(tempDir("bla-bind-out-"), "node_modules", "out");
    expect(() =>
      applyBindScope({
        directory: base,
        domains: ["allowed.example"],
        outDir: unsafe,
      }),
    ).toThrow(/node_modules/);
  });
});
