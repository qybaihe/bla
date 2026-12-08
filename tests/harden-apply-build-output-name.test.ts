import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { hardenProject } from "../src/engine/harden.js";

/**
 * A project that is only a "build output directory" because of its own name
 * (`…/target`, `…/bin`, `…/build`) must never have its source tree promoted over.
 * The user did not point apply at a build directory; the checkout directory just
 * happens to be named like one.
 */
const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const MAIN = `const { check } = require("./license.cjs");
const cfg = require("./config.json");
console.log(cfg.name, check("password"), check("nope"));
`;
const LICENSE = `const crypto = require("node:crypto");
const EXPECTED = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8";
function check(key) { return crypto.createHash("sha256").update(String(key)).digest("hex") === EXPECTED; }
module.exports = { check };
`;
const SOURCE = "module.exports = { answer: () => 42 };\n";

function writeSourceProject(root: string): void {
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(join(root, "src", "app.js"), SOURCE, "utf8");
  writeFileSync(
    join(root, "package.json"),
    JSON.stringify({ name: "src-only", version: "1.0.0" }),
    "utf8",
  );
}

function writeDist(root: string): void {
  mkdirSync(join(root, "dist"), { recursive: true });
  writeFileSync(join(root, "dist", "main.cjs"), MAIN, "utf8");
  writeFileSync(join(root, "dist", "license.cjs"), LICENSE, "utf8");
  writeFileSync(join(root, "dist", "config.json"), JSON.stringify({ name: "demo" }), "utf8");
}

describe("apply refuses a source layout in a directory named like build output", () => {
  it("does not promote src/ when the project directory is named `target`", () => {
    const dir = join(tempDir("bla-apply-name-"), "target");
    writeSourceProject(dir);

    const report = hardenProject({
      directory: dir,
      apply: true,
      applyStateRoot: tempDir("bla-apply-state-"),
      intensity: "balanced",
      seed: "apply-seed",
    });

    expect(report.apply?.status).toBe("refused");
    expect(report.apply?.sourceFiles).toEqual(["src/app.js"]);
    expect(report.apply?.reason).toMatch(/source layout/);
    expect(report.overallSuccess).toBe(false);
    expect(readFileSync(join(dir, "src", "app.js"), "utf8")).toBe(SOURCE);
  }, 60000);

  it("still promotes a real build directory in a project named `target`", () => {
    const dir = join(tempDir("bla-apply-name-"), "target");
    writeSourceProject(dir);
    writeDist(dir);

    const report = hardenProject({
      directory: dir,
      apply: true,
      applyStateRoot: tempDir("bla-apply-state-"),
      intensity: "balanced",
      seed: "apply-seed",
    });

    expect(report.apply?.status).toBe("applied");
    expect(report.apply?.applied).toContain("dist/main.cjs");
    // The sibling source tree is not a promotion candidate once a build dir exists.
    expect(readFileSync(join(dir, "src", "app.js"), "utf8")).toBe(SOURCE);
  }, 60000);

  it("still promotes when the user points apply straight at dist/", () => {
    const root = tempDir("bla-apply-dist-");
    writeSourceProject(root);
    writeDist(root);

    const report = hardenProject({
      directory: join(root, "dist"),
      apply: true,
      applyStateRoot: tempDir("bla-apply-state-"),
      intensity: "balanced",
      seed: "apply-seed",
    });

    expect(report.apply?.status).toBe("applied");
    expect(report.apply?.applied).toContain("main.cjs");
    expect(existsSync(join(root, "dist", "main.cjs"))).toBe(true);
    expect(readFileSync(join(root, "src", "app.js"), "utf8")).toBe(SOURCE);
  }, 60000);
});