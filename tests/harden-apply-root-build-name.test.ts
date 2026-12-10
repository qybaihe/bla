import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { hardenProject } from "../src/engine/harden.js";

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function workspace(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-apply-root-name-"));
  tempDirs.push(dir);
  return dir;
}

function writeArtifacts(root: string, manifest: boolean): void {
  mkdirSync(join(root, "src"), { recursive: true });
  writeFileSync(
    join(root, "src", "licensing-core.js"),
    'function verifyEnterpriseLicense(key) { return key === "ENT-2026-SECRET-AB12CD34"; }\n' +
      "module.exports = { verifyEnterpriseLicense };\n",
    "utf8",
  );
  if (manifest) {
    writeFileSync(
      join(root, "package.json"),
      JSON.stringify({ name: "fixture", version: "1.0.0" }),
      "utf8",
    );
  }
}

describe("apply build-output admission when the harden root carries a build-directory name", () => {
  it("refuses to promote files when the project itself is named like a build directory", () => {
    const parent = workspace();
    const root = join(parent, "dist"); // a project folder whose name is also a build-output name
    writeArtifacts(root, true);

    const report = hardenProject({
      directory: root,
      apply: true,
      dryRun: true,
      maxArtifacts: 20,
    });

    expect(report.apply?.status).toBe("refused");
    expect(report.apply?.sourceFiles).toContain("src/licensing-core.js");
  });

  it("still promotes a real build directory produced by the project above it", () => {
    const parent = workspace();
    writeFileSync(
      join(parent, "package.json"),
      JSON.stringify({ name: "app", version: "1.0.0" }),
      "utf8",
    );
    const root = join(parent, "dist"); // build output of that project
    writeArtifacts(root, false);

    const report = hardenProject({
      directory: root,
      apply: true,
      dryRun: true,
      maxArtifacts: 20,
    });

    expect(report.apply?.status).toBe("planned");
    expect(report.apply?.applied).toContain("src/licensing-core.js");
  });

  it.each([
    ["pyproject.toml", "dist", '[project]\nname = "demo"\nversion = "1.0.0"\n'],
    ["Cargo.toml", "target", '[package]\nname = "demo"\nversion = "1.0.0"\n'],
  ])("still promotes %s build output in %s/", (manifestName, buildName, manifestText) => {
    const parent = workspace();
    writeFileSync(join(parent, manifestName), manifestText, "utf8");
    const root = join(parent, buildName);
    mkdirSync(root, { recursive: true });
    writeFileSync(
      join(root, "licensing-core.py"),
      'def verify_license(key):\n    return key == "ENT-2026-SECRET-AB12CD34"\n',
      "utf8",
    );

    const report = hardenProject({
      directory: root,
      apply: true,
      dryRun: true,
      maxArtifacts: 20,
    });

    expect(report.apply?.status).toBe("planned");
    expect(report.apply?.applied).toContain("licensing-core.py");
  });
});
