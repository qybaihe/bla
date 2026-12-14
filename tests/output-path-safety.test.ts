import {
  existsSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, parse } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import { hardenProject } from "../src/engine/harden.js";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-output-safety-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

/**
 * Windows needs Developer Mode or elevation to create file symlinks; probe once
 * instead of assuming, so the cases that need one are reported as skipped rather
 * than passing without running their assertions.
 */
const canCreateSymlinks = (() => {
  const probe = mkdtempSync(join(tmpdir(), "bla-symlink-probe-"));
  try {
    writeFileSync(join(probe, "target"), "x", "utf8");
    symlinkSync(join(probe, "target"), join(probe, "link"));
    return true;
  } catch {
    return false;
  } finally {
    rmSync(probe, { recursive: true, force: true });
  }
})();

/** A directory link is a junction on Windows, which needs no elevation. */
const canCreateDirLinks = (() => {
  const probe = mkdtempSync(join(tmpdir(), "bla-symlink-dir-probe-"));
  try {
    mkdirSync(join(probe, "target"));
    symlinkSync(
      join(probe, "target"),
      join(probe, "link"),
      process.platform === "win32" ? "junction" : "dir",
    );
    return true;
  } catch {
    return false;
  } finally {
    rmSync(probe, { recursive: true, force: true });
  }
})();

describe("protectTarget output path safety", () => {
  it("rejects directory outputs inside the input directory, in-place directories, and existing directories", () => {
    const root = makeTempDir();
    const inputDir = join(root, "app");
    const existingDir = join(root, "existing");
    mkdirSync(inputDir);
    mkdirSync(existingDir);
    writeFileSync(join(inputDir, "index.js"), "export const answer = 42;\n");
    writeFileSync(join(existingDir, "keep.txt"), "keep\n");

    expect(() =>
      protectTarget({
        inputPath: inputDir,
        outputPath: join(inputDir, "nested", "out"),
      }),
    ).toThrow(/outside the input directory/);
    expect(() =>
      protectTarget({ inputPath: inputDir, inPlace: true }),
    ).toThrow(/in-place directory protection is not supported/);
    expect(() =>
      protectTarget({ inputPath: inputDir, outputPath: existingDir }),
    ).toThrow(/existing outputs are not overwritten/);
    expect(readFileSync(join(existingDir, "keep.txt"), "utf8")).toBe("keep\n");
  });

  it.skipIf(process.platform !== "darwin")("allows the macOS /var system alias across input and output roots", () => {
    const root = makeTempDir();
    const input = join(root, "bundle.js");
    const output = join(root, "out", "bundle.js");
    writeFileSync(input, "export const answer = 42;\n", "utf8");

    expect(() =>
      protectTarget({
        inputPath: realpathSync(input),
        outputPath: output,
        intensity: "stealth",
        seed: "macos-var-alias",
      }),
    ).not.toThrow();
    expect(readFileSync(output, "utf8")).toContain("answer");
  });

  it.skipIf(!canCreateDirLinks)("rejects symlinked directory outputs that resolve inside the input directory", () => {
    const root = makeTempDir();
    const inputDir = join(root, "app");
    const insideDir = join(inputDir, "inside");
    const aliasParent = join(root, "alias");
    mkdirSync(insideDir, { recursive: true });
    writeFileSync(join(inputDir, "index.js"), "export const answer = 42;\n");
    symlinkSync(insideDir, aliasParent, process.platform === "win32" ? "junction" : "dir");

    expect(() =>
      protectTarget({
        inputPath: inputDir,
        outputPath: join(aliasParent, "out"),
      }),
    ).toThrow(/symlink/);
  });

  it("rejects overwriting the input file through direct, symlink, or hardlink aliases unless inPlace is true", () => {
    const root = makeTempDir();
    const inputFile = join(root, "bundle.js");
    const symlinkFile = join(root, "bundle.symlink.js");
    const hardlinkFile = join(root, "bundle.hardlink.js");
    const original = "export function calc(x) { return x + 1; }\n";
    writeFileSync(inputFile, original);
    linkSync(inputFile, hardlinkFile);
    // Windows without Developer Mode refuses file symlinks (EPERM); keep the
    // symlink arm where the platform can create one, and cover the direct and
    // hardlink aliases everywhere.
    const hasFileSymlink = canCreateSymlinks;
    if (hasFileSymlink) symlinkSync(inputFile, symlinkFile);

    const candidates = hasFileSymlink
      ? [inputFile, symlinkFile, hardlinkFile]
      : [inputFile, hardlinkFile];
    for (const outputPath of candidates) {
      expect(() => protectTarget({ inputPath: inputFile, outputPath })).toThrow(
        /explicitly enable inPlace/,
      );
      expect(readFileSync(inputFile, "utf8")).toBe(original);
    }

    protectTarget({
      inputPath: inputFile,
      outputPath: hasFileSymlink ? symlinkFile : hardlinkFile,
      inPlace: true,
    });
    expect(readFileSync(inputFile, "utf8")).not.toBe(original);
  });

  it.skipIf(!canCreateSymlinks)("refuses to write through a symlinked output that points at an unrelated file", () => {
    const root = makeTempDir();
    const inputFile = join(root, "bundle.js");
    const victimFile = join(root, "victim.conf");
    const outputLink = join(root, "bundle.shielded.js");
    writeFileSync(inputFile, "export const answer = 42;\n", "utf8");
    writeFileSync(victimFile, "do not touch\n", "utf8");
    symlinkSync(victimFile, outputLink);

    expect(() =>
      protectTarget({ inputPath: inputFile, outputPath: outputLink }),
    ).toThrow(/symlink or hardlinked output/);
    expect(readFileSync(victimFile, "utf8")).toBe("do not touch\n");
  });

  it("refuses to write through a hardlinked output that points at an unrelated file", () => {
    const root = makeTempDir();
    const inputFile = join(root, "bundle.js");
    const victimFile = join(root, "victim.conf");
    const outputLink = join(root, "bundle.shielded.js");
    writeFileSync(inputFile, "export const answer = 42;\n", "utf8");
    writeFileSync(victimFile, "do not touch\n", "utf8");
    linkSync(victimFile, outputLink);

    expect(() =>
      protectTarget({ inputPath: inputFile, outputPath: outputLink }),
    ).toThrow(/symlink or hardlinked output/);
    expect(readFileSync(victimFile, "utf8")).toBe("do not touch\n");
  });

  it("excludes custom outputDirectory from hardenProject discovery and rejects project root or .git outputDirectory", () => {
    const root = makeTempDir();
    mkdirSync(join(root, "dist"), { recursive: true });
    writeFileSync(join(root, "dist", "app.js"), "export const x = 1;\n", "utf8");

    expect(() =>
      hardenProject({ directory: root, outputDirectory: root }),
    ).toThrow(/Output directory must not be the input directory/);

    expect(() =>
      hardenProject({ directory: root, outputDirectory: join(root, ".git", "out") }),
    ).toThrow(/Refusing an output directory inside \.git/);

    const customOut = join(root, "custom-hardened");
    const first = hardenProject({ directory: root, outputDirectory: customOut });
    expect(first.hardenedCount).toBe(1);

    // Re-running with the same custom outputDirectory must not re-discover custom-hardened/*
    const second = hardenProject({ directory: root, outputDirectory: customOut });
    expect(second.hardenedCount).toBe(1);
  });

  it("refuses a harden output root outside the project that lands in .git or node_modules, and writes nothing", () => {
    const root = makeTempDir();
    const project = join(root, "app");
    mkdirSync(join(project, "dist"), { recursive: true });
    writeFileSync(join(project, "dist", "app.js"), "export const x = 1;\n", "utf8");

    const hooksDir = join(root, "other", ".git", "hooks");
    expect(() =>
      hardenProject({ directory: project, outputDirectory: hooksDir }),
    ).toThrow(/Refusing an output directory inside \.git/);
    expect(existsSync(hooksDir)).toBe(false);

    const modulesDir = join(root, "other", "node_modules", "x");
    expect(() =>
      hardenProject({ directory: project, outputDirectory: modulesDir }),
    ).toThrow(/Refusing an output directory inside node_modules/);
    expect(existsSync(modulesDir)).toBe(false);
  });

  it("refuses a harden output root at a filesystem root", () => {
    const root = makeTempDir();
    const project = join(root, "app");
    mkdirSync(join(project, "dist"), { recursive: true });
    writeFileSync(join(project, "dist", "app.js"), "export const x = 1;\n", "utf8");

    expect(() =>
      hardenProject({ directory: project, outputDirectory: parse(root).root }),
    ).toThrow(/filesystem root/);
  });

  it("names an existing file used as the harden output root instead of a raw mkdir error", () => {
    const root = makeTempDir();
    const project = join(root, "app");
    const fileOut = join(root, "not-a-dir");
    mkdirSync(join(project, "dist"), { recursive: true });
    writeFileSync(join(project, "dist", "app.js"), "export const x = 1;\n", "utf8");
    writeFileSync(fileOut, "keep\n", "utf8");

    expect(() =>
      hardenProject({ directory: project, outputDirectory: fileOut }),
    ).toThrow(/not a directory/);
    expect(readFileSync(fileOut, "utf8")).toBe("keep\n");
  });

  it("refuses an apply staging root outside the project that lands in .git", () => {
    const root = makeTempDir();
    const project = join(root, "app");
    mkdirSync(join(project, "dist"), { recursive: true });
    writeFileSync(join(project, "dist", "app.js"), "export const x = 1;\n", "utf8");

    const hooksDir = join(root, "other", ".git", "hooks");
    expect(() =>
      hardenProject({ directory: join(project, "dist"), apply: true, outputDirectory: hooksDir }),
    ).toThrow(/Refusing an output directory inside \.git/);
    expect(existsSync(hooksDir)).toBe(false);
  });

  it("treats an empty or whitespace-only outputDirectory as unset instead of resolving to process.cwd()", () => {
    const root = makeTempDir();
    const project = join(root, "app");
    const unsafeCwd = join(root, "other", ".git");
    const stateRoot = join(root, "state");
    mkdirSync(join(project, "dist"), { recursive: true });
    mkdirSync(unsafeCwd, { recursive: true });
    const original = "export const x = 1;\n";
    writeFileSync(join(project, "dist", "app.js"), original, "utf8");
    writeFileSync(
      join(project, "package.json"),
      JSON.stringify({ name: "empty-output-fixture", main: "dist/app.js" }),
      "utf8",
    );

    const previousCwd = process.cwd();
    process.chdir(unsafeCwd);
    try {
      const mirror = hardenProject({
        directory: project,
        outputDirectory: "",
        applyStateRoot: stateRoot,
        intensity: "stealth",
        seed: "empty-output",
      });
      expect(mirror.outputDirectory).toBe(join(project, ".bla-hardened"));
      expect(mirror.hardenedCount).toBe(1);
      expect(existsSync(join(project, ".bla-hardened", "dist", "app.js"))).toBe(true);
      expect(readFileSync(join(project, "dist", "app.js"), "utf8")).toBe(original);
      expect(existsSync(join(unsafeCwd, "dist"))).toBe(false);

      const applied = hardenProject({
        directory: project,
        apply: true,
        outputDirectory: "   ",
        applyStateRoot: stateRoot,
        intensity: "stealth",
        seed: "empty-output",
      });
      expect(applied.apply?.status).toBe("applied");
      expect(existsSync(join(unsafeCwd, "dist"))).toBe(false);
      expect(existsSync(join(unsafeCwd, "bla-harden-summary.json"))).toBe(false);
      expect(readFileSync(join(project, "dist", "app.js"), "utf8")).not.toBe(original);
    } finally {
      process.chdir(previousCwd);
    }
  });
});
