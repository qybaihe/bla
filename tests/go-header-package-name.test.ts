import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { emitCompileTimeNativeHeader } from "../src/shields/formats/headers.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function hasGo(): boolean {
  return spawnSync("go", ["version"], { encoding: "utf8" }).status === 0;
}

describe("Go compile-time header package selection", () => {
  it("defaults to package main and accepts a caller package name", () => {
    const defaultHeader = emitCompileTimeNativeHeader("go", { seed: "pkg-default" });
    expect(defaultHeader.content).toContain("\npackage main\n");

    const libraryHeader = emitCompileTimeNativeHeader("go", {
      seed: "pkg-default",
      packageName: "foo",
    });
    expect(libraryHeader.content).toContain("\npackage foo\n");
    expect(libraryHeader.content).not.toContain("package main");
  });

  it("rejects an invalid Go package name", () => {
    expect(() =>
      emitCompileTimeNativeHeader("go", { packageName: "foo; func main() {}" }),
    ).toThrow(/invalid Go package name/i);
  });

  it("rejects Go keywords as package names while accepting predeclared init", () => {
    const keywords = [
      "break", "case", "chan", "const", "continue", "default", "defer", "else",
      "fallthrough", "for", "func", "go", "goto", "if", "import", "interface",
      "map", "package", "range", "return", "select", "struct", "switch", "type", "var",
    ];
    for (const keyword of keywords) {
      expect(() => emitCompileTimeNativeHeader("go", { packageName: keyword }), keyword).toThrow(
        /invalid Go package name/i,
      );
    }
    expect(emitCompileTimeNativeHeader("go", { packageName: "init" }).content).toContain(
      "\npackage init\n",
    );
  });

  it.skipIf(!hasGo())("builds and vets as a non-main library package", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-go-header-pkg-"));
    dirs.push(dir);
    const header = emitCompileTimeNativeHeader("go", {
      seed: "pkg-build",
      packageName: "foo",
    });
    writeFileSync(join(dir, header.filename), header.content);
    writeFileSync(join(dir, "go.mod"), "module hdrpkg\n\ngo 1.21\n");
    writeFileSync(join(dir, "use.go"), "package foo\n");
    const vet = spawnSync("go", ["vet", "./..."], { cwd: dir, encoding: "utf8", timeout: 60_000 });
    expect(vet.status, vet.stderr).toBe(0);
    const build = spawnSync("go", ["build", "./..."], {
      cwd: dir,
      encoding: "utf8",
      timeout: 60_000,
    });
    expect(build.status, build.stderr).toBe(0);
  }, 130_000);
});
