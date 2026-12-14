import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { assertSafeOutDir, physicalPath } from "../src/core/output-path.js";
import { loadBlaConfig } from "../src/core/config.js";

/**
 * `assertSafeOutDir` checked whole path segments lexically (`.git`,
 * `node_modules`, …) plus the final component only. An in-tree junction
 * `link -> /outside/.git` passes every lexical segment and receives mirror
 * writes. Config `input`/`output` containment was likewise lexical-only,
 * so a junction inside the project made an outside destination read as
 * inside. Admission must also hold on the physical path, and symlinked
 * ancestors on the output-specific components must be refused (the same
 * discipline assertSafeOutputPath already applies to files).
 */

const roots: string[] = [];
afterEach(() => roots.splice(0).forEach((r) => rmSync(r, { recursive: true, force: true })));

function tempRoot(): string {
  const root = mkdtempSync(join(tmpdir(), "bla-outlinks-"));
  roots.push(root);
  return root;
}

function tryJunction(target: string, link: string): boolean {
  try {
    symlinkSync(target, link, "junction");
    return true;
  } catch {
    return false;
  }
}

describe("output admission refuses symlinked ancestors", () => {
  it("assertSafeOutDir refuses a junction into a .git directory", () => {
    const root = tempRoot();
    const gitDir = join(root, "outside", ".git");
    mkdirSync(gitDir, { recursive: true });
    const link = join(root, "link");
    if (!tryJunction(gitDir, link)) return; // host cannot create links

    expect(() => assertSafeOutDir(link)).toThrow(/\.git|symlink|junction/i);
    expect(() => assertSafeOutDir(join(link, "mirror"))).toThrow(/\.git|symlink|junction/i);
  });

  it("config output escaping via junction is refused despite lexical containment", () => {
    const root = tempRoot();
    const outside = join(root, "outside");
    const project = join(root, "project");
    mkdirSync(outside, { recursive: true });
    mkdirSync(project, { recursive: true });
    if (!tryJunction(outside, join(project, "escape"))) return;

    writeFileSync(
      join(project, ".blarc"),
      JSON.stringify({ output: "./escape/pwned.txt" }),
      "utf8",
    );
    expect(() => loadBlaConfig(project)).toThrow(/inside|output/i);
  });

  it("physicalPath resolves through junctions (sanity for the containment check)", () => {
    const root = tempRoot();
    const real = join(root, "real");
    mkdirSync(real, { recursive: true });
    const link = join(root, "link");
    if (!tryJunction(real, link)) return;
    expect(physicalPath(join(link, "child"))).toBe(join(physicalPath(real), "child"));
  });
});
