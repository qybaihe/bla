import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { inspectProductionDebugPosture } from "../src/core/debug-posture.js";

/**
 * Two posture honesty gaps:
 * 1. `readDebugConfig` opened without O_NOFOLLOW or a pre-open lstat, so a
 *    symlinked package.json inside the audited tree based the verdict (and
 *    the echoed start-script text) on out-of-tree bytes — unlike every other
 *    core reader (bounded-read, config).
 * 2. The script regex required a boundary char before `--inspect`, so the
 *    dominant production form `NODE_OPTIONS=--inspect` (preceded by `=`)
 *    never matched, and `ELECTRON_RUN_AS_NODE =1` (spaced) was missed in
 *    scripts while the env-file regex allowed the spaces. Both reported
 *    "not-observed" (clean) with the inspector exposed.
 */

const roots: string[] = [];
afterEach(() => roots.splice(0).forEach((r) => rmSync(r, { recursive: true, force: true })));

function tempRoot(): string {
  const root = mkdtempSync(join(tmpdir(), "bla-debug-forms-"));
  roots.push(root);
  return root;
}

function nodeCheck(root: string) {
  const report = inspectProductionDebugPosture({ targetDir: root });
  return report.checks.find((c) => c.id === "node-cli-inspector-exposure")!;
}

describe("debug-posture script flag forms", () => {
  it("detects NODE_OPTIONS=--inspect assignment form in package scripts", () => {
    const root = tempRoot();
    writeFileSync(
      join(root, "package.json"),
      JSON.stringify({ scripts: { start: "cross-env NODE_OPTIONS=--inspect node server.js" } }),
    );
    expect(nodeCheck(root).status).toBe("exposed");
  });

  it("detects spaced ELECTRON_RUN_AS_NODE =1 in package scripts", () => {
    const root = tempRoot();
    writeFileSync(
      join(root, "package.json"),
      JSON.stringify({ scripts: { start: "ELECTRON_RUN_AS_NODE =1 electron ." } }),
    );
    expect(nodeCheck(root).status).toBe("exposed");
  });

  it("still detects the plain --inspect form and stays clean without flags", () => {
    const exposedRoot = tempRoot();
    writeFileSync(
      join(exposedRoot, "package.json"),
      JSON.stringify({ scripts: { start: "node --inspect server.js" } }),
    );
    expect(nodeCheck(exposedRoot).status).toBe("exposed");

    const cleanRoot = tempRoot();
    writeFileSync(
      join(cleanRoot, "package.json"),
      JSON.stringify({ scripts: { start: "node server.js" } }),
    );
    expect(nodeCheck(cleanRoot).status).toBe("not-observed");
  });
});

describe("debug-posture config reads do not follow symlinks", () => {
  it("refuses a symlinked package.json (verdict unknown, target bytes never parsed)", () => {
    const root = tempRoot();
    const outsideDir = join(root, "outside");
    const outside = join(outsideDir, "package.json");
    // Junctions need no privilege on Windows (file symlinks often EPERM);
    // skip honestly when the host refuses link creation entirely.
    try {
      const { mkdirSync } = require("node:fs") as typeof import("node:fs");
      mkdirSync(outsideDir, { recursive: true });
      writeFileSync(
        outside,
        JSON.stringify({ scripts: { start: "node --inspect server.js" } }),
      );
      symlinkSync(outsideDir, join(root, "linkdir"), "junction");
    } catch {
      return;
    }

    const check = inspectProductionDebugPosture({
      targetDir: root,
      packageJsonPath: join(root, "linkdir", "package.json"),
    }).checks.find((c) => c.id === "node-cli-inspector-exposure")!;
    expect(check.status).toBe("unknown");
    expect(check.observedConfig).not.toContain("--inspect server.js");
  });
});
