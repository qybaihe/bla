import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { walkBounded } from "../src/core/walk.js";
import { expandSiblingGlobsWithStatus } from "../src/core/sibling-globs.js";
import { discoverAndLintSealSidecars } from "../src/engine/seal-commitment-lint.js";
import {
  discoverAndLintLaneIndependence,
  MAX_JS_FILES,
} from "../src/engine/lane-independence-lint.js";
import { scanPackagingGates } from "../src/engine/packaging-gates.js";

/**
 * A walk that stops at `maxFiles` returned a partial list that a caller could
 * not tell apart from a complete one. The new `onTruncated` callback names the
 * cutoff (the depth cutoff already reports through `onError`). It fires only
 * when an entry the walk would otherwise visit was actually left out.
 */

const scratch = mkdtempSync(join(tmpdir(), "bla-walk-trunc-"));
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

let counter = 0;
function dirWithFiles(prefix: string, count: number): string {
  counter += 1;
  const dir = join(scratch, `${prefix}-${counter}`);
  mkdirSync(dir, { recursive: true });
  for (let i = 0; i < count; i++) writeFileSync(join(dir, `f${i}.js`), "");
  return dir;
}

describe("walkBounded file-cap truncation callback", () => {
  it("does not report truncation when every file fits", () => {
    let truncated = 0;
    const files = walkBounded(dirWithFiles("fits", 3), {
      maxDepth: 2,
      maxFiles: 10,
      onTruncated: () => {
        truncated += 1;
      },
    });
    expect(files).toHaveLength(3);
    expect(truncated).toBe(0);
  });

  it("reports the file cap exactly once when it stops early", () => {
    let truncated = 0;
    const files = walkBounded(dirWithFiles("over", 10), {
      maxDepth: 2,
      maxFiles: 4,
      onTruncated: () => {
        truncated += 1;
      },
    });
    expect(files).toHaveLength(4);
    expect(truncated).toBe(1);
  });

  it("stays silent at the exact cap when only skipped or non-matching entries remain", () => {
    const dir = dirWithFiles("exact", 4);
    mkdirSync(join(dir, "node_modules", "pkg"), { recursive: true });
    writeFileSync(join(dir, "node_modules", "pkg", "extra.js"), "");
    mkdirSync(join(dir, ".hidden"), { recursive: true });
    writeFileSync(join(dir, "notes.txt"), "");

    let truncated = 0;
    const files = walkBounded(dir, {
      maxDepth: 4,
      maxFiles: 4,
      sortEntries: true,
      skipDirs: new Set(["node_modules"]),
      skipHiddenDirs: true,
      accept: (_full, name) => name.endsWith(".js"),
      onTruncated: () => {
        truncated += 1;
      },
    });
    expect(files).toHaveLength(4);
    expect(truncated).toBe(0);
  });

  it("flags the seal-sidecar gate when more seal files exist than its walk cap", () => {
    const dir = join(scratch, "seals");
    mkdirSync(dir, { recursive: true });
    for (let i = 0; i < 35; i++) {
      writeFileSync(
        join(dir, `pkg-${i}.seal.json`),
        JSON.stringify({ certificateSha256: "a".repeat(64) }),
        "utf8",
      );
    }

    const reports = discoverAndLintSealSidecars(dir);
    expect(reports.some((r) => r.findings.some((f) => f.id === "seal-walk-truncated"))).toBe(true);

    const gates = scanPackagingGates({ directory: dir });
    expect(gates.coverage.find((c) => c.gate === "seal-commitment")?.truncated).toBe(true);
  });

  it("does not flag a lane-independence walk that holds exactly MAX_JS_FILES files", () => {
    const dir = dirWithFiles("lanes-exact", MAX_JS_FILES);
    mkdirSync(join(dir, "node_modules"), { recursive: true });

    const reports = discoverAndLintLaneIndependence(dir);
    expect(reports.some((r) => r.findings.some((f) => f.id === "lane-walk-truncated"))).toBe(false);
  });

  it("reports sibling-glob truncation only when more matches remain", () => {
    const dir = dirWithFiles("globs", 3);
    expect(expandSiblingGlobsWithStatus(dir, ["*.js"])).toEqual({
      paths: [
        join(dir, "f0.js"),
        join(dir, "f1.js"),
        join(dir, "f2.js"),
      ],
      truncated: false,
    });
  });
});
