import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverAndLintReleaseHygiene } from "../src/engine/release-hygiene-lint.js";

/**
 * Release hygiene is the gate that refuses to ship a build tree containing a
 * `.env`, an SSH key, a `.pem` or unstripped debug symbols. It walks the tree
 * with a depth and file-count budget and, before this change, passed no
 * `onError`, so every cutoff and every unreadable directory was discarded: a
 * leaked file below the budget produced an empty finding list, which the harden
 * gate cannot distinguish from a clean tree.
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

function put(dir: string, rel: string, text: string): void {
  const full = join(dir, rel);
  mkdirSync(join(full, ".."), { recursive: true });
  writeFileSync(full, text);
}

describe("release-hygiene discovery reports a walk it could not finish", () => {
  it("says so when a leaked file sits below the walk budget", () => {
    const root = tempDir("bla-hygiene-deep-");
    // Nine directory levels: the walk stops at eight, so this file is never linted.
    put(root, "a/b/c/d/e/f/g/h/i/.env", "API_TOKEN=super-secret-value\n");

    const reports = discoverAndLintReleaseHygiene(root);

    const truncated = reports.flatMap((r) => r.findings).find((f) => f.kind === "release-hygiene-scan-truncated");
    expect(truncated).toBeDefined();
    expect(truncated?.summary).toMatch(/depth|limit|stop/i);
  });

  it("still reports a leak it can see, without a truncation entry", () => {
    const root = tempDir("bla-hygiene-shallow-");
    put(root, "dist/.env", "API_TOKEN=super-secret-value\n");

    const reports = discoverAndLintReleaseHygiene(root);

    const kinds = reports.flatMap((r) => r.findings).map((f) => f.kind);
    expect(kinds).toContain("leaked-dotenv-secrets");
    expect(kinds).not.toContain("release-hygiene-scan-truncated");
  });
});
