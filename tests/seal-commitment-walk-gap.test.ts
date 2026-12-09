import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  discoverAndLintSealSidecars,
} from "../src/engine/seal-commitment-lint.js";
import { scanPackagingGates } from "../src/engine/packaging-gates.js";

/**
 * The seal-commitment gate refuses (or warns about) a plaintext / reversible
 * seal sidecar, so "no seal findings" must mean the tree was walked. Before this
 * change `walkSealCandidates` passed no `onError`, and `walkBounded` treats a
 * directory it cannot descend — a depth cutoff, a readdir failure — as absent:
 * the gate reported a clean tree for a subtree it never linted. Every sibling
 * gate in `scanPackagingGates` already reports its cutoffs; the seal gate was
 * the last silent one.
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

const PLAINTEXT_SEAL = JSON.stringify({ seed: "materializationSeed-abc123" });

describe("seal-commitment discovery reports a walk it could not finish", () => {
  it("names the cut-off when a seal sidecar sits below the walk budget", () => {
    const root = tempDir("bla-seal-gap-deep-");
    // Eight directory levels: the seal walk stops at six, so this sidecar is
    // never linted and its plaintext seed would otherwise go unreported.
    put(root, "a/b/c/d/e/f/g/h/seal.json", PLAINTEXT_SEAL);

    const reports = discoverAndLintSealSidecars(root);
    const gap = reports.flatMap((r) => r.findings).find((f) => f.id === "seal-walk-truncated");

    expect(gap).toBeDefined();
    expect(gap?.severity).toBe("warning");
    expect(gap?.summary).toMatch(/could not|cut|incomplete/i);
  });

  it("still lints a sidecar it can see, with no cut-off entry", () => {
    const root = tempDir("bla-seal-gap-shallow-");
    put(root, "dist/seal.json", PLAINTEXT_SEAL);

    const reports = discoverAndLintSealSidecars(root);
    const ids = reports.flatMap((r) => r.findings).map((f) => f.id);

    expect(ids).toContain("plaintext-seal-sidecar");
    expect(ids).not.toContain("seal-walk-truncated");
  });

  it("surfaces the gap through the aggregate packaging-gate report", () => {
    const root = tempDir("bla-seal-gap-gate-");
    put(root, "a/b/c/d/e/f/g/h/seal.json", PLAINTEXT_SEAL);

    const report = scanPackagingGates({ directory: root, intensity: "bankrupt" });
    const gate = report.findings.find((f) => f.gate === "seal-commitment");

    expect(gate).toBeDefined();
    expect(gate?.oneLineAdvice).toMatch(/incomplete|could not|cut/i);
    expect(gate?.shouldRefuseBankrupt).toBe(false);
  });
});