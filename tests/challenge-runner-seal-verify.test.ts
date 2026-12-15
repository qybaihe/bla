import { describe, expect, it } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// SF-11: challenge runners execute sealed artifacts. Each runner must verify
// the staged bytes against SEAL.json (sha256 + byte length) before spawning.
const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");

describe("challenge runner seal verification", () => {
  it.each(["v7", "v8", "v9"])("runner %s verifies artifacts before spawn", (v) => {
    const runner = join(repoRoot, "challenge", v, "run.mjs");
    expect(existsSync(runner)).toBe(true);
    const source = readFileSync(runner, "utf8");
    expect(source).toMatch(/verifySealedArtifacts|assertSealedArtifacts|verifyRunnerSeal/);
    expect(source).toMatch(/SEAL\.json/);
  });

  it("runner v6 verifies through prepareRunnable", () => {
    const runner = readFileSync(join(repoRoot, "challenge", "v6", "run.mjs"), "utf8");
    expect(runner).toContain("prepareRunnable");
    const lib = readFileSync(join(repoRoot, "scripts", "crackme", "lib.mjs"), "utf8");
    expect(lib).toMatch(/verifyRunnerSeal/);
  });

  it("shared helper verifies sha256 and byte length", () => {
    const helper = join(repoRoot, "scripts", "crackme", "seal-verify.mjs");
    expect(existsSync(helper)).toBe(true);
    const source = readFileSync(helper, "utf8");
    expect(source).toMatch(/createHash\(["']sha256["']\)/);
    expect(source).toMatch(/bytes/);
  });
});
