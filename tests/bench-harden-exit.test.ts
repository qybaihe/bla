import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

// `scripts/bench-harden.mjs` imports the built engine, so the contract can only
// be exercised after `npm run build` (the suite's `pretest`).
const script = join(process.cwd(), "scripts", "bench-harden.mjs");
const hasDist = existsSync(join(process.cwd(), "dist", "engine", "harden.js"));

describe.skipIf(!hasDist)("bench-harden exit contract", () => {
  it("exits non-zero when the run records an error", () => {
    // An unknown intensity makes every harden pass fail fast, so the script
    // records an error without paying for a full benchmark run.
    const run = spawnSync(process.execPath, [script, "--runs=3", "--intensity=bogus"], {
      cwd: process.cwd(),
      env: { ...process.env },
      encoding: "utf8",
      timeout: 180_000,
    });

    expect(run.error).toBeUndefined();
    expect(run.status).toBe(1);
  }, 200_000);
});