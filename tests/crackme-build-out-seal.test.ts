import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * Empirical v3.10.10 regression (Orca #201 / LASIK audit):
 * `scripts/crackme/v9-build.mjs --fixture --out <dir>` wrote its build report
 * to `<dir>/SEAL.json`, overwriting the runtime `<dir>/seal.json` on
 * case-insensitive filesystems (macOS APFS / Windows) and breaking startup
 * with `integrity check failed: seal.json digest mismatch`.
 */
describe("crackme v9-build --out keeps runtime seal.json intact", () => {
  it(
    "writes BUILD_SEAL.json without clobbering runtime seal.json and unlocks cleanly",
    async () => {
      const root = mkdtempSync(join(tmpdir(), "bla-v9-build-out-"));
      const stateDir = mkdtempSync(join(tmpdir(), "bla-v9-build-state-"));
      const outDir = join(root, "bundle");
      try {
        const proc = spawnSync(
          process.execPath,
          ["scripts/crackme/v9-build.mjs", "--fixture", "--out", outDir],
          {
            encoding: "utf8",
            env: { ...process.env, BLA_STATE_DIR: stateDir },
            timeout: 170_000,
          },
        );
        expect(proc.stderr).toBe("");
        expect(proc.status).toBe(0);

        const buildSealPath = join(outDir, "BUILD_SEAL.json");
        expect(existsSync(buildSealPath)).toBe(true);
        const buildSeal = JSON.parse(readFileSync(buildSealPath, "utf8")) as {
          schema: string;
          mode: string;
          artifacts: Record<string, { sha256: string }>;
        };
        expect(buildSeal.schema).toBe("bla-crackme-v9-seal/v1");
        expect(buildSeal.mode).toBe("fixture");

        // On APFS/NTFS `SEAL.json` and `seal.json` are the same directory entry:
        // reading `seal.json` must still return the runtime seal, not the report.
        const runtimeSealRaw = readFileSync(join(outDir, "seal.json"), "utf8");
        const runtimeSeal = JSON.parse(runtimeSealRaw) as { schema: string; algorithm: string };
        expect(runtimeSeal.schema).toBe("bla-crackme-v9-runtime-seal/v1");
        expect(runtimeSeal.algorithm).toBe("sha256");

        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        // @ts-expect-error v9-lib.mjs ships no type declarations.
        const lib = await import("../scripts/crackme/v9-lib.mjs");
        expect(lib.sha256Hex(runtimeSealRaw)).toBe(buildSeal.artifacts["seal.json"]?.sha256);
        for (const rel of lib.COMMITTED_FILES) {
          expect(lib.sha256File(join(outDir, rel)), rel).toBe(buildSeal.artifacts[rel]?.sha256);
        }
        const runDir = lib.prepareRunnable(outDir);
        try {
          const unlocked = lib.runLicense(runDir, lib.FIXTURE_KEY);
          expect(unlocked.ok, unlocked.stdout).toBe(true);
          expect(lib.extractFlag(unlocked.stdout)).toBe(lib.FIXTURE_FLAG);
        } finally {
          rmSync(runDir, { recursive: true, force: true });
        }
      } finally {
        rmSync(root, { recursive: true, force: true });
        rmSync(stateDir, { recursive: true, force: true });
      }
    },
    180_000,
  );
});
