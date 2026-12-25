import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
const dirs: string[] = [];
function scratchDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-runner-scratch-"));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/**
 * The v8/v9 runners unzip the hardened artifacts into a temp dir and call
 * `process.exit()` inside the `try`. `process.exit` skips the `finally`, so the
 * cleanup never ran and every invocation left the temp dir (hardened artifacts
 * included) behind.
 */
describe.each([
  ["v8", "bla-crackme-v8-run-"],
  ["v9", "bla-crackme-v9-run-"],
])("challenge/%s runner temp cleanup", (version, prefix) => {
  it("removes its temp directory even when the child exits non-zero", () => {
    const scratch = scratchDir();
    const result = spawnSync(process.execPath, [join(repoRoot, "challenge", version, "run.mjs"), "definitely-not-a-valid-key"], {
      cwd: repoRoot,
      env: { ...process.env, TMPDIR: scratch, TMP: scratch, TEMP: scratch },
      encoding: "utf8",
      timeout: 60_000,
    });
    expect(result.error).toBeUndefined();
    expect(result.status).not.toBe(0);
    const leftovers = readdirSync(scratch).filter((name) => name.startsWith(prefix));
    expect(leftovers).toEqual([]);
  }, 90_000);
});
