import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { withApplyTransaction } from "../src/engine/harden-apply.js";

const LOCK = "transaction.lock";
const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-apply-lock-atomic-"));
  tempDirs.push(dir);
  return dir;
}

describe("apply transaction lock atomic acquisition", () => {
  it("publishes the lock with its owner record already present", () => {
    const stateDir = scratch();
    withApplyTransaction(stateDir, () => {
      const owner = JSON.parse(
        readFileSync(join(stateDir, LOCK, "owner.json"), "utf8"),
      ) as { pid?: number };
      expect(owner.pid).toBe(process.pid);
      return true;
    });
    expect(existsSync(join(stateDir, LOCK))).toBe(false);
    expect(readdirSync(stateDir).filter((name) => name.includes(".tmp-"))).toEqual([]);
  });

  it("leaves no staging directory after contention with an existing lock", () => {
    const stateDir = scratch();
    const lock = join(stateDir, LOCK);
    mkdirSync(lock);
    expect(() => withApplyTransaction(stateDir, () => "never", { clearStaleLock: true })).toThrow(
      /no owner record/i,
    );
    expect(existsSync(lock)).toBe(true);
    expect(readdirSync(stateDir).filter((name) => name.includes(".tmp-"))).toEqual([]);
  });
});
