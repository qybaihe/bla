import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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
  const dir = mkdtempSync(join(tmpdir(), "bla-apply-lock-token-"));
  tempDirs.push(dir);
  return dir;
}

describe("apply transaction lock ownership token", () => {
  it("writes a unique ownership token into owner.json", () => {
    const stateDir = scratch();
    const tokens: string[] = [];
    for (let i = 0; i < 2; i += 1) {
      withApplyTransaction(stateDir, () => {
        const owner = JSON.parse(
          readFileSync(join(stateDir, LOCK, "owner.json"), "utf8"),
        ) as { pid?: number; token?: unknown };
        expect(owner.pid).toBe(process.pid);
        expect(typeof owner.token).toBe("string");
        expect((owner.token as string).length).toBeGreaterThanOrEqual(16);
        tokens.push(owner.token as string);
      });
    }
    expect(tokens[0]).not.toBe(tokens[1]);
  });

  it("does not delete a lock that was replaced during the transaction", () => {
    const stateDir = scratch();
    withApplyTransaction(stateDir, () => {
      const lock = join(stateDir, LOCK);
      rmSync(lock, { recursive: true, force: true });
      mkdirSync(lock);
      writeFileSync(
        join(lock, "owner.json"),
        JSON.stringify({
          pid: process.pid,
          startedAt: new Date().toISOString(),
          token: "replacement-owner-token",
        }),
        "utf8",
      );
    });
    const lock = join(stateDir, LOCK);
    expect(existsSync(lock)).toBe(true);
    const owner = JSON.parse(readFileSync(join(lock, "owner.json"), "utf8")) as { token?: string };
    expect(owner.token).toBe("replacement-owner-token");
  });
});
