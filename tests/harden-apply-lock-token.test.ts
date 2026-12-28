import { spawn, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { withApplyTransaction } from "../src/engine/harden-apply.js";

const renameHook: {
  beforeQuarantine?: (from: string, to: string) => void;
  beforePublish?: (from: string, to: string) => void;
} = {};

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    default: actual,
    renameSync: (from: Parameters<typeof actual.renameSync>[0], to: Parameters<typeof actual.renameSync>[1]) => {
      const fromStr = String(from);
      const toStr = String(to);
      if (renameHook.beforeQuarantine && basename(fromStr) === LOCK && basename(toStr).includes(".stale-")) {
        const hook = renameHook.beforeQuarantine;
        renameHook.beforeQuarantine = undefined;
        hook(fromStr, toStr);
      }
      if (renameHook.beforePublish && basename(fromStr).includes(".tmp-") && basename(toStr) === LOCK) {
        const hook = renameHook.beforePublish;
        renameHook.beforePublish = undefined;
        hook(fromStr, toStr);
      }
      return actual.renameSync(from, to);
    },
  };
});

const LOCK = "transaction.lock";
const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
// Resolve tsx's CLI entry instead of `node_modules/.bin/tsx` (a POSIX shim on
// Windows); running it through `process.execPath` works on every platform.
const TSX_CLI = join(ROOT, "node_modules", "tsx", "dist", "cli.mjs");
const HARDEN_APPLY_MODULE = join(ROOT, "src", "engine", "harden-apply.ts");
const tempDirs: string[] = [];
afterEach(() => {
  renameHook.beforeQuarantine = undefined;
  renameHook.beforePublish = undefined;
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-apply-lock-token-"));
  tempDirs.push(dir);
  return dir;
}

function writeOwner(lockPath: string, owner: { pid: number; token?: string }): void {
  mkdirSync(lockPath, { recursive: true });
  writeFileSync(
    join(lockPath, "owner.json"),
    JSON.stringify({ ...owner, startedAt: new Date().toISOString() }),
    "utf8",
  );
}

function readOwner(lockPath: string): { pid?: number; token?: string } {
  return JSON.parse(readFileSync(join(lockPath, "owner.json"), "utf8")) as {
    pid?: number;
    token?: string;
  };
}

function deadPid(): number {
  return spawnSync(process.execPath, ["-e", "0"]).pid!;
}

function leftoverStaging(stateDir: string): string[] {
  return readdirSync(stateDir).filter((name) => name.includes(".tmp-") || name.includes(".stale-"));
}

describe("apply transaction lock ownership token", () => {
  it("writes a unique ownership token into owner.json", () => {
    const stateDir = scratch();
    const tokens: string[] = [];
    for (let i = 0; i < 2; i += 1) {
      withApplyTransaction(stateDir, () => {
        const owner = readOwner(join(stateDir, LOCK));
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
      writeOwner(lock, { pid: process.pid, token: "replacement-owner-token" });
    });
    const lock = join(stateDir, LOCK);
    expect(existsSync(lock)).toBe(true);
    expect(readOwner(lock).token).toBe("replacement-owner-token");
  });

  it("still releases its own lock when owner.json is deleted mid-transaction", () => {
    const stateDir = scratch();
    const lock = join(stateDir, LOCK);
    withApplyTransaction(stateDir, () => {
      unlinkSync(join(lock, "owner.json"));
    });
    // Without the inode fallback the lock directory would stay behind with no
    // owner record, and --clear-stale-lock refuses unowned locks forever.
    expect(existsSync(lock)).toBe(false);
    expect(withApplyTransaction(stateDir, () => "next", { clearStaleLock: true })).toBe("next");
  });

  it("still releases its own lock when owner.json is corrupted mid-transaction", () => {
    const stateDir = scratch();
    const lock = join(stateDir, LOCK);
    withApplyTransaction(stateDir, () => {
      writeFileSync(join(lock, "owner.json"), "{not json", "utf8");
    });
    expect(existsSync(lock)).toBe(false);
  });

  it("puts a fresh live lock back when it slips in between the stale read and the quarantine rename", () => {
    const stateDir = scratch();
    const lock = join(stateDir, LOCK);
    writeOwner(lock, { pid: deadPid(), token: "dead-owner-token" });

    renameHook.beforeQuarantine = (from) => {
      // Another clearer finished and a live owner published before our rename.
      rmSync(from, { recursive: true, force: true });
      writeOwner(from, { pid: process.pid, token: "fresh-live-owner" });
    };

    expect(() => withApplyTransaction(stateDir, () => "never", { clearStaleLock: true })).toThrow(
      /lock changed while a stale lock was being cleared/i,
    );
    expect(renameHook.beforeQuarantine).toBeUndefined();
    expect(existsSync(lock)).toBe(true);
    expect(readOwner(lock).token).toBe("fresh-live-owner");
    expect(leftoverStaging(stateDir)).toEqual([]);
  });

  it("names the winning owner when a clearer loses the re-acquire race after quarantine", () => {
    const stateDir = scratch();
    const lock = join(stateDir, LOCK);
    writeOwner(lock, { pid: deadPid(), token: "dead-owner-token" });

    renameHook.beforePublish = (_from, to) => {
      // A competitor published its lock after we removed the quarantined one.
      writeOwner(to, { pid: process.pid, token: "competitor-owner-token" });
    };

    expect(() => withApplyTransaction(stateDir, () => "never", { clearStaleLock: true })).toThrow(
      new RegExp(`Another apply or restore owns .*${LOCK}\\. It is owned by live process ${process.pid}\\.`),
    );
    expect(renameHook.beforePublish).toBeUndefined();
    expect(readOwner(lock).token).toBe("competitor-owner-token");
    expect(leftoverStaging(stateDir)).toEqual([]);
  });

  it("lets exactly one of several concurrent --clear-stale-lock clearers win without losing its lock", async () => {
    const stateDir = scratch();
    writeOwner(join(stateDir, LOCK), { pid: deadPid(), token: "dead-owner-token" });
    const workerDir = scratch();
    const worker = join(workerDir, "clearer.mts");
    const logPath = join(stateDir, "critical.log");
    const workers = 4;
    const moduleUrl = pathToFileURL(HARDEN_APPLY_MODULE).href;
    writeFileSync(
      worker,
      [
        `import { appendFileSync, readFileSync } from "node:fs";`,
        `import { join } from "node:path";`,
        // Import via a file:// URL: on Windows a bare `D:\...` specifier fails
        // with ERR_UNSUPPORTED_ESM_URL_SCHEME in the ESM loader.
        `import { withApplyTransaction } from ${JSON.stringify(moduleUrl)};`,
        `const [stateDir, id, logPath] = process.argv.slice(2);`,
        `const ownerPath = join(stateDir, ${JSON.stringify(LOCK)}, "owner.json");`,
        // Start barrier: finish module loading first, then wait for the parent
        // to release every worker at once so slow CI process spawns cannot let
        // the winner release its lock before later workers even start.
        `process.stdout.write("READY " + id + "\\n");`,
        `process.stdin.once("data", () => {`,
        `  try {`,
        `    withApplyTransaction(stateDir, () => {`,
        `      const mine = JSON.parse(readFileSync(ownerPath, "utf8")).token;`,
        `      appendFileSync(logPath, "ENTER " + id + "\\n");`,
        `      const until = Date.now() + 250;`,
        `      while (Date.now() < until) {}`,
        `      const still = JSON.parse(readFileSync(ownerPath, "utf8")).token;`,
        `      appendFileSync(logPath, "EXIT " + id + " " + (still === mine ? "mine" : "lost") + "\\n");`,
        `    }, { clearStaleLock: true });`,
        `    console.log("OK " + id);`,
        `  } catch (error) {`,
        `    console.log("ERR " + id + " " + (error instanceof Error ? error.message : String(error)));`,
        `  }`,
        `});`,
      ].join("\n"),
      "utf8",
    );

    const children = Array.from({ length: workers }, (_, i) => {
      const child = spawn(process.execPath, [TSX_CLI, worker, stateDir, String(i), logPath], {
        stdio: ["pipe", "pipe", "pipe"],
      });
      let out = "";
      let markReady!: () => void;
      let failReady!: (error: Error) => void;
      const ready = new Promise<void>((resolveReady, rejectReady) => {
        markReady = resolveReady;
        failReady = rejectReady;
      });
      const done = new Promise<string>((resolveOut, rejectOut) => {
        child.stdout.on("data", (chunk) => {
          out += String(chunk);
          if (out.includes(`READY ${i}\n`)) markReady();
        });
        child.stderr.on("data", (chunk) => {
          out += String(chunk);
        });
        child.once("error", (error) => {
          failReady(error);
          rejectOut(error);
        });
        child.once("close", () => {
          failReady(new Error(`worker ${i} exited before ready:\n${out.trim()}`));
          resolveOut(
            out
              .split(/\r?\n/)
              .filter((line) => !line.startsWith("READY "))
              .join("\n")
              .trim(),
          );
        });
      });
      return { child, ready, done };
    });

    try {
      await Promise.all(children.map((entry) => entry.ready));
    } catch (error) {
      for (const { child } of children) child.kill();
      throw error;
    }
    // `end` (not `write`) closes each child's stdin so the open pipe cannot
    // keep the worker's event loop alive after the transaction finishes.
    for (const { child } of children) child.stdin.end("go\n");
    const outputs = await Promise.all(children.map((entry) => entry.done));

    const winners = outputs.filter((line) => line.startsWith("OK "));
    const losers = outputs.filter((line) => line.startsWith("ERR "));
    expect(winners, outputs.join("\n")).toHaveLength(1);
    expect(losers).toHaveLength(workers - 1);
    for (const loser of losers) expect(loser).toMatch(/Another apply or restore owns/);

    const events = readFileSync(logPath, "utf8").trim().split("\n");
    expect(events).toEqual([`ENTER ${winners[0]!.slice(3)}`, `EXIT ${winners[0]!.slice(3)} mine`]);
    expect(existsSync(join(stateDir, LOCK))).toBe(false);
    expect(leftoverStaging(stateDir)).toEqual([]);
  }, 60000);
});
