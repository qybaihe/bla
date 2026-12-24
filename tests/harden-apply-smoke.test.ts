import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { parseCliArgs, runCli } from "../src/cli.js";
import {
  DEFAULT_SMOKE_TIMEOUT_MS,
  formatHardenProjectReport,
  hardenProject,
  hardenProjectAsync,
  parseSmokeCommand,
} from "../src/engine/harden.js";
import {
  listAppliedFiles,
  loadApplyState,
  resolveApplyStateDirectory,
} from "../src/engine/harden-apply.js";
import { verifyTarget } from "../src/engine/verifier.js";
import { handleMcpRequest } from "../src/mcp/server.js";

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  vi.restoreAllMocks();
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const MAIN = `const { check } = require("./license.cjs");
const cfg = require("./config.json");
console.log(cfg.name, check("password"), check("nope"));
`;
const LICENSE = `const crypto = require("node:crypto");
const EXPECTED = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8";
function check(key) { return crypto.createHash("sha256").update(String(key)).digest("hex") === EXPECTED; }
module.exports = { check };
`;

/** A built project: two JS artifacts plus a JSON file BLA does not touch. */
function makeBuiltProject(): string {
  const dir = tempDir("bla-smoke-proj-");
  mkdirSync(join(dir, "dist"), { recursive: true });
  mkdirSync(join(dir, "src"), { recursive: true });
  writeFileSync(join(dir, "dist", "main.cjs"), MAIN, "utf8");
  writeFileSync(join(dir, "dist", "license.cjs"), LICENSE, "utf8");
  writeFileSync(join(dir, "dist", "config.json"), JSON.stringify({ name: "demo" }), "utf8");
  writeFileSync(join(dir, "src", "main.ts"), "export const source = true;\n", "utf8");
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify({ name: "smoke-fixture", version: "1.0.0", main: "dist/main.cjs" }),
    "utf8",
  );
  return dir;
}

function sha256(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function listFilesRecursive(root: string): string[] {
  const out: string[] = [];
  const walk = (dir: string, rel: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const next = rel === "" ? entry.name : `${rel}/${entry.name}`;
      if (entry.isDirectory()) walk(join(dir, entry.name), next);
      else out.push(next);
    }
  };
  walk(root, "");
  return out.sort();
}

function snapshotHashes(root: string): Record<string, string> {
  const snap: Record<string, string> = {};
  for (const rel of listFilesRecursive(root)) {
    snap[rel] = sha256(join(root, rel));
  }
  return snap;
}

/** Quote one argv token for `parseSmokeCommand` on every platform. */
function quoteArg(value: string): string {
  return `"${value.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
}

function nodeCmd(script: string, ...args: string[]): string {
  return [quoteArg(process.execPath), "-e", quoteArg(script), ...args.map(quoteArg)].join(" ");
}

function pidIsGone(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return false;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "ESRCH";
  }
}

async function waitForPidsGone(pids: readonly number[], timeoutMs = 3000): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pids.every(pidIsGone)) return true;
    await new Promise((r) => setTimeout(r, 50));
  }
  return pids.every(pidIsGone);
}

describe("parseSmokeCommand (argv tokenizer, no shell)", () => {
  it("splits words, honours quotes and escapes, and keeps empty quoted args", () => {
    expect(parseSmokeCommand("node scripts/smoke.mjs --flag")).toEqual([
      "node",
      "scripts/smoke.mjs",
      "--flag",
    ]);
    expect(parseSmokeCommand(`"my node" 'a b' c\\ d "e\\"f" "" '' pre"mid"post`)).toEqual([
      "my node",
      "a b",
      "c d",
      'e"f',
      "",
      "",
      "premidpost",
    ]);
  });

  it("passes shell metacharacters through literally without expansion", () => {
    expect(
      parseSmokeCommand("node -e 0 ; touch pwned && echo $HOME $(id) `id` | cat > out *.js"),
    ).toEqual([
      "node",
      "-e",
      "0",
      ";",
      "touch",
      "pwned",
      "&&",
      "echo",
      "$HOME",
      "$(id)",
      "`id`",
      "|",
      "cat",
      ">",
      "out",
      "*.js",
    ]);
  });

  it("rejects empty, NUL-bearing, unbalanced-quote, and trailing-backslash commands", () => {
    expect(() => parseSmokeCommand("")).toThrow(/non-empty/);
    expect(() => parseSmokeCommand("   \t\n ")).toThrow(/non-empty/);
    expect(() => parseSmokeCommand("node\0evil")).toThrow(/NUL/);
    expect(() => parseSmokeCommand("node 'unterminated")).toThrow(/Unterminated single quote/);
    expect(() => parseSmokeCommand('node "unterminated')).toThrow(/Unterminated double quote/);
    expect(() => parseSmokeCommand('node "trailing\\')).toThrow(/Unterminated escape/);
    expect(() => parseSmokeCommand("node trailing\\")).toThrow(/Trailing backslash/);
    expect(() => parseSmokeCommand('"" arg')).toThrow(/executable/);
  });
});

describe("harden --apply --smoke-cmd (post-apply rollback gate)", () => {
  it("keeps promoted files on exit 0, leaves no temp files, and never claims functionalIntegrityVerified", async () => {
    const dir = makeBuiltProject();
    const stateRoot = tempDir("bla-smoke-state-");
    const beforeFiles = listFilesRecursive(dir);
    const originalMainSha = sha256(join(dir, "dist", "main.cjs"));
    const originalLicenseSha = sha256(join(dir, "dist", "license.cjs"));

    const report = await hardenProjectAsync({
      directory: dir,
      apply: true,
      applyStateRoot: stateRoot,
      intensity: "balanced",
      seed: "smoke-pass-seed",
      smokeCmd: nodeCmd(
        `const out = require("node:child_process").execFileSync(process.execPath, ["dist/main.cjs"], { encoding: "utf8" }).trim();
         if (out !== "demo true false") { console.error("unexpected:", out); process.exit(1); }`,
      ),
    });

    expect(report.overallSuccess).toBe(true);
    expect(report.apply?.status).toBe("applied");
    expect(report.smoke).toMatchObject({
      ran: true,
      exitCode: 0,
      timedOut: false,
      rolledBack: false,
      timeoutMs: DEFAULT_SMOKE_TIMEOUT_MS,
    });
    expect(report.smoke?.rollbackVerified).toBeUndefined();
    expect(report.smoke?.rollback).toBeUndefined();

    // Promoted files hold hardened bytes, and the project tree has no leaked temp files.
    expect(sha256(join(dir, "dist", "main.cjs"))).not.toBe(originalMainSha);
    expect(sha256(join(dir, "dist", "license.cjs"))).not.toBe(originalLicenseSha);
    expect(listFilesRecursive(dir)).toEqual(beforeFiles);
    expect(execFileSync(process.execPath, [join(dir, "dist", "main.cjs")], { encoding: "utf8" }).trim()).toBe(
      "demo true false",
    );

    // Honesty: a smoke pass is a user-chosen probe, never a proof of equivalence.
    expect(report.nextSteps?.join("\n")).toMatch(/user-chosen probe, not a proof of equivalence/);
    const verification = verifyTarget(join(dir, "dist", "main.cjs"));
    expect(verification.functionalIntegrityVerified).toBe(false);

    const rendered = formatHardenProjectReport(report);
    expect(rendered).toContain("Smoke: PASSED (exit 0");
    expect(rendered).toContain("user-chosen probe, not a proof of equivalence");
  }, 60000);

  it("omits the smoke field entirely when smokeCmd is not passed", () => {
    const dir = makeBuiltProject();
    const stateRoot = tempDir("bla-smoke-state-");
    const report = hardenProject({
      directory: dir,
      apply: true,
      applyStateRoot: stateRoot,
      intensity: "balanced",
      seed: "smoke-omitted-seed",
    });
    expect(report.overallSuccess).toBe(true);
    expect(report.apply?.status).toBe("applied");
    expect("smoke" in report).toBe(false);
    expect(report.smoke).toBeUndefined();
    expect(formatHardenProjectReport(report)).not.toContain("Smoke:");
  }, 60000);

  it("restores byte-identical originals (SHA-256) and removes apply-created files on non-zero exit", async () => {
    const dir = makeBuiltProject();
    const stateRoot = tempDir("bla-smoke-state-");
    const stateDirectory = resolveApplyStateDirectory(dir, stateRoot);
    const beforeFiles = listFilesRecursive(dir);
    const beforeHashes = snapshotHashes(dir);

    const report = await hardenProjectAsync({
      directory: dir,
      apply: true,
      applyStateRoot: stateRoot,
      intensity: "balanced",
      seed: "smoke-fail-seed",
      emitManifest: true,
      smokeCmd: nodeCmd(`console.error("smoke boom"); process.exit(7);`),
    });

    expect(report.overallSuccess).toBe(false);
    expect(report.apply?.status).toBe("applied");
    expect(report.smoke).toMatchObject({
      ran: true,
      exitCode: 7,
      timedOut: false,
      rolledBack: true,
      rollbackVerified: true,
    });
    expect(report.smoke?.rollback?.status).toBe("restored");
    expect([...(report.smoke?.rollback?.restored ?? [])].sort()).toEqual([
      "dist/license.cjs",
      "dist/main.cjs",
    ]);
    expect([...(report.smoke?.rollback?.removed ?? [])].sort()).toEqual([
      "dist/license.cjs.bla-manifest.json",
      "dist/main.cjs.bla-manifest.json",
    ]);
    expect(report.smoke?.outputTail).toContain("smoke boom");

    // Byte-identical tree: every original SHA-256 matches, and no half-hardened or temp files remain.
    expect(listFilesRecursive(dir)).toEqual(beforeFiles);
    expect(snapshotHashes(dir)).toEqual(beforeHashes);
    expect(listAppliedFiles(dir, stateDirectory)).toEqual([]);
    expect(loadApplyState(stateDirectory)).toBeUndefined();

    expect(report.nextSteps?.[0]).toMatch(/exited with code 7/);
    expect(report.nextSteps?.[0]).toMatch(/rolled back automatically/);
    expect(report.nextSteps?.join("\n")).toMatch(/exclude/);
    expect(report.nextSteps?.join("\n")).toMatch(/intensity/);

    const rendered = formatHardenProjectReport(report);
    expect(rendered).toContain("Applied then rolled back:");
    expect(rendered).toContain("Smoke: FAILED (exit 7)");
    expect(rendered).toContain("Rollback: VERIFIED");
  }, 60000);

  it("re-apply with a failing smoke command restores the original files, not the previous hardened ones", async () => {
    const dir = makeBuiltProject();
    const stateRoot = tempDir("bla-smoke-state-");
    const stateDirectory = resolveApplyStateDirectory(dir, stateRoot);
    const beforeHashes = snapshotHashes(dir);

    const first = hardenProject({
      directory: dir,
      apply: true,
      applyStateRoot: stateRoot,
      intensity: "balanced",
      seed: "smoke-reapply-seed",
    });
    expect(first.overallSuccess).toBe(true);
    expect(sha256(join(dir, "dist", "main.cjs"))).not.toBe(beforeHashes["dist/main.cjs"]);

    const second = await hardenProjectAsync({
      directory: dir,
      apply: true,
      applyStateRoot: stateRoot,
      intensity: "balanced",
      seed: "smoke-reapply-seed",
      smokeCmd: nodeCmd(`process.exit(1);`),
    });
    expect(second.overallSuccess).toBe(false);
    expect(second.smoke?.rolledBack).toBe(true);
    expect(second.smoke?.rollbackVerified).toBe(true);
    expect(snapshotHashes(dir)).toEqual(beforeHashes);
    expect(loadApplyState(stateDirectory)).toBeUndefined();
    expect(readdirSync(stateDirectory).some((name) => name.startsWith("suspended-"))).toBe(false);
  }, 60000);

  it("kills the child process tree on timeout and rolls back the promoted files", async () => {
    const dir = makeBuiltProject();
    const stateRoot = tempDir("bla-smoke-state-");
    const probeDir = tempDir("bla-smoke-pids-");
    const pidFile = join(probeDir, "pids.json");
    const beforeFiles = listFilesRecursive(dir);
    const beforeHashes = snapshotHashes(dir);

    const sleeperScript = `
      const { spawn } = require("node:child_process");
      const fs = require("node:fs");
      const grand = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)"], { stdio: "ignore" });
      fs.writeFileSync(process.argv[1], JSON.stringify({ child: process.pid, grandchild: grand.pid }));
      setInterval(() => {}, 1000);
    `;

    const report = await hardenProjectAsync({
      directory: dir,
      apply: true,
      applyStateRoot: stateRoot,
      intensity: "balanced",
      seed: "smoke-timeout-seed",
      smokeCmd: nodeCmd(sleeperScript, pidFile),
      smokeTimeoutMs: 1500,
    });

    expect(report.overallSuccess).toBe(false);
    expect(report.smoke).toMatchObject({
      ran: true,
      timedOut: true,
      rolledBack: true,
      rollbackVerified: true,
      timeoutMs: 1500,
    });
    expect(listFilesRecursive(dir)).toEqual(beforeFiles);
    expect(snapshotHashes(dir)).toEqual(beforeHashes);
    expect(report.nextSteps?.[0]).toMatch(/timed out after 1500 ms/);

    expect(existsSync(pidFile)).toBe(true);
    const pids = JSON.parse(readFileSync(pidFile, "utf8")) as { child: number; grandchild: number };
    expect(pids.child).toBeGreaterThan(0);
    expect(pids.grandchild).toBeGreaterThan(0);
    expect(await waitForPidsGone([pids.child, pids.grandchild])).toBe(true);
  }, 60000);

  it("spawns with shell: false so shell metacharacters in arguments are never interpreted", async () => {
    const dir = makeBuiltProject();
    const stateRoot = tempDir("bla-smoke-state-");
    const payload = "ok; touch PWNED_SEMI && touch PWNED_AND | touch PWNED_PIPE > PWNED_REDIR $(touch PWNED_SUB) `touch PWNED_TICK`";

    const report = await hardenProjectAsync({
      directory: dir,
      apply: true,
      applyStateRoot: stateRoot,
      intensity: "balanced",
      seed: "smoke-noshell-seed",
      smokeCmd: nodeCmd(
        `if (process.argv[1] !== ${JSON.stringify(payload)}) { console.error("argv mismatch:", process.argv[1]); process.exit(9); }`,
        payload,
      ),
    });

    expect(report.overallSuccess).toBe(true);
    expect(report.smoke?.exitCode).toBe(0);
    expect(report.smoke?.rolledBack).toBe(false);
    for (const leaked of [
      "PWNED_SEMI",
      "PWNED_AND",
      "PWNED_PIPE",
      "PWNED_REDIR",
      "PWNED_SUB",
      "PWNED_TICK",
    ]) {
      expect(existsSync(join(dir, leaked))).toBe(false);
    }
  }, 60000);

  it("reports rollbackVerified: false honestly when the smoke command itself mutates a promoted file", async () => {
    const dir = makeBuiltProject();
    const stateRoot = tempDir("bla-smoke-state-");
    const mutated = "/* mutated by smoke */\n";

    const report = await hardenProjectAsync({
      directory: dir,
      apply: true,
      applyStateRoot: stateRoot,
      intensity: "balanced",
      seed: "smoke-partial-rollback-seed",
      smokeCmd: nodeCmd(
        `require("node:fs").writeFileSync("dist/main.cjs", ${JSON.stringify(mutated)}); process.exit(2);`,
      ),
    });

    expect(report.overallSuccess).toBe(false);
    expect(report.smoke?.rolledBack).toBe(true);
    expect(report.smoke?.rollbackVerified).toBe(false);
    expect(report.smoke?.rollback?.restored).toEqual(["dist/license.cjs"]);
    expect(report.smoke?.rollback?.skippedModified).toEqual(["dist/main.cjs"]);
    expect(report.smoke?.rollback?.backupsKept).toBe(true);
    expect(readFileSync(join(dir, "dist", "license.cjs"), "utf8")).toBe(LICENSE);
    expect(readFileSync(join(dir, "dist", "main.cjs"), "utf8")).toBe(mutated);
    expect(report.nextSteps?.[0]).toMatch(/did NOT fully verify/);
    expect(formatHardenProjectReport(report)).toContain("Rollback: NOT VERIFIED");
  }, 60000);

  it("cancels an in-flight smoke command via AbortSignal, kills the child, and rolls back", async () => {
    const dir = makeBuiltProject();
    const stateRoot = tempDir("bla-smoke-state-");
    const beforeHashes = snapshotHashes(dir);
    const ctl = new AbortController();
    const timer = setTimeout(() => ctl.abort("test-abort"), 500);

    try {
      const report = await hardenProjectAsync({
        directory: dir,
        apply: true,
        applyStateRoot: stateRoot,
        intensity: "balanced",
        seed: "smoke-abort-seed",
        smokeCmd: nodeCmd("setInterval(() => {}, 1000);"),
        smokeTimeoutMs: 30000,
        signal: ctl.signal,
      });
      expect(report.overallSuccess).toBe(false);
      expect(report.cancelled).toBe(true);
      expect(report.smoke?.timedOut).toBe(false);
      expect(report.smoke?.rolledBack).toBe(true);
      expect(report.smoke?.rollbackVerified).toBe(true);
      expect(report.smoke?.error).toMatch(/cancelled/);
      expect(snapshotHashes(dir)).toEqual(beforeHashes);
    } finally {
      clearTimeout(timer);
    }
  }, 60000);

  it("rolls back when the smoke executable cannot be spawned (ENOENT)", async () => {
    const dir = makeBuiltProject();
    const stateRoot = tempDir("bla-smoke-state-");
    const beforeHashes = snapshotHashes(dir);

    const report = await hardenProjectAsync({
      directory: dir,
      apply: true,
      applyStateRoot: stateRoot,
      intensity: "balanced",
      seed: "smoke-enoent-seed",
      smokeCmd: "bla-nonexistent-smoke-binary-9f8e7d6c",
    });

    expect(report.overallSuccess).toBe(false);
    expect(report.smoke?.ran).toBe(true);
    expect(report.smoke?.exitCode).toBeNull();
    expect(report.smoke?.timedOut).toBe(false);
    expect(report.smoke?.rolledBack).toBe(true);
    expect(report.smoke?.rollbackVerified).toBe(true);
    expect(report.smoke?.error).toMatch(/Could not spawn smoke command/);
    expect(snapshotHashes(dir)).toEqual(beforeHashes);
  }, 60000);

  it("refuses smoke options without apply, with dry-run, or with invalid timeout/syntax before touching disk", async () => {
    const dir = makeBuiltProject();
    const stateRoot = tempDir("bla-smoke-state-");
    const beforeHashes = snapshotHashes(dir);
    const okCmd = nodeCmd("process.exit(0);");

    expect(() =>
      hardenProject({ directory: dir, applyStateRoot: stateRoot, smokeCmd: okCmd }),
    ).toThrow(/requires --apply/);
    await expect(
      hardenProjectAsync({ directory: dir, applyStateRoot: stateRoot, smokeCmd: okCmd }),
    ).rejects.toThrow(/requires --apply/);
    await expect(
      hardenProjectAsync({
        directory: dir,
        apply: true,
        dryRun: true,
        applyStateRoot: stateRoot,
        smokeCmd: okCmd,
      }),
    ).rejects.toThrow(/--dry-run/);
    await expect(
      hardenProjectAsync({
        directory: dir,
        apply: true,
        applyStateRoot: stateRoot,
        smokeTimeoutMs: 5000,
      }),
    ).rejects.toThrow(/requires --smoke-cmd/);
    await expect(
      hardenProjectAsync({
        directory: dir,
        apply: true,
        applyStateRoot: stateRoot,
        smokeCmd: okCmd,
        smokeTimeoutMs: 0,
      }),
    ).rejects.toThrow(/positive integer/);
    await expect(
      hardenProjectAsync({
        directory: dir,
        apply: true,
        applyStateRoot: stateRoot,
        smokeCmd: "node 'unterminated",
      }),
    ).rejects.toThrow(/Unterminated single quote/);
    expect(() =>
      hardenProject({
        directory: dir,
        apply: true,
        applyStateRoot: stateRoot,
        smokeCmd: okCmd,
      }),
    ).toThrow(/hardenProjectAsync/);

    expect(snapshotHashes(dir)).toEqual(beforeHashes);
    expect(readdirSync(stateRoot)).toEqual([]);
  });
});

describe("CLI --smoke-cmd / --smoke-timeout contract", () => {
  it("refuses --smoke-cmd without --apply, with --restore, with --dry-run, and bad timeouts with exit 2", async () => {
    const dir = makeBuiltProject();
    const beforeHashes = snapshotHashes(dir);
    const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
    const okCmd = nodeCmd("process.exit(0);");

    const cases: ReadonlyArray<{ argv: readonly string[]; pattern: RegExp }> = [
      { argv: ["harden", dir, "--smoke-cmd", okCmd], pattern: /--smoke-cmd requires --apply/ },
      {
        argv: ["harden", dir, "--restore", "--smoke-cmd", okCmd],
        pattern: /--smoke-cmd requires --apply and cannot be combined with --restore/,
      },
      {
        argv: ["harden", dir, "--apply", "--restore", "--smoke-cmd", okCmd],
        pattern: /--smoke-cmd cannot be combined with --restore/,
      },
      {
        argv: ["harden", dir, "--apply", "--dry-run", "--smoke-cmd", okCmd],
        pattern: /--smoke-cmd cannot be combined with --dry-run/,
      },
      {
        argv: ["harden", dir, "--apply", "--smoke-timeout", "5000"],
        pattern: /--smoke-timeout requires --smoke-cmd/,
      },
      {
        argv: ["harden", dir, "--apply", "--smoke-cmd", okCmd, "--smoke-timeout", "0"],
        pattern: /--smoke-timeout must be a positive integer/,
      },
      {
        argv: ["harden", dir, "--apply", "--smoke-cmd", okCmd, "--smoke-timeout", "1.5"],
        pattern: /--smoke-timeout must be a positive integer/,
      },
      {
        argv: ["harden", dir, "--apply", "--smoke-cmd", "node 'unterminated"],
        pattern: /Unterminated single quote/,
      },
      {
        argv: ["defend", dir, "--smoke-cmd", okCmd],
        pattern: /only supported by the harden command/,
      },
    ];

    for (const { argv, pattern } of cases) {
      errSpy.mockClear();
      expect(parseCliArgs(argv).argErrors.join(" ")).toMatch(pattern);
      expect(parseCliArgs(argv).argErrorExitCode).toBe(2);
      await expect(runCli(argv)).resolves.toBe(2);
      expect(errSpy.mock.calls.map((c) => String(c[0])).join("\n")).toMatch(pattern);
    }

    expect(snapshotHashes(dir)).toEqual(beforeHashes);
    expect(existsSync(join(dir, ".bla-hardened"))).toBe(false);
  });

  it("exits 0 on passing smoke, exits 2 and rolls back on failing smoke, and omits smoke when unused", async () => {
    const okDir = makeBuiltProject();
    const okBefore = snapshotHashes(okDir);
    const logSpy = vi.spyOn(console, "log").mockImplementation(() => {});

    logSpy.mockClear();
    const okExit = await runCli([
      "harden",
      okDir,
      "--apply",
      "--intensity",
      "balanced",
      "--seed",
      "cli-smoke-ok",
      "--smoke-cmd",
      nodeCmd(`require("node:child_process").execFileSync(process.execPath, ["dist/main.cjs"]);`),
      "--smoke-timeout",
      "30000",
      "--json",
    ]);
    expect(okExit).toBe(0);
    const okReport = JSON.parse(logSpy.mock.calls.map((c) => String(c[0])).join("\n"));
    expect(okReport.overallSuccess).toBe(true);
    expect(okReport.smoke).toMatchObject({
      ran: true,
      exitCode: 0,
      timedOut: false,
      rolledBack: false,
      timeoutMs: 30000,
    });
    expect(sha256(join(okDir, "dist", "main.cjs"))).not.toBe(okBefore["dist/main.cjs"]);

    const failDir = makeBuiltProject();
    const failBeforeFiles = listFilesRecursive(failDir);
    const failBefore = snapshotHashes(failDir);
    logSpy.mockClear();
    const failExit = await runCli([
      "harden",
      failDir,
      "--apply",
      "--intensity",
      "balanced",
      "--seed",
      "cli-smoke-fail",
      "--smoke-cmd",
      nodeCmd("process.exit(5);"),
      "--json",
    ]);
    expect(failExit).toBe(2);
    const failReport = JSON.parse(logSpy.mock.calls.map((c) => String(c[0])).join("\n"));
    expect(failReport.overallSuccess).toBe(false);
    expect(failReport.smoke).toMatchObject({
      ran: true,
      exitCode: 5,
      timedOut: false,
      rolledBack: true,
      rollbackVerified: true,
    });
    expect(listFilesRecursive(failDir)).toEqual(failBeforeFiles);
    expect(snapshotHashes(failDir)).toEqual(failBefore);

    const plainDir = makeBuiltProject();
    logSpy.mockClear();
    const plainExit = await runCli([
      "harden",
      plainDir,
      "--apply",
      "--intensity",
      "balanced",
      "--seed",
      "cli-smoke-plain",
      "--json",
    ]);
    expect(plainExit).toBe(0);
    const plainReport = JSON.parse(logSpy.mock.calls.map((c) => String(c[0])).join("\n"));
    expect(plainReport.overallSuccess).toBe(true);
    expect("smoke" in plainReport).toBe(false);
  }, 90000);
});

describe("MCP bla_harden smoke_cmd parity", () => {
  async function callHarden(args: Record<string, unknown>) {
    const res = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "bla_harden", arguments: args },
    });
    return res!;
  }

  it("returns JSON-RPC -32602 for invalid smoke_cmd / smoke_timeout combinations", async () => {
    const dir = makeBuiltProject();
    const beforeHashes = snapshotHashes(dir);
    const okCmd = nodeCmd("process.exit(0);");

    const invalidArgs: ReadonlyArray<{ args: Record<string, unknown>; pattern: RegExp }> = [
      { args: { directory: dir, smoke_cmd: okCmd }, pattern: /smoke_cmd requires apply: true/ },
      {
        args: { directory: dir, restore: true, smoke_cmd: okCmd },
        pattern: /smoke_cmd requires apply: true and cannot be combined with restore: true/,
      },
      {
        args: { directory: dir, apply: true, restore: true, smoke_cmd: okCmd },
        pattern: /smoke_cmd cannot be combined with restore: true/,
      },
      {
        args: { directory: dir, apply: true, dry_run: true, smoke_cmd: okCmd },
        pattern: /smoke_cmd cannot be combined with dry_run: true/,
      },
      {
        args: { directory: dir, apply: true, smoke_timeout: 5000 },
        pattern: /smoke_timeout requires smoke_cmd/,
      },
      {
        args: { directory: dir, apply: true, smoke_cmd: okCmd, smoke_timeout: 0 },
        pattern: /smoke_timeout.*positive integer/,
      },
      {
        args: { directory: dir, apply: true, smoke_cmd: okCmd, smoke_timeout: 1.5 },
        pattern: /smoke_timeout.*positive integer/,
      },
      {
        args: { directory: dir, apply: true, smoke_cmd: okCmd, smoke_timeout: 9_999_999 },
        pattern: /smoke_timeout.*must not exceed/,
      },
      {
        args: { directory: dir, apply: true, smoke_cmd: "node 'unterminated" },
        pattern: /Unterminated single quote/,
      },
    ];

    for (const { args, pattern } of invalidArgs) {
      const res = await callHarden(args);
      expect(res.error?.code).toBe(-32602);
      expect(res.error?.message).toMatch(pattern);
    }
    expect(snapshotHashes(dir)).toEqual(beforeHashes);
  });

  it("gates confirmation, keeps files on pass, rolls back on fail with isError: true, and omits smoke when unused", async () => {
    const passDir = makeBuiltProject();
    const passBefore = snapshotHashes(passDir);
    const base = { directory: passDir, intensity: "balanced", seed: "mcp-smoke-seed" };
    const okCmd = nodeCmd(`require("node:child_process").execFileSync(process.execPath, ["dist/main.cjs"]);`);

    const unconfirmed = await callHarden({ ...base, apply: true, smoke_cmd: okCmd });
    expect(unconfirmed.error).toBeUndefined();
    const unconfirmedResult = unconfirmed.result as { isError?: boolean; structuredContent: Record<string, any> };
    expect(unconfirmedResult.isError).toBe(true);
    expect(unconfirmedResult.structuredContent.status).toBe("confirmation_required");
    expect(snapshotHashes(passDir)).toEqual(passBefore);

    const passed = await callHarden({
      ...base,
      apply: true,
      confirm_overwrite: true,
      smoke_cmd: okCmd,
      smoke_timeout: 30000,
    });
    expect(passed.error).toBeUndefined();
    const passedResult = passed.result as { isError?: boolean; structuredContent: Record<string, any> };
    expect(passedResult.isError).toBeFalsy();
    expect(passedResult.structuredContent.overallSuccess).toBe(true);
    expect(passedResult.structuredContent.smoke).toMatchObject({
      ran: true,
      exitCode: 0,
      timedOut: false,
      rolledBack: false,
      timeoutMs: 30000,
    });
    expect(sha256(join(passDir, "dist", "main.cjs"))).not.toBe(passBefore["dist/main.cjs"]);

    const failDir = makeBuiltProject();
    const failBeforeFiles = listFilesRecursive(failDir);
    const failBefore = snapshotHashes(failDir);
    const failed = await callHarden({
      directory: failDir,
      intensity: "balanced",
      seed: "mcp-smoke-fail",
      apply: true,
      confirm_overwrite: true,
      smoke_cmd: nodeCmd("process.exit(4);"),
    });
    expect(failed.error).toBeUndefined();
    const failedResult = failed.result as { isError?: boolean; structuredContent: Record<string, any> };
    expect(failedResult.isError).toBe(true);
    expect(failedResult.structuredContent.overallSuccess).toBe(false);
    expect(failedResult.structuredContent.smoke).toMatchObject({
      ran: true,
      exitCode: 4,
      timedOut: false,
      rolledBack: true,
      rollbackVerified: true,
    });
    expect(listFilesRecursive(failDir)).toEqual(failBeforeFiles);
    expect(snapshotHashes(failDir)).toEqual(failBefore);
    const receiptWrote = (failedResult.structuredContent.writeReceipt?.wrote ?? []) as string[];
    expect(receiptWrote).not.toContain(join(failDir, "dist", "main.cjs"));
    expect(receiptWrote).not.toContain(join(failDir, "dist", "license.cjs"));

    const plainDir = makeBuiltProject();
    const plain = await callHarden({
      directory: plainDir,
      intensity: "balanced",
      seed: "mcp-smoke-plain",
      apply: true,
      confirm_overwrite: true,
    });
    expect(plain.error).toBeUndefined();
    const plainResult = plain.result as { isError?: boolean; structuredContent: Record<string, any> };
    expect(plainResult.isError).toBeFalsy();
    expect("smoke" in plainResult.structuredContent).toBe(false);
  }, 120000);
});
