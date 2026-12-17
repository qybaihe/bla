import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { parseCliArgs, runCli, shouldSetProcessExitCode } from "../src/cli.js";

const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("CLI flag validation", () => {
  it("rejects out-of-range --fail-under values", () => {
    expect(parseCliArgs(["--fail-under", "-1"]).argErrors.join(" ")).toMatch(/between 0 and 100/);
    expect(parseCliArgs(["--fail-under", "101"]).argErrors.join(" ")).toMatch(/between 0 and 100/);
    expect(parseCliArgs(["--fail-under", "nope"]).argErrors.join(" ")).toMatch(/between 0 and 100/);
    expect(parseCliArgs(["--fail-under"]).argErrors.join(" ")).toMatch(/requires a value/);
  });

  it("accepts a valid --fail-under value", () => {
    const parsed = parseCliArgs(["--fail-under", "75"]);
    expect(parsed.argErrors).toEqual([]);
    expect(parsed.failUnder).toBe(75);
  });

  it("rejects unknown --intensity and --lang values instead of silently defaulting", () => {
    const intensity = parseCliArgs(["--intensity", "nope"]);
    expect(intensity.argErrors.join(" ")).toMatch(/--intensity must be one of/);
    expect(intensity.intensity).toBe("balanced");

    const lang = parseCliArgs(["--lang", "nope"]);
    expect(lang.argErrors.join(" ")).toMatch(/--lang must be one of/);
    expect(lang.lang).toBe("c");

    expect(parseCliArgs(["--intensity", "maximum"]).argErrors).toEqual([]);
    expect(parseCliArgs(["--lang", "rust"]).argErrors).toEqual([]);
  });

  it("rejects an empty --seed value", () => {
    expect(parseCliArgs(["--seed", ""]).argErrors.join(" ")).toMatch(/non-empty/);
    expect(parseCliArgs(["--seed", "abc"]).argErrors).toEqual([]);
  });

  it("returns exit code 1 for invalid flags and 0 for --help", async () => {
    await expect(runCli(["--fail-under", "-1", "protect", "x"])).resolves.toBe(1);
    await expect(runCli(["--help", "--fail-under", "-1"])).resolves.toBe(0);
  });

  it("returns exit code 1 for invalid flags even when no subcommand is given", async () => {
    await expect(runCli(["--bogus"])).resolves.toBe(1);
    await expect(runCli(["--fail-under", "-1"])).resolves.toBe(1);
    await expect(runCli([])).resolves.toBe(0);
  });

  it("rejects unknown --client ids instead of silently configuring zero clients", () => {
    const bad = parseCliArgs(["setup", "--client", "nope"]);
    expect(bad.argErrors.join(" ")).toMatch(/unknown client 'nope'/);
    expect(bad.clients).toEqual([]);

    const alias = parseCliArgs(["setup", "--client", "claude-code"]);
    expect(alias.argErrors).toEqual([]);
    expect(alias.clients).toEqual(["claude_code"]);
  });

  it("rejects invalid flags passed to mcp before starting the server", async () => {
    await expect(runCli(["mcp", "--bogus"])).resolves.toBe(1);
  });

  it("still surfaces a non-zero exit code on the mcp path", () => {
    // The stdio server owns the process lifetime once it starts, so a zero exit
    // is suppressed there — but a refused invocation must not be.
    expect(shouldSetProcessExitCode(["node", "cli.js", "mcp"], 0)).toBe(false);
    expect(shouldSetProcessExitCode(["node", "cli.js", "mcp", "--bogus"], 1)).toBe(true);
    expect(shouldSetProcessExitCode(["node", "cli.js", "audit", "."], 1)).toBe(true);
    expect(shouldSetProcessExitCode(["node", "cli.js", "audit", "."], 0)).toBe(true);
  });

  it("keeps --version short-circuiting ahead of flag validation", async () => {
    await expect(runCli(["--version", "--bogus"])).resolves.toBe(0);
  });

  it("rejects manifest flags on protect instead of silently ignoring them", async () => {
    for (const argv of [
      ["protect", "x.js", "--manifest"],
      ["protect", "x.js", "--sign-manifest"],
      ["protect", "x.js", "--manifest-key", "k.pem"],
    ]) {
      expect(parseCliArgs(argv).argErrors.join(" ")).toMatch(
        /not supported by the protect command/,
      );
    }
    await expect(runCli(["protect", "x.js", "--manifest"])).resolves.toBe(1);

    // harden and defend do implement the manifest stage.
    expect(parseCliArgs(["harden", "./dist", "--manifest"]).argErrors).toEqual([]);
    expect(parseCliArgs(["defend", "./dist", "--manifest"]).argErrors).toEqual([]);
  });

  it("rejects --dry-run on defend/protect, which would write the artifact anyway", async () => {
    for (const argv of [
      ["defend", "x.js", "--dry-run"],
      ["protect", "x.js", "--dry-run", "--json"],
      ["init", ".", "--dry-run"],
      ["emit-headers", "--dry-run", "-o", "out.h"],
      ["audit", "x.js", "--dry-run", "-o", "audit.json"],
      ["inspect-release", "x.js", "--dry-run", "-o", "inspect.json"],
    ]) {
      expect(parseCliArgs(argv).argErrors.join(" ")).toMatch(
        /--dry-run is not implemented for '.*' and would still write/,
      );
    }

    // runCli refuses before the engine runs, so a "preview" cannot create a file.
    await expect(runCli(["defend", "x.js", "--dry-run"])).resolves.toBe(1);

    // Same shape for the other writing subcommands: refuse before any write.
    const dryRunDir = mkdtempSync(join(tmpdir(), "bla-cli-dry-run-"));
    tempDirs.push(dryRunDir);
    await expect(runCli(["init", dryRunDir, "--dry-run"])).resolves.toBe(1);
    expect(existsSync(join(dryRunDir, "bla.config.json"))).toBe(false);

    const headerOut = join(dryRunDir, "out.h");
    await expect(runCli(["emit-headers", "--dry-run", "-o", headerOut])).resolves.toBe(1);
    expect(existsSync(headerOut)).toBe(false);

    const auditOut = join(dryRunDir, "audit.json");
    await expect(runCli(["audit", "x.js", "--dry-run", "-o", auditOut])).resolves.toBe(1);
    expect(existsSync(auditOut)).toBe(false);

    const inspectOut = join(dryRunDir, "inspect.json");
    await expect(runCli(["inspect-release", "x.js", "--dry-run", "-o", inspectOut])).resolves.toBe(1);
    expect(existsSync(inspectOut)).toBe(false);

    // Without -o, emit-headers/audit/inspect-release only print, so a preview flag is harmless there.
    expect(parseCliArgs(["emit-headers", "--dry-run"]).argErrors).toEqual([]);

    // Commands that implement a preview still accept it.
    for (const argv of [
      ["harden", "./dist", "--dry-run"],
      ["harden", "./dist", "--restore", "--dry-run"],
      ["setup", "--dry-run"],
      ["uninstall", "--dry-run"],
    ]) {
      expect(parseCliArgs(argv).argErrors).toEqual([]);
    }

    // Read-only commands keep accepting it without -o: nothing is written either way.
    for (const argv of [
      ["audit", "x.js", "--dry-run"],
      ["inspect-release", "x.js", "--dry-run"],
      ["verify", "x.js", "--dry-run"],
      ["lint", ".", "--dry-run"],
    ]) {
      expect(parseCliArgs(argv).argErrors).toEqual([]);
    }
  });

  it("accepts --flag=value spellings for every value flag", () => {
    const parsed = parseCliArgs([
      "defend",
      "target.js",
      "--fail-under=75",
      "--intensity=bankrupt",
      "--seed=seed-1",
      "--lang=rust",
      "--output=out.js",
    ]);
    expect(parsed.argErrors).toEqual([]);
    expect(parsed.failUnder).toBe(75);
    expect(parsed.intensity).toBe("bankrupt");
    expect(parsed.seed).toBe("seed-1");
    expect(parsed.lang).toBe("rust");
    expect(parsed.output).toBe("out.js");
  });

  it("validates --fail-under=<value> instead of ignoring the whole token", () => {
    expect(parseCliArgs(["--fail-under=-1"]).argErrors.join(" ")).toMatch(/between 0 and 100/);
    expect(parseCliArgs(["--fail-under=90"]).failUnder).toBe(90);
  });

  it("rejects unknown options instead of silently ignoring them", () => {
    const parsed = parseCliArgs(["defend", "target.js", "--bogus"]);
    expect(parsed.argErrors.join(" ")).toMatch(/unknown option '--bogus'/);
    expect(parsed.positionals).toEqual(["target.js"]);
  });

  it("rejects value flags that are missing their value", () => {
    expect(parseCliArgs(["protect", "target.js", "--output"]).argErrors.join(" ")).toMatch(
      /--output requires a value/,
    );
    expect(parseCliArgs(["protect", "target.js", "--config"]).argErrors.join(" ")).toMatch(
      /--config requires a value/,
    );
    expect(parseCliArgs(["setup", "--client"]).argErrors.join(" ")).toMatch(
      /--client requires a value/,
    );
  });

  it("keeps paging flags from swallowing a following flag or running outside harden", () => {
    const offset = parseCliArgs(["harden", ".", "--offset", "--dry-run"]);
    expect(offset.argErrors.join(" ")).toMatch(/--offset requires a value; '--dry-run' is another flag/);
    expect(offset.dryRun).toBe(true);
    expect(offset.offset).toBeUndefined();

    const cap = parseCliArgs(["harden", ".", "--max-artifacts", "--apply"]);
    expect(cap.argErrors.join(" ")).toMatch(/--max-artifacts requires a value; '--apply' is another flag/);
    expect(cap.apply).toBe(true);
    expect(cap.maxArtifacts).toBeUndefined();

    const ok = parseCliArgs(["harden", ".", "--max-artifacts", "2", "--offset=2"]);
    expect(ok.argErrors).toEqual([]);
    expect(ok.maxArtifacts).toBe(2);
    expect(ok.offset).toBe(2);

    expect(parseCliArgs(["harden", ".", "--max-artifacts", "0"]).argErrors.join(" ")).toMatch(
      /positive integer/,
    );
    expect(parseCliArgs(["harden", ".", "--offset", "-1"]).argErrors.join(" ")).toMatch(
      /non-negative integer/,
    );
    expect(parseCliArgs(["audit", ".", "--offset", "2"]).argErrors.join(" ")).toMatch(
      /only supported by the harden command/,
    );
  });

  it("rejects a value flag whose value is another flag instead of swallowing it", () => {
    const output = parseCliArgs(["protect", "target.js", "--output", "--in-place"]);
    expect(output.argErrors.join(" ")).toMatch(/--output requires a value/);
    expect(output.argErrors.join(" ")).toMatch(/--in-place/);
    // The flag must not become the output path.
    expect(output.output).toBeUndefined();

    const short = parseCliArgs(["protect", "target.js", "-o", "--seed", "abc"]);
    expect(short.argErrors.join(" ")).toMatch(/-o requires a value/);
    expect(short.output).toBeUndefined();
    // The following flag is still parsed as a flag.
    expect(short.seed).toBe("abc");

    // A negative number is a value, not a flag: the range check owns that message.
    expect(parseCliArgs(["--fail-under=-1"]).argErrors.join(" ")).toMatch(/between 0 and 100/);
  });

  it("treats -- as end of options so dash-prefixed positionals still work", () => {
    const parsed = parseCliArgs(["protect", "--", "--dashed-file.js"]);
    expect(parsed.argErrors).toEqual([]);
    expect(parsed.command).toBe("protect");
    expect(parsed.positionals).toEqual(["--dashed-file.js"]);
  });

  it("rejects empty or whitespace numeric flag values instead of coercing them to 0", async () => {
    for (const raw of ["", "  "]) {
      const fail = parseCliArgs(["audit", ".", `--fail-under=${raw}`]);
      expect(fail.argErrors.join(" ")).toMatch(/--fail-under must be a number between 0 and 100/);
      expect(fail.failUnder).toBeUndefined();

      const offset = parseCliArgs(["harden", ".", `--offset=${raw}`]);
      expect(offset.argErrors.join(" ")).toMatch(/--offset must be a non-negative integer/);
      expect(offset.offset).toBeUndefined();

      const cap = parseCliArgs(["harden", ".", `--max-artifacts=${raw}`]);
      expect(cap.argErrors.join(" ")).toMatch(/--max-artifacts must be a positive integer/);
      expect(cap.maxArtifacts).toBeUndefined();
    }
    await expect(runCli(["audit", ".", "--fail-under="])).resolves.toBe(1);
  });

  it("accepts =-bound values that start with -- while still rejecting a separate flag token", () => {
    const parsed = parseCliArgs(["emit-headers", "--output=--custom.h", "--seed=--dash-seed"]);
    expect(parsed.argErrors).toEqual([]);
    expect(parsed.output).toBe("--custom.h");
    expect(parsed.seed).toBe("--dash-seed");

    const separate = parseCliArgs(["emit-headers", "--output", "--custom.h"]);
    expect(separate.argErrors.join(" ")).toMatch(/--output requires a value/);
    expect(separate.output).toBeUndefined();
  });

  it("does not split = inside positionals after --", () => {
    const parsed = parseCliArgs(["verify", "--", "--output=x", "--fail-under=90"]);
    expect(parsed.argErrors).toEqual([]);
    expect(parsed.command).toBe("verify");
    expect(parsed.positionals).toEqual(["--output=x", "--fail-under=90"]);
    expect(parsed.output).toBeUndefined();
    expect(parsed.failUnder).toBeUndefined();
  });
});