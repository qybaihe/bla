import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildTestJsAesUnwrapFootgun } from "../src/engine/js-aes-unwrap-lint.js";
import { hardenProject } from "../src/engine/harden.js";
import { formatPackagingGatesReport, scanPackagingGates } from "../src/engine/packaging-gates.js";
import { BLA_MCP_TOOLS, handleMcpRequest } from "../src/mcp/server.js";
import { runCli } from "../src/cli.js";

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-lint-exclude-"));
  tempDirs.push(dir);
  return dir;
}

async function callTool(name: string, args: Record<string, unknown>) {
  const res = await handleMcpRequest({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name, arguments: args },
  });
  expect(res?.error).toBeUndefined();
  return res!.result as {
    isError?: boolean;
    structuredContent: Record<string, any>;
  };
}

describe("bla lint exclude", () => {
  it("drops findings and raw detail reports from excluded project-relative paths", () => {
    const dir = scratch();
    writeFileSync(join(dir, "license.cjs"), buildTestJsAesUnwrapFootgun({}), "utf8");
    writeFileSync(join(dir, "clean.js"), "export const answer = 42;\n", "utf8");

    const all = scanPackagingGates({ directory: dir, includeProtectTimeGates: false });
    expect(all.findings.some((f) => f.relativePath === "license.cjs")).toBe(true);
    expect(all.details.jsAes.some((r) => basename(r.path) === "license.cjs")).toBe(true);
    expect(all.shouldRefuseBankrupt).toBe(true);

    const excluded = scanPackagingGates({
      directory: dir,
      includeProtectTimeGates: false,
      exclude: ["license.cjs"],
    });
    expect(excluded.findings.some((f) => f.relativePath === "license.cjs")).toBe(false);
    expect(excluded.remediationPlan.some((f) => f.relativePath === "license.cjs")).toBe(false);
    expect(excluded.details.jsAes.some((r) => basename(r.path) === "license.cjs")).toBe(false);
    expect(excluded.details.jsAes.some((r) => basename(r.path) === "clean.js")).toBe(true);
    expect(excluded.excluded).toEqual(["license.cjs"]);
    expect(excluded.oneLineAdvice).toMatch(/1 linted file\(s\) matched exclude/);
    expect(excluded.shouldRefuseBankrupt).toBe(false);
    expect(excluded.gateCounts["js-aes-unwrap"]).toBe(0);
  });

  it("still reports the same finding in the source of a folded build twin", () => {
    const dir = scratch();
    writeFileSync(join(dir, "license.cjs"), buildTestJsAesUnwrapFootgun({}), "utf8");

    const excluded = scanPackagingGates({
      directory: dir,
      includeProtectTimeGates: false,
      exclude: ["other.js"],
    });
    expect(excluded.findings.some((f) => f.relativePath === "license.cjs")).toBe(true);
    expect(excluded.excluded).toBeUndefined();
  });

  it("does not let harden --exclude bypass a packaging-gate refusal", () => {
    const dir = scratch();
    writeFileSync(join(dir, "license.cjs"), buildTestJsAesUnwrapFootgun({}), "utf8");

    const report = hardenProject({
      directory: dir,
      intensity: "bankrupt",
      seed: "exclude-gate-seed",
      applyStateRoot: scratch(),
      exclude: ["license.cjs"],
    });
    expect(report.overallSuccess).toBe(false);
    expect(report.excluded).toEqual(["license.cjs"]);
  });

  it("accepts exclude on MCP bla_lint and keeps detailCounts in sync", async () => {
    const tool = BLA_MCP_TOOLS.find((t) => t.name === "bla_lint");
    expect(tool?.inputSchema.properties).toHaveProperty("exclude");

    const dir = scratch();
    writeFileSync(join(dir, "license.cjs"), buildTestJsAesUnwrapFootgun({}), "utf8");
    writeFileSync(join(dir, "clean.js"), "export const answer = 42;\n", "utf8");

    const all = await callTool("bla_lint", { directory: dir });
    expect(all.isError).toBe(true);

    const excluded = await callTool("bla_lint", {
      directory: dir,
      exclude: ["license.cjs"],
    });
    expect(excluded.isError).toBeFalsy();
    expect(excluded.structuredContent.findings).toEqual([]);
    expect(excluded.structuredContent.excluded).toEqual(["license.cjs"]);
    expect(excluded.structuredContent.detailCounts.jsAes).toBe(1);
  });

  it("flags the excluded list as truncated when more than 24 files are hidden", () => {
    const makeFiles = (count: number): { dir: string; exclude: string[] } => {
      const dir = scratch();
      const exclude: string[] = [];
      for (let i = 0; i < count; i++) {
        const name = `file-${String(i).padStart(2, "0")}.js`;
        writeFileSync(join(dir, name), "export const value = 1;\n", "utf8");
        exclude.push(name);
      }
      return { dir, exclude };
    };
    const big = makeFiles(25);
    const truncated = scanPackagingGates({
      directory: big.dir,
      includeProtectTimeGates: false,
      exclude: big.exclude,
    });
    expect(truncated.excluded).toHaveLength(24);
    expect(truncated.excludedTruncated).toBe(true);
    expect(truncated.oneLineAdvice).toContain(
      "At least 24 linted file(s) matched exclude and were left out of the report (see excluded, which lists the first 24).",
    );
    expect(formatPackagingGatesReport(truncated)).toContain(
      "WARNING: excluded lists only the first 24 files.",
    );

    const small = makeFiles(24);
    const complete = scanPackagingGates({
      directory: small.dir,
      includeProtectTimeGates: false,
      exclude: small.exclude,
    });
    expect(complete.excluded).toHaveLength(24);
    expect(complete.excludedTruncated).toBeUndefined();
    expect(complete.oneLineAdvice).toContain(
      "24 linted file(s) matched exclude and were left out of the report (see excluded).",
    );
    expect(formatPackagingGatesReport(complete)).not.toContain(
      "WARNING: excluded lists only the first 24 files.",
    );
  });

  it("merges project config exclude into CLI lint", async () => {
    const dir = scratch();
    writeFileSync(join(dir, "license.cjs"), buildTestJsAesUnwrapFootgun({}), "utf8");
    writeFileSync(
      join(dir, "bla.config.json"),
      JSON.stringify({ exclude: ["license.cjs"] }),
      "utf8",
    );
    expect(await runCli(["lint", dir, "--config", join(dir, "bla.config.json")])).toBe(0);
  });

  it("loads project config exclude and allow flags for MCP bla_lint", async () => {
    const dir = scratch();
    writeFileSync(join(dir, "license.cjs"), buildTestJsAesUnwrapFootgun({}), "utf8");
    writeFileSync(
      join(dir, "bla.config.json"),
      JSON.stringify({ exclude: ["license.cjs"] }),
      "utf8",
    );
    const excluded = await callTool("bla_lint", { directory: dir });
    expect(excluded.isError).toBeFalsy();
    expect(excluded.structuredContent.findings).toEqual([]);
    expect(excluded.structuredContent.excluded).toEqual(["license.cjs"]);

    const allowedDir = scratch();
    writeFileSync(
      join(allowedDir, "seal.json"),
      JSON.stringify({ schema: "bla-seal/v1", certificateCipherHex: "aabbccdd" }),
      "utf8",
    );
    writeFileSync(
      join(allowedDir, "bla.config.json"),
      JSON.stringify({ allowPlaintextSeal: true }),
      "utf8",
    );
    const allowed = await callTool("bla_lint", { directory: allowedDir });
    expect(allowed.isError).toBeFalsy();
    expect(allowed.structuredContent.shouldRefuseBankrupt).toBe(false);
  });

  it("rebases anchored config exclude when bare CLI lint scans the configured dist input", async () => {
    const dir = scratch();
    mkdirSync(join(dir, "dist"), { recursive: true });
    writeFileSync(join(dir, "dist", "license.cjs"), buildTestJsAesUnwrapFootgun({}), "utf8");
    const configPath = join(dir, "bla.config.json");
    writeFileSync(
      configPath,
      JSON.stringify({ input: "./dist", exclude: ["dist/license.cjs"] }),
      "utf8",
    );
    const previousCwd = process.cwd();
    const originalLog = console.log;
    console.log = () => {};
    try {
      process.chdir(dir);
      expect(await runCli(["lint"])).toBe(0);

      writeFileSync(
        configPath,
        JSON.stringify({ input: "./dist", exclude: ["./dist/**/*.cjs"] }),
        "utf8",
      );
      expect(await runCli(["lint"])).toBe(0);
    } finally {
      process.chdir(previousCwd);
      console.log = originalLog;
    }
  });

  it("rebases parent config exclude for MCP bla_lint on a build-output subdirectory", async () => {
    const dir = scratch();
    mkdirSync(join(dir, "dist"), { recursive: true });
    writeFileSync(join(dir, "dist", "license.cjs"), buildTestJsAesUnwrapFootgun({}), "utf8");
    writeFileSync(
      join(dir, "bla.config.json"),
      JSON.stringify({ exclude: ["dist/license.cjs"] }),
      "utf8",
    );
    const res = await callTool("bla_lint", { directory: join(dir, "dist") });
    expect(res.isError).toBeFalsy();
    expect(res.structuredContent.findings).toEqual([]);
    expect(res.structuredContent.excluded).toEqual(["license.cjs"]);
  });

  it("loads the positional target's config for CLI lint from another cwd and preserves --config precedence", async () => {
    const proj = scratch();
    const otherCwd = scratch();
    writeFileSync(
      join(proj, "seal.json"),
      JSON.stringify({ schema: "bla-seal/v1", certificateCipherHex: "aabbccdd" }),
      "utf8",
    );
    writeFileSync(
      join(proj, "bla.config.json"),
      JSON.stringify({ allowPlaintextSeal: true }),
      "utf8",
    );
    const overrideConfig = join(otherCwd, "bla.config.json");
    writeFileSync(overrideConfig, JSON.stringify({ allowPlaintextSeal: false }), "utf8");

    const previousCwd = process.cwd();
    const originalLog = console.log;
    console.log = () => {};
    try {
      process.chdir(otherCwd);
      expect(await runCli(["lint", proj])).toBe(0);
      expect(await runCli(["lint", proj, "--config", overrideConfig])).toBe(2);
    } finally {
      process.chdir(previousCwd);
      console.log = originalLog;
    }
  });

  it("loads parent config exclude for single-file lint targets on CLI and MCP", async () => {
    const dir = scratch();
    mkdirSync(join(dir, "dist"), { recursive: true });
    const file = join(dir, "dist", "license.cjs");
    writeFileSync(file, buildTestJsAesUnwrapFootgun({}), "utf8");
    writeFileSync(
      join(dir, "bla.config.json"),
      JSON.stringify({ exclude: ["dist/license.cjs"] }),
      "utf8",
    );
    const originalLog = console.log;
    console.log = () => {};
    try {
      expect(await runCli(["lint", file])).toBe(0);
    } finally {
      console.log = originalLog;
    }
    const res = await callTool("bla_lint", { directory: file });
    expect(res.isError).toBeFalsy();
    expect(res.structuredContent.findings).toEqual([]);
    expect(res.structuredContent.excluded).toEqual(["license.cjs"]);
  });

  it("does not let config or call exclude bypass a hardenProject packaging-gate refusal", () => {
    const dir = scratch();
    mkdirSync(join(dir, "dist"), { recursive: true });
    writeFileSync(join(dir, "dist", "license.cjs"), buildTestJsAesUnwrapFootgun({}), "utf8");
    writeFileSync(
      join(dir, "bla.config.json"),
      JSON.stringify({ exclude: ["dist/license.cjs"] }),
      "utf8",
    );
    const report = hardenProject({
      directory: dir,
      intensity: "bankrupt",
      seed: "exclude-gate-seed",
      applyStateRoot: scratch(),
      exclude: ["dist/license.cjs"],
    });
    expect(report.overallSuccess).toBe(false);
    expect(report.excluded).toEqual(["dist/license.cjs"]);
  });
});
