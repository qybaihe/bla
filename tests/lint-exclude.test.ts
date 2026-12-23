import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { buildTestJsAesUnwrapFootgun } from "../src/engine/js-aes-unwrap-lint.js";
import { hardenProject } from "../src/engine/harden.js";
import { scanPackagingGates } from "../src/engine/packaging-gates.js";
import { BLA_MCP_TOOLS, handleMcpRequest } from "../src/mcp/server.js";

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

    const small = makeFiles(24);
    const complete = scanPackagingGates({
      directory: small.dir,
      includeProtectTimeGates: false,
      exclude: small.exclude,
    });
    expect(complete.excluded).toHaveLength(24);
    expect(complete.excludedTruncated).toBeUndefined();
  });
});
