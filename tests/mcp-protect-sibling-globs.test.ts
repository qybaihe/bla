import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runCli } from "../src/cli.js";
import { inspectReleaseExposure } from "../src/core/release-exposure.js";
import { initBlaConfig } from "../src/core/config.js";
import { auditTarget } from "../src/engine/auditor.js";
import { runShowcaseBenchmark } from "../src/engine/benchmark.js";
import { defendTarget } from "../src/engine/defender.js";
import { hardenProject } from "../src/engine/harden.js";
import { protectTarget } from "../src/engine/protector.js";
import { verifyTarget } from "../src/engine/verifier.js";
import { runDoctor } from "../src/setup/doctor.js";
import { emitCompileTimeNativeHeader } from "../src/shields/formats/headers.js";
import { handleMcpRequest, type McpEngineHandlers } from "../src/mcp/server.js";

const realHandlers: McpEngineHandlers = {
  auditTarget,
  defendTarget,
  hardenProject,
  protectTarget,
  verifyTarget,
  runShowcaseBenchmark,
  emitCompileTimeNativeHeader,
  initBlaConfig,
  inspectReleaseExposure,
  runDoctor,
};

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-mcp-sibling-globs-"));
  tempDirs.push(dir);
  return dir;
}

function makeProject(): string {
  const dir = makeTempDir();
  writeFileSync(join(dir, "license.cjs"), "module.exports = { check: (key) => key === \"ok\" };\n", "utf8");
  mkdirSync(join(dir, "extras"), { recursive: true });
  writeFileSync(join(dir, "extras", "extra.cjs"), "module.exports = { extra: 2 };\n", "utf8");
  return dir;
}

function runNode(dir: string, entry: string): { status: number; output: string } {
  try {
    const stdout = execFileSync(process.execPath, [entry], {
      cwd: dir,
      encoding: "utf8",
      timeout: 15_000,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { status: 0, output: stdout };
  } catch (error) {
    const err = error as { status?: number; stdout?: string; stderr?: string };
    return {
      status: typeof err.status === "number" ? err.status : 1,
      output: `${String(err.stdout ?? "")}${String(err.stderr ?? "")}`,
    };
  }
}

async function callProtect(args: Record<string, unknown>) {
  return handleMcpRequest(
    {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "bla_protect", arguments: args },
    },
    realHandlers,
  );
}

afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("MCP bla_protect self_seal_sibling_globs", () => {
  it("rejects sibling globs when self_seal is not enabled", async () => {
    const dir = makeProject();
    const res = await callProtect({
      input_path: join(dir, "license.cjs"),
      output_path: join(dir, "license.out.cjs"),
      self_seal_sibling_globs: ["extras/*.cjs"],
    });
    expect(res?.error?.code).toBe(-32602);
    expect(res?.error?.message).toMatch(/requires self_seal/);
  });

  it("rejects an empty sibling glob list", async () => {
    const dir = makeProject();
    const res = await callProtect({
      input_path: join(dir, "license.cjs"),
      output_path: join(dir, "license.out.cjs"),
      self_seal: true,
      self_seal_sibling_globs: [],
    });
    expect(res?.error?.code).toBe(-32602);
    expect(res?.error?.message).toContain("at least one");
  });

  it("binds the sibling matched by the glob and fails closed when it changes", async () => {
    const dir = makeProject();
    vi.spyOn(process, "cwd").mockReturnValue(dir);
    const res = await callProtect({
      input_path: join(dir, "license.cjs"),
      output_path: join(dir, "license.out.cjs"),
      intensity: "balanced",
      seed: "mcp-sibling-globs",
      honey_source_maps: false,
      self_seal: true,
      self_seal_sibling_globs: ["extras/*.cjs"],
    });
    const result = res?.result as {
      isError: boolean;
      structuredContent?: Record<string, unknown>;
    };
    expect(result.isError).toBe(false);
    expect(result.structuredContent?.selfSeal).toBe(true);

    const outPath = join(dir, "license.out.cjs");
    const out = readFileSync(outPath, "utf8");
    expect(out).toContain("extras/extra.cjs");

    const ok = runNode(dir, outPath);
    expect(ok.status, ok.output).toBe(0);

    writeFileSync(join(dir, "extras", "extra.cjs"), "module.exports = { extra: 3 };\n", "utf8");
    const tampered = runNode(dir, outPath);
    expect(tampered.status).not.toBe(0);
    expect(tampered.output).toMatch(/integrity check failed|integrity binding mismatch/);
  });

  it("warns when the sibling glob walk stops at its depth limit", async () => {
    const dir = makeProject();
    let deep = dir;
    for (let i = 0; i < 17; i++) {
      deep = join(deep, `d${i}`);
      mkdirSync(deep);
    }
    writeFileSync(join(deep, "deep.cjs"), "module.exports = { deep: 1 };\n", "utf8");
    vi.spyOn(process, "cwd").mockReturnValue(dir);

    const res = await callProtect({
      input_path: join(dir, "license.cjs"),
      output_path: join(dir, "license.out.cjs"),
      intensity: "balanced",
      seed: "mcp-sibling-globs-cutoff",
      honey_source_maps: false,
      self_seal: true,
      self_seal_sibling_globs: ["**/*.cjs"],
    });
    const result = res?.result as {
      isError: boolean;
      structuredContent?: { protectionWarnings?: readonly string[] };
    };
    expect(result.structuredContent?.protectionWarnings ?? []).toContainEqual(
      expect.stringContaining("walk limit"),
    );
  });
});
