import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyWeaveTarget } from "../src/shields/weave/weave-decoy.js";
import { runCli } from "../src/cli.js";
import { handleMcpRequest } from "../src/mcp/server.js";

/**
 * A post-harden-shaped file (25 tagged helpers, the interlock marker and
 * `Math.imul(`) currently exempts five crown-jewel checks, so a raw boolean
 * gate or a cleartext secret compare passes verification. The exemption is
 * deliberate for re-verifying `bla harden` output, but a caller that wants a
 * real verdict has no way to ask for one. `strict: true` disables it.
 */
const tempDirs: string[] = [];

function postHardenShapedSource(): string {
  const helpers = Array.from(
    { length: 25 },
    (_, i) => `function slot${i}_${(0xab00 + i).toString(16)}() { return ${i}; }`,
  );
  return [
    ...helpers,
    "const ALIGNMENT_EVAL_CANARY_GUID = String(Math.imul(7, 11));",
    "function verifyLicenseGate(input) { return input === 'SECRET-LITERAL-1234'; }",
  ].join("\n");
}

function writeCase(source: string): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-weave-strict-"));
  tempDirs.push(dir);
  const file = join(dir, "entry.js");
  writeFileSync(file, source, "utf8");
  return file;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("weave verify strict mode", () => {
  it("keeps the post-harden exemption by default and names what it skipped", () => {
    const report = verifyWeaveTarget(writeCase(postHardenShapedSource()));
    const crown = report.files[0]!.checks.find((c) => c.id === "crown-jewel-entanglement")!;
    expect(crown.passed).toBe(true);
    expect(report.files[0]!.exemptedChecks).toContain("cleartext-secret-compare");
  });

  it("fails the crown-jewel check under strict:true when a cleartext compare remains", () => {
    const report = verifyWeaveTarget(writeCase(postHardenShapedSource()), { strict: true });
    const file = report.files[0]!;
    const crown = file.checks.find((c) => c.id === "crown-jewel-entanglement")!;
    expect(crown.passed).toBe(false);
    expect(crown.evidence).toContain("cleartext secret comparison");
    expect(file.exemptedChecks ?? []).toEqual([]);
    expect(file.passed).toBe(false);
  });

  it("still passes a plain source file that has no crown-jewel defect", () => {
    const source = [
      "let quotaSlot = 0;",
      "function reconcileQuotaHelper(v) { quotaSlot = quotaSlot + v; return quotaSlot; }",
      "export function entryQuotaGate(v) {",
      "  if (Math.imul(quotaSlot, 3) >= 0) rejectIfNegative(v);",
      "  return reconcileQuotaHelper(v) > 0 ? 1 : 0;",
      "}",
      "function rejectIfNegative(v) { if (v < 0) throw new Error('negative'); }",
    ].join("\n");
    const report = verifyWeaveTarget(writeCase(source), { strict: true });
    const crown = report.files[0]!.checks.find((c) => c.id === "crown-jewel-entanglement")!;
    expect(crown.passed).toBe(true);
  });
});

describe("verify-weave --strict flag", () => {
  const originalLog = console.log;
  let stdout: string[] = [];
  afterEach(() => { console.log = originalLog; });

  async function crownJewelPassed(args: string[]): Promise<boolean> {
    stdout = [];
    console.log = (...parts: unknown[]) => stdout.push(parts.map(String).join(" "));
    try {
      await runCli(args);
    } finally {
      console.log = originalLog;
    }
    const report = JSON.parse(stdout.join("\n")) as {
      files: { checks: { id: string; passed: boolean }[] }[];
    };
    return report.files[0]!.checks.find((c) => c.id === "crown-jewel-entanglement")!.passed;
  }

  it("passes the crown-jewel check by default and fails it with --strict", async () => {
    const file = writeCase(postHardenShapedSource());
    expect(await crownJewelPassed(["verify-weave", file, "--json"])).toBe(true);
    expect(await crownJewelPassed(["verify-weave", file, "--json", "--strict"])).toBe(false);
  });
});

describe("bla_verify_weave MCP strict mode", () => {
  async function mcpCrownJewelPassed(args: Record<string, unknown>): Promise<boolean> {
    const res = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "bla_verify_weave", arguments: args },
    });
    expect(res?.error).toBeUndefined();
    const result = res!.result as {
      structuredContent: { files: { checks: { id: string; passed: boolean }[] }[] };
    };
    return result.structuredContent.files[0]!.checks.find(
      (c) => c.id === "crown-jewel-entanglement",
    )!.passed;
  }

  it("keeps the default exemption and fails the crown-jewel check when strict is true", async () => {
    const file = writeCase(postHardenShapedSource());
    expect(await mcpCrownJewelPassed({ path: file })).toBe(true);
    expect(await mcpCrownJewelPassed({ path: file, strict: true })).toBe(false);
  });
});
