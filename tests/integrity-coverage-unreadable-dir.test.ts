import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { discoverAndLintIntegrityCoverage } from "../src/engine/integrity-coverage.js";
import { scanPackagingGates } from "../src/engine/packaging-gates.js";
import { handleMcpRequest } from "../src/mcp/server.js";

/**
 * A directory the discoverer cannot list used to be skipped silently and treated
 * as empty, so an incomplete scan read as a clean one. `onUnreadableDirectory`
 * names the hole, and both `bla lint` (`coverage`) and `bla_lint_integrity_coverage`
 * surface the incomplete inventory without refusing a tree that has no failing matrix.
 */

const scratch = mkdtempSync(join(tmpdir(), "bla-ic-unreadable-"));
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

describe("integrity-coverage unreadable-directory reporting", () => {
  it("reports a path it cannot list through the optional callback", () => {
    const file = join(scratch, "not-a-directory.json");
    writeFileSync(file, "{}", "utf8");

    const unreadable: string[] = [];
    const reports = discoverAndLintIntegrityCoverage(file, {
      onUnreadableDirectory: (path) => unreadable.push(path),
    });

    expect(reports).toHaveLength(0);
    expect(unreadable).toHaveLength(1);
    expect(unreadable[0]).toBe(file);
  });

  it("reports nothing for a readable empty tree", () => {
    const unreadable: string[] = [];
    const reports = discoverAndLintIntegrityCoverage(scratch, {
      onUnreadableDirectory: (path) => unreadable.push(path),
    });
    expect(Array.isArray(reports)).toBe(true);
    expect(unreadable).toHaveLength(0);
  });

  it("marks the integrity-coverage gate truncated when its root listing fails", () => {
    const root = mkdtempSync(join(scratch, "tree-"));
    const blocker = join(root, "blocked");
    writeFileSync(blocker, "not a directory\n", "utf8");
    // Pointing discovery at a regular file fails `readdirSync` with ENOTDIR on
    // every platform (chmod-based unreadable dirs do not fail for root/Windows).
    const report = scanPackagingGates({ directory: blocker, intensity: "bankrupt" });
    const entry = report.coverage.find((c) => c.gate === "integrity-coverage");
    const finding = report.findings.find((f) => f.gate === "integrity-coverage");
    expect(entry?.truncated).toBe(true);
    expect(finding?.shouldRefuseBankrupt).toBe(false);
    expect(finding?.remediationRecipe).toMatch(/listable|unreadable/i);
    expect(report.blocking.some((b) => b.gate === "integrity-coverage")).toBe(false);
    rmSync(root, { recursive: true, force: true });
  });

  it("surfaces unreadable paths in MCP bla_lint_integrity_coverage", async () => {
    const file = join(scratch, "mcp-not-a-dir.json");
    writeFileSync(file, "{}\n", "utf8");
    const response = (await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "bla_lint_integrity_coverage", arguments: { path: file } },
    })) as { result: { content: Array<{ text: string }> } };
    const payload = JSON.parse(response.result.content[0]!.text) as {
      truncated?: boolean;
      unreadableDirectories?: string[];
      shouldRefuseBankrupt: boolean;
    };
    expect(payload.truncated).toBe(true);
    expect(payload.unreadableDirectories).toEqual([file]);
    expect(payload.shouldRefuseBankrupt).toBe(false);
  });
});
