import { closeSync, ftruncateSync, mkdtempSync, openSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { runCli } from "../src/cli.js";
import {
  discoverAndLintLaneIndependence,
  lintLaneIndependenceFile,
} from "../src/engine/lane-independence-lint.js";
import {
  discoverAndLintPlaintextSecrets,
  lintPlaintextSecretsFile,
} from "../src/engine/plaintext-secret-lint.js";
import {
  discoverAndLintJsWasmHydrateDump,
  lintJsWasmHydrateDumpFile,
} from "../src/engine/js-wasm-hydrate-dump-lint.js";
import {
  discoverAndLintPanelDerive,
  lintPanelDeriveAbiFile,
} from "../src/engine/panel-derive-abi-lint.js";
import { scanPackagingGates } from "../src/engine/packaging-gates.js";
import { handleMcpRequest } from "../src/mcp/server.js";

/** Far past any sane read ceiling; sparse on disk, never materialised in memory. */
const OVERSIZED_BYTES = 64 * 1024 * 1024;

function sparseFile(dir: string, name: string, bytes: number): string {
  const path = join(dir, name);
  const fd = openSync(path, "w");
  try {
    ftruncateSync(fd, bytes);
  } finally {
    closeSync(fd);
  }
  return path;
}

/**
 * A lint is a refuse gate, so a target it never read must not come back looking
 * clean. These wrappers used to `readFileSync` the whole file before applying
 * their scan window, so naming a multi-GB file (CLI or MCP) allocated it first.
 */
describe("lint file read ceilings", () => {
  it("reports an oversized lane-independence target instead of reading it whole", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-lane-cap-"));
    const big = sparseFile(dir, "bundle.js", OVERSIZED_BYTES);
    try {
      const report = lintLaneIndependenceFile(big);
      expect(report.findings.map((finding) => finding.id)).toContain("lane-input-oversized");
      expect(report.truncated).toBe(true);
      expect(report.scannedChars).toBe(0);
      expect(report.oneLineAdvice).toMatch(/did not inspect/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reports an oversized plaintext-secret target instead of reading it whole", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-plaintext-cap-"));
    const big = sparseFile(dir, "panel.html", OVERSIZED_BYTES);
    try {
      const report = lintPlaintextSecretsFile(big);
      expect(report.findings.map((finding) => finding.id)).toContain("plaintext-input-oversized");
      expect(report.looksExposed).toBe(false);
      expect(report.shouldRefuseBankrupt).toBe(false);
      expect(report.oneLineAdvice).toMatch(/did not inspect/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("still lints an ordinary file with no oversized finding", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-lint-small-"));
    const small = join(dir, "gate.js");
    writeFileSync(small, "export function unlock(k) { return k === 'A' || k === 'B'; }\n", "utf8");
    try {
      const lane = lintLaneIndependenceFile(small);
      expect(lane.findings.map((finding) => finding.id)).not.toContain("lane-input-oversized");
      const plaintext = lintPlaintextSecretsFile(small);
      expect(plaintext.findings.map((finding) => finding.id)).not.toContain(
        "plaintext-input-oversized",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("bounds files reached through directory discovery too", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-lint-walk-cap-"));
    sparseFile(dir, "gate.js", OVERSIZED_BYTES);
    try {
      const lanes = discoverAndLintLaneIndependence(dir);
      expect(lanes.flatMap((r) => r.findings.map((f) => f.id))).toContain("lane-input-oversized");
      const plaintext = discoverAndLintPlaintextSecrets(dir, { scanAllFiles: true });
      expect(plaintext.flatMap((r) => r.findings.map((f) => f.id))).toContain(
        "plaintext-input-oversized",
      );
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("bounds bla lint-lanes and MCP bla_lint_lanes through the same wrapper", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-lint-cli-cap-"));
    const big = sparseFile(dir, "gate.js", OVERSIZED_BYTES);
    try {
      const lines: string[] = [];
      const origLog = console.log;
      console.log = (...args: unknown[]) => {
        lines.push(args.map(String).join(" "));
      };
      let exit: number;
      try {
        exit = await runCli(["lint-lanes", big, "--json"]);
      } finally {
        console.log = origLog;
      }
      expect(exit).toBe(0);
      const cliReport = JSON.parse(lines.join("\n")) as {
        truncated: boolean;
        findings: ReadonlyArray<{ id: string }>;
      };
      expect(cliReport.truncated).toBe(true);
      expect(cliReport.findings.map((f) => f.id)).toContain("lane-input-oversized");

      const res = await handleMcpRequest({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "bla_lint_lanes", arguments: { path: big } },
      });
      expect(res?.error).toBeUndefined();
      const mcpReport = (res!.result as { structuredContent: { findings: ReadonlyArray<{ id: string }> } })
        .structuredContent;
      expect(mcpReport.findings.map((f) => f.id)).toContain("lane-input-oversized");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a non-regular file without opening it", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-lint-nonregular-"));
    try {
      expect(() => lintLaneIndependenceFile(dir)).toThrow(/not a regular file/);
      expect(() => lintPlaintextSecretsFile(dir)).toThrow(/not a regular file/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reports an oversized hydrate-dump target instead of reading it whole", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-hydrate-cap-"));
    const big = sparseFile(dir, "hydrate.js", OVERSIZED_BYTES);
    try {
      const report = lintJsWasmHydrateDumpFile(big);
      expect(report.findings.map((finding) => finding.id)).toContain(
        "js-wasm-hydrate-dump-input-oversized",
      );
      expect(report.truncated).toBe(true);
      expect(report.sha256Prefix).toBe("");
      expect(report.looksExposed).toBe(false);
      expect(report.oneLineAdvice).toMatch(/did not inspect/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("reports an oversized panel-derive target instead of reading it whole", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-panel-cap-"));
    const big = sparseFile(dir, "panel.js", OVERSIZED_BYTES);
    try {
      const report = lintPanelDeriveAbiFile(big);
      expect(report.findings.map((finding) => finding.id)).toContain(
        "panel-derive-input-oversized",
      );
      expect(report.truncated).toBe(true);
      expect(report.looksExposed).toBe(false);
      expect(report.oneLineAdvice).toMatch(/did not inspect/i);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("bounds hydrate-dump and panel-derive files reached through discovery too", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-hydrate-panel-walk-cap-"));
    const big = sparseFile(dir, "gate.js", OVERSIZED_BYTES);
    try {
      expect(
        discoverAndLintJsWasmHydrateDump(dir).flatMap((r) => r.findings.map((f) => f.id)),
      ).toContain("js-wasm-hydrate-dump-input-oversized");
      expect(
        discoverAndLintPanelDerive(dir).flatMap((r) => r.findings.map((f) => f.id)),
      ).toContain("panel-derive-input-oversized");

      for (const target of [dir, big]) {
        const gates = scanPackagingGates({ directory: target, intensity: "bankrupt" });
        for (const gate of ["js-wasm-hydrate-dump", "panel-derive"] as const) {
          expect(gates.coverage.find((c) => c.gate === gate)?.truncated, `${target} ${gate}`).toBe(true);
          expect(gates.findings.some((f) => f.gate === gate), `${target} ${gate} finding`).toBe(true);
          expect(gates.blocking.some((f) => f.gate === gate)).toBe(false);
        }
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
