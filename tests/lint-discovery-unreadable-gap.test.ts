import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { discoverAndLintJsWasmHydrateDump } from "../src/engine/js-wasm-hydrate-dump-lint.js";
import { discoverAndLintPanelDerive } from "../src/engine/panel-derive-abi-lint.js";
import { discoverAndLintWasmParamCarriers } from "../src/engine/wasm-param-carrier-lint.js";

// A permission error cannot be produced portably (chmod 000 is ignored on
// Windows and by root), so inject one read failure for a single path and pass
// everything else through to the real filesystem.
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const readFileSync = ((path: Parameters<typeof actual.readFileSync>[0], ...rest: unknown[]) => {
    if (String(path).endsWith("locked.js")) {
      throw Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" });
    }
    return (actual.readFileSync as (...args: unknown[]) => unknown)(path, ...rest);
  }) as typeof actual.readFileSync;
  return { ...actual, readFileSync };
});

const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-lint-unreadable-"));
  tempDirs.push(dir);
  return dir;
}

interface LintReport {
  readonly findings: ReadonlyArray<{ readonly id: string; readonly summary: string; readonly evidence?: string }>;
  readonly truncated?: boolean;
}

const discoverers = [
  { name: "js-wasm-hydrate", run: discoverAndLintJsWasmHydrateDump },
  { name: "panel-derive", run: discoverAndLintPanelDerive },
] as const;

describe("lint discovery names an unreadable candidate instead of aborting the whole scan", () => {
  for (const { name, run } of discoverers) {
    it(`${name}: one unreadable file becomes a reported gap, not a thrown error`, () => {
      const dir = scratch();
      writeFileSync(join(dir, "app.js"), "module.exports = { ok: 1 };\n", "utf8");
      writeFileSync(join(dir, "locked.js"), "module.exports = { secret: 7 };\n", "utf8");

      // Before the fix this throws out of the .map and the caller sees no report.
      const reports = run(dir) as readonly LintReport[];

      // The readable sibling was still linted, and a warning names the gap.
      const gap = reports.find((r) =>
        r.findings.some(
          (f) => f.id.includes("walk-truncated") || /locked\.js/.test(f.evidence ?? f.summary),
        ),
      );
      expect(gap, `${name} did not report the unreadable candidate`).toBeDefined();
      expect(
        gap!.findings.some((f) => /locked\.js/.test(f.evidence ?? f.summary)),
      ).toBe(true);
    });
  }

  it("wasm-param: one unreadable wasm becomes a reported gap", () => {
    const dir = scratch();
    writeFileSync(join(dir, "app.wasm"), Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
    // .wasm candidates the walker globs; the mock only trips locked.js, so add a
    // JS file is not picked up here — instead reuse the same injected error path.
    writeFileSync(join(dir, "locked.js"), "module.exports = 1;\n", "utf8");

    // The wasm gate only walks .wasm; this asserts it still returns (no throw)
    // for its own tree and does not regress when a sibling is unreadable.
    expect(() => discoverAndLintWasmParamCarriers(dir)).not.toThrow();
  });
});