import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { discoverAndLintJsAesUnwrap } from "../src/engine/js-aes-unwrap-lint.js";
import { discoverAndLintJsWasmHydrateDump } from "../src/engine/js-wasm-hydrate-dump-lint.js";
import { discoverAndLintPanelDerive } from "../src/engine/panel-derive-abi-lint.js";
import { discoverAndLintWasmParamCarriers } from "../src/engine/wasm-param-carrier-lint.js";

// A permission error cannot be produced portably (chmod 000 is ignored on
// Windows and by root), so inject one read failure for a single path and pass
// everything else through to the real filesystem. Two gates read through
// `readFileSync` and two through a bounded `openSync`/`readSync` descriptor, so
// both entry points must fail for the locked name.
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const isLocked = (path: unknown): boolean => {
    const name = String(path);
    return name.endsWith("locked.js") || name.endsWith("locked.wasm");
  };
  const denied = () =>
    Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" });
  const readFileSync = ((path: Parameters<typeof actual.readFileSync>[0], ...rest: unknown[]) => {
    if (isLocked(path)) throw denied();
    return (actual.readFileSync as (...args: unknown[]) => unknown)(path, ...rest);
  }) as typeof actual.readFileSync;
  const openSync = ((path: Parameters<typeof actual.openSync>[0], ...rest: unknown[]) => {
    if (isLocked(path)) throw denied();
    return (actual.openSync as (...args: unknown[]) => number)(path, ...rest);
  }) as typeof actual.openSync;
  return { ...actual, readFileSync, openSync };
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
  readonly path: string;
  readonly findings: ReadonlyArray<{ readonly id: string; readonly summary: string; readonly evidence?: string }>;
  readonly truncated?: boolean;
}

const discoverers = [
  { name: "js-aes-unwrap", run: discoverAndLintJsAesUnwrap },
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
      expect(reports.some((r) => r.path === join(dir, "app.js"))).toBe(true);
      const gap = reports.find((r) =>
        r.findings.some(
          (f) => f.id.includes("walk-truncated") || /locked\.js/.test(f.evidence ?? f.summary),
        ),
      );
      expect(gap, `${name} did not report the unreadable candidate`).toBeDefined();
      expect(gap!.truncated).toBe(true);
      expect(
        gap!.findings.some((f) => /locked\.js/.test(f.evidence ?? f.summary)),
      ).toBe(true);
    });
  }

  it("wasm-param: one unreadable wasm becomes a reported gap, not a thrown error", () => {
    const dir = scratch();
    const header = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
    writeFileSync(join(dir, "app.wasm"), header);
    writeFileSync(join(dir, "locked.wasm"), header);

    const reports = discoverAndLintWasmParamCarriers(dir) as readonly LintReport[];

    expect(reports.some((r) => r.path === join(dir, "app.wasm"))).toBe(true);
    const gap = reports.find((r) =>
      r.findings.some((f) => f.id === "clear-wasm-walk-truncated"),
    );
    expect(gap).toBeDefined();
    expect(gap!.truncated).toBe(true);
    expect(
      gap!.findings.some((f) => /locked\.wasm/.test(f.evidence ?? f.summary)),
    ).toBe(true);
  });
});
