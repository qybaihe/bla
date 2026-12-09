import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverAndLintJsAesUnwrap } from "../src/engine/js-aes-unwrap-lint.js";
import { discoverAndLintJsWasmHydrateDump } from "../src/engine/js-wasm-hydrate-dump-lint.js";
import { discoverAndLintPanelDerive } from "../src/engine/panel-derive-abi-lint.js";

/**
 * The refuse-gate discovery walks cap the number of candidates they lint. When a
 * tree has more candidates than the cap, `scanPackagingGates` used to drop the
 * resulting empty report and call the gate clean for a tree it never finished
 * walking. These gates must instead name the cut-off (mirroring the seal and
 * lane gates), and a tree under the cap must stay quiet.
 */

const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function makeDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-walk-honesty-"));
  tempDirs.push(dir);
  return dir;
}

/** Plain JS module with no footgun — the gate must not report the file itself. */
function cleanModule(name: string): string {
  return `export function ${name}(x) { return x + 1; }\n`;
}

function writeMany(dir: string, count: number): void {
  for (let i = 0; i < count; i++) {
    writeFileSync(join(dir, `mod${String(i).padStart(3, "0")}.js`), cleanModule(`f${i}`), "utf8");
  }
}

function idsOf(reports: readonly { findings: readonly { id: string }[] }[]): string[] {
  return reports.flatMap((r) => r.findings.map((f) => f.id));
}

describe("refuse-gate discovery walk honesty", () => {
  it("js-aes-unwrap names a file-cap cut-off instead of reporting clean", () => {
    const over = makeDir();
    writeMany(over, 60); // > MAX_JS_FILES (48)
    expect(idsOf(discoverAndLintJsAesUnwrap(over))).toContain("js-aes-walk-truncated");

    const under = makeDir();
    writeMany(under, 5);
    expect(idsOf(discoverAndLintJsAesUnwrap(under))).not.toContain("js-aes-walk-truncated");
  });

  it("js-wasm-hydrate-dump names a file-cap cut-off instead of reporting clean", () => {
    const over = makeDir();
    writeMany(over, 60);
    expect(idsOf(discoverAndLintJsWasmHydrateDump(over))).toContain("js-wasm-walk-truncated");

    const under = makeDir();
    writeMany(under, 5);
    expect(idsOf(discoverAndLintJsWasmHydrateDump(under))).not.toContain("js-wasm-walk-truncated");
  });

  it("panel-derive names a file-cap cut-off instead of reporting clean", () => {
    const over = makeDir();
    writeMany(over, 80); // > PANEL_MAX_FILES (64)
    expect(idsOf(discoverAndLintPanelDerive(over))).toContain("panel-derive-walk-truncated");

    const under = makeDir();
    writeMany(under, 5);
    expect(idsOf(discoverAndLintPanelDerive(under))).not.toContain("panel-derive-walk-truncated");
  });

  it("the truncation entry never refuses a harden on its own", () => {
    const over = makeDir();
    writeMany(over, 60);
    const reports = discoverAndLintJsAesUnwrap(over);
    const gap = reports.find((r) => r.findings.some((f) => f.id === "js-aes-walk-truncated"));
    expect(gap?.shouldRefuseBankrupt).toBe(false);
    expect(gap?.truncated).toBe(true);
  });
});