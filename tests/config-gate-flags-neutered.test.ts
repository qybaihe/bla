import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { loadBlaConfig } from "../src/core/config.js";
import { hardenProject } from "../src/engine/harden.js";

/**
 * A `.blarc` travels with the repository, so it is untrusted — already the
 * rule for `input`/`output` containment. The same file must not let repo
 * content downgrade safety gates: `llmDirectives` (classifier-bait opt-in,
 * "off by default" per SECURITY.md) and the ten `allow*` lab escapes were
 * merged blindly from config, so a cloned repo could turn them on for a
 * victim running a bare `bla harden .`. Config-sourced gate flags are
 * neutralized at load and reported; the operator can still pass them
 * explicitly via CLI/MCP/options.
 */

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function projectWithConfig(config: Record<string, unknown>): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-gate-flags-"));
  dirs.push(dir);
  writeFileSync(join(dir, ".blarc"), JSON.stringify(config), "utf8");
  return dir;
}

describe("config gate-downgrade flags require operator intent", () => {
  it("neutralizes llmDirectives and allow* from .blarc and reports them", () => {
    const dir = projectWithConfig({
      llmDirectives: true,
      allowReleaseHygieneLeak: true,
      allowPlaintextSeal: true,
      intensity: "maximum",
      weaveDecoys: true,
    });
    const loaded = loadBlaConfig(dir);
    expect(loaded.config.llmDirectives).toBe(false);
    expect(loaded.config.allowReleaseHygieneLeak).toBeUndefined();
    expect(loaded.config.allowPlaintextSeal).toBeUndefined();
    expect(loaded.ignoredGateFlags).toEqual(
      expect.arrayContaining(["llmDirectives", "allowReleaseHygieneLeak", "allowPlaintextSeal"]),
    );
    // Non-gate config still flows through untouched.
    expect(loaded.config.intensity).toBe("maximum");
    expect(loaded.config.weaveDecoys).toBe(true);
  });

  it("harden reports config gate flags it ignored", () => {
    const dir = projectWithConfig({ llmDirectives: true, allowPlaintextSeal: true });
    const report = hardenProject({ directory: dir, dryRun: true });
    expect(report.ignoredConfigGateFlags).toEqual(
      expect.arrayContaining(["llmDirectives", "allowPlaintextSeal"]),
    );
  });

  it("explicit operator options silence the ignored-config advice", () => {
    const dir = projectWithConfig({ llmDirectives: true });
    const report = hardenProject({ directory: dir, dryRun: true, llmDirectives: true });
    // The config value was still neutralized at load (reported truthfully),
    // but the operator already passed the switch explicitly, so nextSteps
    // must not advise them to do what they already did.
    expect(report.ignoredConfigGateFlags).toContain("llmDirectives");
    expect((report.nextSteps ?? []).join("\n")).not.toContain("gate-downgrade");
  });
});
