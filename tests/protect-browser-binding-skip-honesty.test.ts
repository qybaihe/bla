import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";

/**
 * When an artifact is classified as a browser bundle, `protect` correctly
 * refuses to inject a Node integrity binding. The defect was that it did so
 * silently: `--self-seal` / `--sidecar-entangle` printed success with no signal
 * that the requested binding was dropped. The project-level harden path already
 * reports the same skip as `integrityBindingSkipped`; the single-file path must
 * report it too.
 */
describe("browser-bundle binding skip honesty", () => {
  const dirs: string[] = [];
  const makeDir = (): string => {
    const dir = mkdtempSync(join(tmpdir(), "bla-browser-skip-"));
    dirs.push(dir);
    return dir;
  };
  afterEach(() => {
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  it("reports a requested self-seal binding dropped for a browser bundle", () => {
    const dir = makeDir();
    writeFileSync(
      join(dir, "index.html"),
      '<!doctype html><html><body><script src="app.js"></script></body></html>',
      "utf8",
    );
    writeFileSync(
      join(dir, "app.js"),
      "export function boot() { return 1; }\nboot();\n",
      "utf8",
    );
    const result = protectTarget({
      inputPath: join(dir, "app.js"),
      outputPath: join(dir, "app.shielded.js"),
      selfSeal: true,
      intensity: "balanced",
      seed: "browser-skip-1",
    });
    expect(
      (result.protectionWarnings ?? []).some((w) => /browser bundle/i.test(w)),
    ).toBe(true);
    expect(result.selfSeal).toBeUndefined();
  });
});