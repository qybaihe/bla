import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";

/**
 * The JS shield reports `renameSkippedBindings` — non-exported locals the
 * renamer deliberately pinned (direct eval, `with`, scope-model
 * disagreements) so their names survive verbatim in the output. Every
 * protector call site dropped the field, so `protect`/`defend` reports
 * implied a full rename for files where identifiers visibly survived.
 * Surface it through the existing `protectionWarnings` channel, the same
 * one the browser-binding skip already uses.
 */
describe("protector surfaces shield rename skips", () => {
  const dirs: string[] = [];
  const makeDir = (): string => {
    const dir = mkdtempSync(join(tmpdir(), "bla-rename-skip-"));
    dirs.push(dir);
    return dir;
  };
  afterEach(() => {
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  it("names an eval-visible binding that kept its name", () => {
    const dir = makeDir();
    const input = join(dir, "gate.js");
    writeFileSync(
      input,
      [
        "export function greet(name) {",
        "  const secretWord = 'hi ' + name;",
        "  return eval('secretWord');",
        "}",
        "",
      ].join("\n"),
      "utf8",
    );
    const result = protectTarget({
      inputPath: input,
      outputPath: join(dir, "gate.shielded.js"),
      intensity: "balanced",
      seed: "rename-skip-protect",
    });
    expect(
      (result.protectionWarnings ?? []).some(
        (w) => /secretWord/.test(w) && /not renamed|kept|survived/i.test(w),
      ),
    ).toBe(true);
  });

  it("stays silent about renames for a clean file", () => {
    const dir = makeDir();
    const input = join(dir, "clean.js");
    writeFileSync(
      input,
      "export function greet(name) { return 'hi ' + name; }\n",
      "utf8",
    );
    const result = protectTarget({
      inputPath: input,
      outputPath: join(dir, "clean.shielded.js"),
      intensity: "balanced",
      seed: "rename-skip-clean",
    });
    expect(
      (result.protectionWarnings ?? []).some((w) => /not renamed/i.test(w)),
    ).toBe(false);
  });
});
