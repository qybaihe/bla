import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { loadBlaConfig } from "../src/core/config.js";

/**
 * A project config travels with the repository, so it is untrusted relative to
 * the operator's machine. `output` is already confined to the config's own
 * directory; `input` is not, and when no positional target is given it becomes
 * the target of `protect` / `defend` / `audit` / `lint` / `harden`. A cloned
 * repository could then point BLA at an out-of-project artifact and have its
 * hardened twin written into the repository. The explicit positional target
 * remains the operator's escape hatch, so confining the config value is safe.
 */
describe("config input containment", () => {
  const dirs: string[] = [];
  const makeDir = (): string => {
    const dir = mkdtempSync(join(tmpdir(), "bla-config-input-"));
    dirs.push(dir);
    return dir;
  };
  afterEach(() => {
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  it("refuses a config-supplied input outside the project", () => {
    const dir = makeDir();
    writeFileSync(join(dir, ".blarc"), JSON.stringify({ input: "../outside/app.js" }));
    expect(() => loadBlaConfig(dir)).toThrow(/input.*must stay inside/i);
  });

  it("accepts a config-supplied input inside the project", () => {
    const dir = makeDir();
    writeFileSync(join(dir, ".blarc"), JSON.stringify({ input: "./dist" }));
    expect(loadBlaConfig(dir).config.input).toBe("./dist");
  });

  it("accepts the project root itself as the input", () => {
    const dir = makeDir();
    writeFileSync(join(dir, ".blarc"), JSON.stringify({ input: "." }));
    expect(loadBlaConfig(dir).config.input).toBe(".");
  });
});