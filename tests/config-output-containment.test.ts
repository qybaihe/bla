import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { loadBlaConfig } from "../src/core/config.js";

/**
 * A config file travels with the repository. `protect` and `defend` use its
 * `output` as the destination for the hardened artifact, so an escaping value
 * would let a cloned repository overwrite any file the operator can write.
 */
const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function projectWithConfig(config: unknown): string {
  const dir = tempDir("bla-config-out-");
  writeFileSync(join(dir, "bla.config.json"), JSON.stringify(config), "utf8");
  return dir;
}

describe("config-supplied output stays inside the project", () => {
  it("rejects a relative path that escapes the config directory", () => {
    const dir = projectWithConfig({ input: "./dist", output: "../outside/evil.js" });
    expect(() => loadBlaConfig(dir)).toThrow(/must stay inside/);
  });

  it("rejects an absolute path outside the config directory", () => {
    const outside = join(tempDir("bla-config-target-"), "victim.js");
    const dir = projectWithConfig({ input: "./dist", output: outside });
    expect(() => loadBlaConfig(dir)).toThrow(/must stay inside/);
  });

  it("rejects the same escape from the package.json bla field", () => {
    const dir = tempDir("bla-config-pkg-");
    writeFileSync(
      join(dir, "package.json"),
      JSON.stringify({ name: "pkg", version: "1.0.0", bla: { input: "./dist", output: "../../evil.js" } }),
      "utf8",
    );
    expect(() => loadBlaConfig(dir)).toThrow(/must stay inside/);
  });

  it("still accepts a destination inside the project", () => {
    const dir = projectWithConfig({ input: "./dist", output: "hardened/app.js" });
    mkdirSync(join(dir, "hardened"), { recursive: true });
    const loaded = loadBlaConfig(dir);
    expect(loaded.config.output).toBe("hardened/app.js");
    expect(loaded.sourcePath).toBe(join(dir, "bla.config.json"));
  });

  it("still accepts a config with no output at all", () => {
    const dir = projectWithConfig({ input: "./dist", intensity: "balanced" });
    expect(loadBlaConfig(dir).config.output).toBeUndefined();
  });
});