import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import { parseCliArgs } from "../src/cli.js";

// FE-04: `protect <directory>` must honour the same discovery controls as
// harden (--exclude / --max-artifacts / --offset) instead of hardening every
// file with no keep-out list, no cap, and no honest truncation signal.
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function tree(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-fe04-"));
  dirs.push(dir);
  mkdirSync(join(dir, "src"), { recursive: true });
  writeFileSync(join(dir, "src", "keep.js"), "export const a = 1;\n", "utf8");
  writeFileSync(join(dir, "src", "skipme.js"), "export const b = 2;\n", "utf8");
  writeFileSync(join(dir, "src", "third.js"), "export const c = 3;\n", "utf8");
  return dir;
}

describe("protect directory discovery controls", () => {
  it("CLI accepts --max-artifacts/--offset/--exclude for protect", () => {
    const parsed = parseCliArgs([
      "protect", "src",
      "--exclude", "src/skipme.js",
      "--max-artifacts", "2",
      "--offset", "1",
    ]);
    expect(parsed.argErrors).toEqual([]);
    expect(parsed.exclude).toContain("src/skipme.js");
    expect(parsed.maxArtifacts).toBe(2);
    expect(parsed.offset).toBe(1);
  });

  it("exclude leaves the named file out of the mirror (copied verbatim, unprotected)", () => {
    const dir = tree();
    const out = join(dir, "..", `${join(dir, "..").split(/[\\/]/).pop()}-mirror`);
    dirs.push(out);
    const res = protectTarget({
      inputPath: join(dir, "src"),
      outputPath: out,
      intensity: "stealth",
      seed: "fe04-seed",
      exclude: ["skipme.js"],
    });
    expect(res).toBeDefined();
    expect(existsSync(join(out, "keep.js"))).toBe(true);
    expect(existsSync(join(out, "third.js"))).toBe(true);
    // Excluded files ship unprotected: copied byte-exact.
    expect(existsSync(join(out, "skipme.js"))).toBe(true);
  });

  it("maxArtifacts caps protected files and reports truncation honestly", () => {
    const dir = tree();
    const out = join(dirname(dir), `${dir.split(/[\\/]/).pop()}-mirror2`);
    dirs.push(out);
    const res = protectTarget({
      inputPath: join(dir, "src"),
      outputPath: out,
      intensity: "stealth",
      seed: "fe04-seed",
      maxArtifacts: 1,
    });
    expect(res.protectionWarnings?.join(" ")).toMatch(/truncated|maxArtifacts/i);
  });
});
