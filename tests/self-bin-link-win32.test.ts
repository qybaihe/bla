import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { linkSelfBins } from "../scripts/self-bin-link.mjs";

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function fixture(): { root: string; binDir: string; cliPath: string } {
  const root = mkdtempSync(join(tmpdir(), "bla-self-bin-"));
  tempDirs.push(root);
  mkdirSync(join(root, "node_modules"));
  mkdirSync(join(root, "dist"));
  const cliPath = join(root, "dist", "cli.js");
  writeFileSync(cliPath, "#!/usr/bin/env node\n", "utf8");
  return { root, binDir: join(root, "node_modules", ".bin"), cliPath };
}

describe("self-bin linking on Windows", () => {
  it("never overwrites another package's .cmd shim", () => {
    const { root, binDir, cliPath } = fixture();
    mkdirSync(binDir, { recursive: true });
    const foreign = "@echo off\r\nother-cli.cmd %*\r\n";
    writeFileSync(join(binDir, "bla.cmd"), foreign, "utf8");
    const warnings: string[] = [];

    const linked = linkSelfBins({
      root,
      binDir,
      cliPath,
      platform: "win32",
      binNames: ["bla"],
      warn: (message: string) => warnings.push(message),
    });

    expect(linked).toBe(0);
    expect(readFileSync(join(binDir, "bla.cmd"), "utf8")).toBe(foreign);
    expect(warnings.join("\n")).toMatch(/left .* alone/);
  });

  it("creates the .cmd shim when the name is free", () => {
    const { root, binDir, cliPath } = fixture();

    const linked = linkSelfBins({
      root,
      binDir,
      cliPath,
      platform: "win32",
      binNames: ["bla"],
      warn: () => {},
    });

    expect(linked).toBe(1);
    expect(existsSync(join(binDir, "bla.cmd"))).toBe(true);
    expect(readFileSync(join(binDir, "bla.cmd"), "utf8")).toContain("dist\\cli.js");
  });

  it("leaves a symlinked .cmd alone instead of writing through the link", () => {
    const { root, binDir, cliPath } = fixture();
    mkdirSync(binDir, { recursive: true });
    const victim = join(root, "victim.txt");
    writeFileSync(victim, "do not touch", "utf8");
    const cmdPath = join(binDir, "bla.cmd");
    try {
      symlinkSync(victim, cmdPath);
    } catch {
      return; // symlink creation not permitted on this host
    }
    const warnings: string[] = [];

    const linked = linkSelfBins({
      root,
      binDir,
      cliPath,
      platform: "win32",
      binNames: ["bla"],
      warn: (message: string) => warnings.push(message),
    });

    expect(linked).toBe(0);
    expect(readFileSync(victim, "utf8")).toBe("do not touch");
    expect(warnings.join("\n")).toMatch(/left .* alone|symlink/i);
  });
});
