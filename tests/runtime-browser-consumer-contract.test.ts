import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import vm from "node:vm";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const BROWSER_BUNDLE = `
globalThis.__blaBrowserProbe = String(document.title) + ":" + String(window.name);
`;

describe("hardened browser bundle contract", () => {
  it("runs without Node globals and keeps its original side effect", () => {
    const dir = tempDir("bla-browser-contract-");
    const input = join(dir, "bundle.js");
    const output = join(dir, "bundle.shielded.js");
    writeFileSync(input, BROWSER_BUNDLE, "utf8");

    protectTarget({
      inputPath: input,
      outputPath: output,
      intensity: "balanced",
      seed: "browser-contract",
    });

    const code = readFileSync(output, "utf8");
    // The runtime shield is what reaches for process/inspector; prove it is present
    // so the vm run actually exercises the guarded browser path.
    expect(code).toMatch(/__playwright|_frida_/);

    const sandbox: Record<string, unknown> = {
      document: { title: "ready" },
      window: { name: "frame" },
      console,
    };
    vm.runInNewContext(code, sandbox, { timeout: 5_000 });
    expect(sandbox.__blaBrowserProbe).toBe("ready:frame");
  });
});