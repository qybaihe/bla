import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";

// Dynamically imported so the test exists (and fails) before the helper module.
async function loadHelper(): Promise<{ npmInvocation: (args: string[]) => { command: string; args: string[] } }> {
  // @ts-expect-error .mjs helper ships no type declarations
  return await import("../scripts/crackme/npm-run.mjs");
}

describe("crackme npm invocation avoids a shell", () => {
  it("invokes npm-cli.js through process.execPath", async () => {
    const { npmInvocation } = await loadHelper();
    const invocation = npmInvocation(["run", "build"]);
    expect(invocation.command).toBe(process.execPath);
    expect(invocation.args[0]).toMatch(/npm-cli\.js$/);
    expect(invocation.args.slice(1)).toEqual(["run", "build"]);
  });

  it("runs npm without shell interpolation", async () => {
    const { npmInvocation } = await loadHelper();
    const invocation = npmInvocation(["--version"]);
    const out = execFileSync(invocation.command, invocation.args, {
      encoding: "utf8",
      timeout: 30000,
    });
    expect(out.trim()).toMatch(/^\d+\.\d+\.\d+/);
  });

  it("no crackme helper calls execFileSync with npm.cmd and shell: true", async () => {
    const { readFileSync } = await import("node:fs");
    for (const rel of ["lib.mjs", "v8-lib.mjs", "v9-lib.mjs"]) {
      const source = readFileSync(new URL(`../scripts/crackme/${rel}`, import.meta.url), "utf8");
      expect(source, rel).not.toMatch(/shell:\s*process\.platform\s*===\s*"win32"/);
      expect(source, rel).not.toMatch(/"npm\.cmd"/);
    }
  });
});
