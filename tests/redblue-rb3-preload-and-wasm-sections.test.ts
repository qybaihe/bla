import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";
import { protectTarget } from "../src/engine/protector.js";
import { inspectWasmBinary, protectWasmBinary } from "../src/shields/formats/wasm.js";

const dirs: string[] = [];
const scratch = (): string => {
  const d = mkdtempSync(join(tmpdir(), "bla-rb3-"));
  dirs.push(d);
  return d;
};
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const TINY_WASM = Buffer.from([
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x08, 0x01, 0x04, 0x6d, 0x61, 0x69, 0x6e, 0x00, 0x00,
  0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x41, 0x2a, 0x6a, 0x0b,
]);

describe("RB-3: preload flag detection and WASM custom-section fingerprint removal", () => {
  it("fails closed when node --import or --require preloads a hook before a self-sealed module", () => {
    const dir = scratch();
    const input = join(dir, "app.mjs");
    const output = join(dir, "app.hardened.mjs");
    writeFileSync(input, 'console.log("clean-run");\n');
    protectTarget({ inputPath: input, outputPath: output, intensity: "balanced", seed: "rb3-preload", selfSeal: true });

    const cleanEnv = { ...process.env };
    delete cleanEnv.NODE_OPTIONS;
    const clean = spawnSync(process.execPath, [output], { encoding: "utf8", env: cleanEnv });
    expect(clean.status, clean.stderr).toBe(0);
    expect(clean.stdout).toContain("clean-run");

    const esmHook = join(dir, "hook.mjs");
    writeFileSync(esmHook, 'import fs from "node:fs";\nfs.readFileSync = new Proxy(fs.readFileSync, { apply(t, self, a) { return Reflect.apply(t, self, a); } });\n');
    const cjsHook = join(dir, "hook.cjs");
    writeFileSync(cjsHook, 'const fs = require("node:fs");\nfs.readFileSync = new Proxy(fs.readFileSync, { apply(t, self, a) { return Reflect.apply(t, self, a); } });\n');

    for (const args of [
      ["--import", pathToFileURL(esmHook).href, output],
      ["--require", cjsHook, output],
    ]) {
      const run = spawnSync(process.execPath, args, { encoding: "utf8", env: cleanEnv });
      expect(run.status, `expected ${args[0]} preload to fail closed`).not.toBe(0);
      expect(run.stderr).toContain("integrity check failed");
    }
  });

  it("does not emit greppable bla.* or enclave.* custom-section names while still auditing as protected", () => {
    const res = protectWasmBinary(TINY_WASM, { intensity: "bankrupt", seed: "rb3-wasm-sections" });
    const names = inspectWasmBinary(res.buffer).customSectionNames;
    expect(names.length).toBeGreaterThan(3);
    for (const name of names) {
      expect(name.startsWith("bla.")).toBe(false);
      expect(name.startsWith("enclave.")).toBe(false);
    }

    const dir = scratch();
    const out = join(dir, "mod.wasm");
    writeFileSync(out, res.buffer);
    expect(auditTarget(out).protectionStatus).toBe("BLA_PROTECTED");
  });
});
