import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import { protectPythonSource } from "../src/shields/formats/python.js";
import { python3 } from "./helpers/python-interpreter.js";

const dirs: string[] = [];
const scratch = (): string => {
  const d = mkdtempSync(join(tmpdir(), "bla-rb4-"));
  dirs.push(d);
  return d;
};
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const PY3 = (() => {
  try {
    execFileSync(python3(), ["--version"], { stdio: "pipe" });
    return true;
  } catch {
    return false;
  }
})();

describe("RB-4: live integrity coupling against wrapper preloads and seal stripping", () => {
  it("detects a JS/Proxy fs.readFileSync hook installed by an external ESM wrapper that clears execArgv", () => {
    const dir = scratch();
    const input = join(dir, "app.mjs");
    const output = join(dir, "dist", "app.mjs");
    writeFileSync(input, 'console.log("clean");\n');
    protectTarget({ inputPath: input, outputPath: output, intensity: "balanced", seed: "rb4-esm-wrap", selfSeal: true });

    const evil = join(dir, "evil.mjs");
    writeFileSync(
      evil,
      `import fs from "node:fs";
process.execArgv.length = 0;
delete process.env.NODE_OPTIONS;
const orig = fs.readFileSync;
fs.readFileSync = new Proxy(orig, { apply(t, self, a) { return Reflect.apply(t, self, a); } });
`,
    );
    const wrapper = join(dir, "wrapper.mjs");
    writeFileSync(wrapper, `import "./evil.mjs";\nimport "./dist/app.mjs";\n`);

    const cleanEnv = { ...process.env };
    delete cleanEnv.NODE_OPTIONS;
    const run = spawnSync(process.execPath, [wrapper], { encoding: "utf8", env: cleanEnv });
    expect(run.status).not.toBe(0);
    expect(run.stderr).toContain("integrity check failed");
  });

  it.skipIf(!PY3)("breaks Python string decoding when a stripper deletes or stubs the self-seal function", () => {
    const source = `SECRET = "sk_live_rb4_python_secret_77"\nprint(SECRET)\n`;
    const dir = scratch();
    const hardenedPath = join(dir, "app.py");
    writeFileSync(hardenedPath, source);
    const out = protectPythonSource(readFileSync(hardenedPath), {
      intensity: "bankrupt",
      seed: "rb4-py-seal",
      selfSeal: true,
      weaveDecoys: true,
    });
    expect(runPyText(out.code, dir)).toBe("sk_live_rb4_python_secret_77\n");

    // Stripper deletes the self-seal def + top-level call (as round-2's peeler did).
    const withoutDef = out.code.replace(/def _[a-z0-9_]*verify_module_digest_[a-z0-9]+\(\):[\s\S]*?\n\n/, "");
    expect(withoutDef).not.toBe(out.code);
    expect(() => runPyText(withoutDef, dir)).toThrow();
  });
});

function runPyText(code: string, dir: string): string {
  const p = join(dir, "probe.py");
  writeFileSync(p, code);
  return execFileSync(python3(), [p], {
    encoding: "utf8",
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
  }).replace(/\r\n/g, "\n");
}
