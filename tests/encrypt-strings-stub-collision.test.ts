import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { encryptStrings } from "../src/engine/encrypt-strings.js";
import { handleMcpRequest } from "../src/mcp/server.js";

/**
 * The decoder stub used to hard-code its two aliases as `_blaS` / `_blaT`. A
 * target that already declares one of those names at program scope received a
 * duplicate declaration: the file failed to load with a SyntaxError while the
 * report said the pass succeeded.
 */
const roots: string[] = [];
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-encrypt-collision-"));
  roots.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
});

const SECRET = 'const secret = "FLAG{stub_collision_canary}";';

function project(source: string): { root: string; outDir: string; target: string } {
  const root = scratch();
  const target = join(root, "license.cjs");
  writeFileSync(target, source, "utf8");
  const outDir = join(root, "out");
  mkdirSync(outDir, { recursive: true });
  return { root, outDir, target };
}

function syntaxOk(path: string): true {
  // `node --check` parses without executing: exactly what a loader would do.
  execFileSync(process.execPath, ["--check", path], { stdio: "pipe" });
  return true;
}

describe("encrypt-strings refuses a target that already owns the decoder names", () => {
  it("does not write a duplicate `_blaS` declaration over the target", () => {
    const { outDir, target } = project(`let _blaS = 1;\n${SECRET}\n`);
    const report = encryptStrings({ path: target, seed: "collision-seed", outDir });

    expect(report.status).toBe("refused");
    expect(report.error ?? "").toMatch(/_blaS/);
    expect(report.files[0]?.blocked).toMatch(/_blaS/);
    expect(report.files[0]?.written).toBe(false);
    expect(existsSync(join(outDir, "license.cjs"))).toBe(false);
  });

  it("refuses for `_blaT` too, and leaves the input untouched", () => {
    const source = `const _blaT = new Map();\n${SECRET}\n`;
    const { outDir, target } = project(source);
    const report = encryptStrings({ path: target, seed: "collision-seed", outDir });

    expect(report.status).toBe("refused");
    expect(report.files[0]?.blocked).toMatch(/_blaT/);
    expect(readFileSync(target, "utf8")).toBe(source);
  });

  it("still encrypts a target whose only `_blaS` is a nested local", () => {
    const source = `function outer() { let _blaS = 1; return _blaS; }\n${SECRET}\nmodule.exports = { outer };\n`;
    const { outDir, target } = project(source);
    const report = encryptStrings({ path: target, seed: "collision-seed", outDir });

    expect(report.status).toBe("ok");
    expect(report.files[0]?.written).toBe(true);
    const outPath = join(outDir, "license.cjs");
    expect(syntaxOk(outPath)).toBe(true);
  });

  it("refuses a top-level function _blaS instead of overwriting it and crashing CJS at runtime", () => {
    const source = `function _blaS() { return "user-fn"; }\n${SECRET}\nconsole.log(_blaS());\n`;
    const { outDir, target } = project(source);
    const report = encryptStrings({ path: target, seed: "collision-seed", outDir });

    expect(report.status).toBe("refused");
    expect(report.files[0]?.blocked).toMatch(/_blaS/);
    expect(report.files[0]?.written).toBe(false);
    expect(existsSync(join(outDir, "license.cjs"))).toBe(false);
    expect(execFileSync(process.execPath, [target], { encoding: "utf8" }).trim()).toBe("user-fn");
  });

  it.each([
    ["class declaration (CJS)", "license.cjs", `class _blaS {}\n${SECRET}\n`],
    ["exported function declaration (ESM)", "license.mjs", `export function _blaS() { return 1; }\n${SECRET}\n`],
    ["function declaration (ESM)", "license.mjs", `function _blaS() { return 1; }\n${SECRET}\nexport const ok = true;\n`],
    ["default import binding (ESM)", "license.mjs", `import _blaS from "node:util";\n${SECRET}\nexport { _blaS };\n`],
    ["namespace import binding (ESM)", "license.mjs", `import * as _blaT from "node:path";\n${SECRET}\nexport { _blaT };\n`],
    ["object destructuring binding", "license.cjs", `const { _blaS } = { _blaS: 1 };\n${SECRET}\n`],
    ["array destructuring binding", "license.cjs", `const [_blaT] = [1];\n${SECRET}\n`],
  ])("refuses a program-level %s", (_label, filename, source) => {
    const root = scratch();
    const target = join(root, filename);
    const outDir = join(root, "out");
    mkdirSync(outDir, { recursive: true });
    writeFileSync(target, source, "utf8");

    const report = encryptStrings({ path: target, seed: "collision-seed", outDir });

    expect(report.status).toBe("refused");
    expect(report.files[0]?.blocked).toMatch(/_bla[ST]/);
    expect(report.files[0]?.written).toBe(false);
    expect(existsSync(join(outDir, filename))).toBe(false);
    expect(readFileSync(target, "utf8")).toBe(source);
  });

  it("redraws a seeded decoder name when the target already binds that identifier", () => {
    const seed = "seeded-redraw-seed";
    const clean = project(`${SECRET}\nmodule.exports = secret;\n`);
    const first = encryptStrings({ path: clean.target, seed, outDir: clean.outDir });
    expect(first.status).toBe("ok");
    const drawn = /function (resolveBundleSlot[A-Za-z0-9_]*)\(/.exec(
      readFileSync(join(clean.outDir, "license.cjs"), "utf8"),
    )?.[1];
    expect(drawn).toBeTruthy();

    const colliding = project(`const ${drawn} = 7;\n${SECRET}\nmodule.exports = () => [${drawn}, secret];\n`);
    const second = encryptStrings({ path: colliding.target, seed, outDir: colliding.outDir });
    expect(second.status).toBe("ok");
    const outPath = join(colliding.outDir, "license.cjs");
    expect(syntaxOk(outPath)).toBe(true);
    const probe = `const m = require(${JSON.stringify(outPath)}); console.log(JSON.stringify(m()));`;
    const stdout = execFileSync(process.execPath, ["-e", probe], { encoding: "utf8" }).trim();
    expect(JSON.parse(stdout)).toEqual([7, "FLAG{stub_collision_canary}"]);
  });

  it.each([
    [
      "single colliding inline script with a URL literal",
      `<html><body><script>let _blaS = 1; const url = "https://license.internal.example.com/v1/verify";</script></body></html>`,
    ],
    [
      "clean inline script followed by a classic script declaring _blaS",
      `<html><body><script>const url = "https://license.internal.example.com/v1/verify";</script><script>const _blaS = 1;</script></body></html>`,
    ],
    [
      "classic script declaring _blaS followed by a clean inline script",
      `<html><body><script>let _blaS = 1;</script><script>const url = "https://license.internal.example.com/v1/verify";</script></body></html>`,
    ],
    [
      "colliding inline script with a refuse-class flag literal",
      `<html><body><script>function _blaT() {}\n${SECRET}</script></body></html>`,
    ],
  ])("refuses an HTML file with %s instead of writing or blaming the post-lint", (_label, html) => {
    const root = scratch();
    const target = join(root, "panel.html");
    const outDir = join(root, "out");
    mkdirSync(outDir, { recursive: true });
    writeFileSync(target, html, "utf8");

    const report = encryptStrings({ path: target, seed: "collision-seed", outDir });

    expect(report.status).toBe("refused");
    expect(report.files[0]?.blocked).toMatch(/_bla[ST]/);
    expect(report.error ?? "").toMatch(/_bla[ST]/);
    expect(report.error ?? "").not.toMatch(/post-transform plaintext-secret lint/);
    expect(report.files[0]?.written).toBe(false);
    expect(existsSync(join(outDir, "panel.html"))).toBe(false);
  });

  it("does not confuse a module script's scoped _blaS with a classic script's globals", () => {
    const root = scratch();
    const target = join(root, "panel.html");
    const outDir = join(root, "out");
    mkdirSync(outDir, { recursive: true });
    writeFileSync(
      target,
      `<html><body><script type="module">const _blaS = 1;</script><script>const url = "https://license.internal.example.com/v1/verify";</script></body></html>`,
      "utf8",
    );

    const report = encryptStrings({ path: target, seed: "collision-seed", outDir });

    expect(report.status).toBe("ok");
    expect(report.totalEncrypted).toBe(1);
    expect(report.files[0]?.blocked).toBeUndefined();
    expect(existsSync(join(outDir, "panel.html"))).toBe(true);
  });

  it("reports MCP isError: true for a mixed directory when a stub collision blocks one file", async () => {
    const root = scratch();
    const input = join(root, "input");
    const outDir = join(root, "out");
    mkdirSync(join(input, "nested"), { recursive: true });
    mkdirSync(join(outDir, "nested"), { recursive: true });
    writeFileSync(join(input, "license.cjs"), `module.exports = "FLAG{stub_collision_canary}";\n`, "utf8");
    writeFileSync(
      join(input, "nested", "license.cjs"),
      `function _blaS() { return 1; }\nmodule.exports = "FLAG{stub_collision_canary}";\n`,
      "utf8",
    );
    writeFileSync(join(outDir, "license.cjs"), "old clean\n", "utf8");
    writeFileSync(join(outDir, "nested", "license.cjs"), "old nested\n", "utf8");

    const preview = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "bla_encrypt_strings",
        arguments: { path: input, seed: "collision-seed", out_dir: outDir },
      },
    });
    expect(preview?.result).toMatchObject({
      isError: true,
      structuredContent: {
        status: "confirmation_required",
        wouldOverwrite: [join(outDir, "license.cjs")],
      },
    });

    const confirmed = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "bla_encrypt_strings",
        arguments: { path: input, seed: "collision-seed", out_dir: outDir, confirm_overwrite: true },
      },
    });
    expect(confirmed?.result).toMatchObject({
      isError: true,
      structuredContent: {
        status: "refused",
        writeReceipt: { wrote: [join(outDir, "license.cjs")] },
      },
    });
    expect(readFileSync(join(outDir, "license.cjs"), "utf8")).not.toBe("old clean\n");
    expect(readFileSync(join(outDir, "nested", "license.cjs"), "utf8")).toBe("old nested\n");
  });
});
