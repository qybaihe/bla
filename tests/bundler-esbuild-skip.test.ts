import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { blaEsbuildPlugin } from "../src/bundler/index.js";

interface EsbuildLoadResult {
  readonly contents: string;
  readonly loader: string;
}

interface FakeBuild {
  onLoad(
    opts: { filter: RegExp },
    cb: (args: { path: string }) => Promise<EsbuildLoadResult | null>,
  ): void;
  onEnd(cb: () => void): void;
}

const tempDirs: string[] = [];

function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-esbuild-"));
  tempDirs.push(dir);
  return dir;
}

function loadCallback(): (args: { path: string }) => Promise<EsbuildLoadResult | null> {
  const plugin = blaEsbuildPlugin({ seed: "segment-test", failBuildOnError: true }) as unknown as {
    setup(build: FakeBuild): void;
  };
  let onLoad: ((args: { path: string }) => Promise<EsbuildLoadResult | null>) | undefined;
  plugin.setup({
    onLoad(_opts, cb) {
      onLoad = cb;
    },
    onEnd() {
      /* not used */
    },
  });
  if (!onLoad) throw new Error("esbuild plugin did not register onLoad");
  return onLoad;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("esbuild plugin dependency skipping", () => {
  it("shields a project directory whose name merely contains node_modules", async () => {
    const dir = createTempDir();
    const project = join(dir, "my-node_modules-backup");
    mkdirSync(project, { recursive: true });
    const file = join(project, "app.js");
    const source = "export function unlock(token) { return token === 'KEY'; }\n";
    writeFileSync(file, source, "utf8");

    const result = await loadCallback()({ path: file });

    expect(result).not.toBeNull();
    expect(result!.contents).not.toBe(source);
  });

  it("still skips a real node_modules dependency", async () => {
    const dir = createTempDir();
    const dependency = join(dir, "node_modules", "pkg");
    mkdirSync(dependency, { recursive: true });
    const file = join(dependency, "index.js");
    writeFileSync(file, "module.exports = 1;\n", "utf8");

    const result = await loadCallback()({ path: file });

    expect(result).toBeNull();
  });

  it("preserves import.meta ESM and CJS files whose comments mention export default", async () => {
    const dir = createTempDir();
    const load = loadCallback();

    const esmFile = join(dir, "esm-entry.js");
    writeFileSync(esmFile, 'console.log(typeof import.meta.url === "string" ? "esm-ok" : "bad");\n');
    const esmRes = await load({ path: esmFile });
    expect(esmRes).not.toBeNull();
    const esmOut = join(dir, "esm-out.mjs");
    writeFileSync(esmOut, esmRes!.contents);
    const esmRun = spawnSync(process.execPath, [esmOut], { encoding: "utf8" });
    expect(esmRun.status, esmRun.stderr).toBe(0);
    expect(esmRun.stdout).toBe("esm-ok\n");

    const cjsFile = join(dir, "cjs-entry.js");
    writeFileSync(cjsFile, "/*\nexport default 1;\n*/\nmodule.exports = 42;\n");
    const cjsRes = await load({ path: cjsFile });
    expect(cjsRes).not.toBeNull();
    const cjsOut = join(dir, "cjs-out.cjs");
    writeFileSync(cjsOut, cjsRes!.contents);
    const cjsRun = spawnSync(
      process.execPath,
      ["-e", `console.log(require(${JSON.stringify(cjsOut)}))`],
      { encoding: "utf8" },
    );
    expect(cjsRun.status, cjsRun.stderr).toBe(0);
    expect(cjsRun.stdout).toBe("42\n");
  });
});