import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { hardenProjectAsync } from "../src/engine/harden.js";

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function sha256(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function makeBuiltProject(): string {
  const dir = tempDir("bla-smoke-resolve-proj-");
  mkdirSync(join(dir, "dist"), { recursive: true });
  writeFileSync(
    join(dir, "dist", "main.cjs"),
    'module.exports = { answer: () => 42 };\nconsole.log("ok");\n',
    "utf8",
  );
  writeFileSync(
    join(dir, "package.json"),
    JSON.stringify({ name: "smoke-resolve", version: "1.0.0", main: "dist/main.cjs" }),
    "utf8",
  );
  return dir;
}

describe("smoke gate PATH resolution failure", () => {
  it.skipIf(process.platform !== "win32")(
    "rolls back promoted files instead of rejecting when PATH resolution hits a junction",
    async () => {
      const root = tempDir("bla-smoke-resolve-link-");
      const realDir = join(root, "real");
      mkdirSync(realDir);
      const linkDir = join(root, "link");
      try {
        symlinkSync(realDir, linkDir, "junction");
      } catch {
        return;
      }

      const dir = makeBuiltProject();
      const stateRoot = tempDir("bla-smoke-resolve-state-");
      const mainPath = join(dir, "dist", "main.cjs");
      const beforeSha = sha256(mainPath);
      const originalPath = process.env.PATH ?? process.env.Path ?? "";
      process.env.PATH = linkDir;
      try {
        const report = await hardenProjectAsync({
          directory: dir,
          apply: true,
          applyStateRoot: stateRoot,
          intensity: "balanced",
          seed: "smoke-resolution-seed",
          smokeCmd: "bla-would-be-resolved",
        });
        expect(report.overallSuccess).toBe(false);
        expect(report.smoke?.rolledBack).toBe(true);
        expect(report.smoke?.rollbackVerified).toBe(true);
        expect(report.smoke?.error).toMatch(/Could not resolve|symlink|link/i);
        expect(sha256(mainPath)).toBe(beforeSha);
      } finally {
        process.env.PATH = originalPath;
        if (process.env.Path !== undefined) process.env.Path = originalPath;
      }
    },
    60000,
  );
});
