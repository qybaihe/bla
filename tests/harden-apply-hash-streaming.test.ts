import { createHash } from "node:crypto";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import {
  loadApplyState,
  resolveApplyStateDirectory,
} from "../src/engine/harden-apply.js";
import { hardenProject } from "../src/engine/harden.js";

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

/** A build output larger than the 1 MiB hashing chunk, with an unaligned tail. */
function largeBuildOutput(): string {
  const pad = `// ${"x".repeat(2 * 1024 * 1024 + 4096)}\n`;
  return `${pad}module.exports = { answer: () => 42 };\n`;
}

it("records the digest of a multi-chunk artifact it promoted", () => {
  const dir = tempDir("bla-apply-hash-");
  const stateRoot = tempDir("bla-apply-hash-state-");
  mkdirSync(join(dir, "dist"), { recursive: true });
  writeFileSync(join(dir, "package.json"), JSON.stringify({ name: "big", version: "1.0.0" }), "utf8");
  const source = largeBuildOutput();
  writeFileSync(join(dir, "dist", "big.cjs"), source, "utf8");

  const report = hardenProject({
    directory: dir,
    apply: true,
    applyStateRoot: stateRoot,
    intensity: "balanced",
    seed: "hash-stream-seed",
  });
  expect(report.apply?.status).toBe("applied");
  expect(report.apply?.applied).toContain("dist/big.cjs");

  const state = loadApplyState(resolveApplyStateDirectory(dir, stateRoot));
  const entry = state?.files.find((file) => file.relativePath === "dist/big.cjs");
  expect(entry).toBeDefined();
  // The streamed digest must equal the digest of the whole file, and the original
  // digest must still describe the pre-apply bytes.
  expect(entry!.hardenedSha256).toBe(
    createHash("sha256")
      .update(readFileSync(join(dir, "dist", "big.cjs")))
      .digest("hex"),
  );
  expect(entry!.originalSha256).toBe(createHash("sha256").update(source).digest("hex"));
}, 180000);
