import { mkdtempSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";
import { protectTarget } from "../src/engine/protector.js";

// SF-02: a hostile/huge single file must be refused by name instead of being
// buffered whole (OOM the host). Sparse fixtures keep this cheap.
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function sparseFile(name: string, bytes: number, magic: Buffer): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-sf02-"));
  dirs.push(dir);
  const path = join(dir, name);
  writeFileSync(path, magic);
  truncateSync(path, bytes);
  return path;
}

describe("bounded single-file reads", () => {
  it("audit names an oversized binary instead of reading it whole", () => {
    const path = sparseFile("big.wasm", 600 * 1024 * 1024, Buffer.from([0x00, 0x61, 0x73, 0x6d]));
    const report = auditTarget(path);
    expect(report.byteSize).toBe(0);
    expect(report.unreadableFiles.join(" ")).toMatch(/ceiling/i);
  });

  it("protect refuses an oversized artifact by name", () => {
    const path = sparseFile("big.wasm", 600 * 1024 * 1024, Buffer.from([0x00, 0x61, 0x73, 0x6d]));
    const out = join(join(path, ".."), "big.protected.wasm");
    expect(() => protectTarget({ inputPath: path, outputPath: out, intensity: "balanced", seed: "sf02" }))
      .toThrow(/ceiling|too large|exceeds/i);
  });
});
