import { mkdtempSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { readBoundedRegularFile } from "../src/core/bounded-read.js";

/**
 * The documented contract of `readBoundedRegularFile` is that the descriptor's
 * own `fstat` is the size that is enforced. These lock the mechanism: the read
 * stops at the reported size instead of running to EOF.
 */
describe("readBoundedRegularFile ceiling", () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "bla-bounded-read-"));
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it("refuses a regular file larger than the ceiling and names its size", () => {
    const path = join(dir, "big.bin");
    writeFileSync(path, Buffer.alloc(4096, 7));
    const result = readBoundedRegularFile(path, 1024);
    expect(result.kind).toBe("too-large");
    expect(result.kind === "too-large" ? result.bytes : -1).toBe(4096);
  });

  it("returns exactly the fstat size rather than reading to EOF", () => {
    const path = join(dir, "exact.bin");
    writeFileSync(path, Buffer.alloc(2048, 3));
    const result = readBoundedRegularFile(path, 4096);
    expect(result.kind).toBe("ok");
    if (result.kind === "ok") {
      expect(result.bytes.length).toBe(2048);
      expect(result.bytes.length).toBe(statSync(path).size);
    }
  });

  it("reads an empty regular file and reports a missing path without throwing", () => {
    const path = join(dir, "empty.bin");
    writeFileSync(path, Buffer.alloc(0));
    const result = readBoundedRegularFile(path, 1024);
    expect(result.kind).toBe("ok");
    if (result.kind === "ok") expect(result.bytes.length).toBe(0);
    expect(readBoundedRegularFile(join(dir, "nope.bin"), 1024).kind).toBe("missing");
  });

  it("never reads through a directory", () => {
    expect(readBoundedRegularFile(dir, 1024).kind).toBe("not-regular");
  });
});
