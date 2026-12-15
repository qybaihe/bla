import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { detectArtifactFormat } from "../src/core/detector.js";

// SF-19: a strong format extension wins over conflicting magic bytes, so a
// `.plist` carrying SQLite magic (or a `.db` carrying bplist magic chosen by
// extension policy) routes by its declared format. Extensionless files keep
// magic-first detection.
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function fixture(name: string, head: Buffer): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-sf19-"));
  dirs.push(dir);
  const path = join(dir, name);
  writeFileSync(path, Buffer.concat([head, Buffer.alloc(64)]));
  return path;
}

const SQLITE_HEAD = Buffer.from("SQLite format 3\0", "latin1");
const BPLIST_HEAD = Buffer.from("bplist00", "latin1");
const GGUF_HEAD = Buffer.from("GGUF", "latin1");

describe("detector extension precedence", () => {
  it("routes .plist by extension despite SQLite magic", () => {
    expect(detectArtifactFormat(fixture("Info.plist", SQLITE_HEAD))).toBe("apple-plist");
  });

  it("routes .gguf by extension despite SQLite magic", () => {
    expect(detectArtifactFormat(fixture("model.gguf", SQLITE_HEAD))).toBe("model-gguf");
  });

  it("routes .sqlite by extension despite bplist magic", () => {
    expect(detectArtifactFormat(fixture("state.sqlite", BPLIST_HEAD))).toBe("sqlite");
  });

  it("keeps magic-first detection for extensionless files", () => {
    expect(detectArtifactFormat(fixture("blob", GGUF_HEAD))).toBe("model-gguf");
    expect(detectArtifactFormat(fixture("blob2", SQLITE_HEAD))).toBe("sqlite");
  });
});
