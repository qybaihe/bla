import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { detectArtifactFormat } from "../src/core/detector.js";

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("detector ASAR header validation", () => {
  it("does not classify an inconsistent ASAR-like header as electron-asar", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-asar-detect-"));
    dirs.push(dir);
    const file = join(dir, "blob");
    const header = Buffer.alloc(64);
    header.writeUInt32LE(4, 0);
    header.writeUInt32LE(8, 4); // headerSize below 16
    header.writeUInt32LE(4, 8);
    header.writeUInt32LE(48, 12); // jsonLen larger than header
    header.write('{"files":{}}', 16, "utf8");
    writeFileSync(file, header);

    expect(detectArtifactFormat(file)).toBe("unknown");
  });

  it("still detects a consistent ASAR header", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-asar-detect-good-"));
    dirs.push(dir);
    const file = join(dir, "app.asar");
    const json = Buffer.from('{"files":{}}', "utf8");
    const header = Buffer.alloc(16 + json.length);
    header.writeUInt32LE(4, 0);
    header.writeUInt32LE(8 + json.length, 4);
    header.writeUInt32LE(4 + json.length, 8);
    header.writeUInt32LE(json.length, 12);
    json.copy(header, 16);
    writeFileSync(file, header);

    expect(detectArtifactFormat(file)).toBe("electron-asar");
  });
});
