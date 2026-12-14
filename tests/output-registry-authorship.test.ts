import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import {
  classifyBlaOutput,
  isKnownBlaOutput,
  registerBlaOutput,
  resolveBlaStateRoot,
} from "../src/core/output-registry.js";

/**
 * Recognition used to be the mere existence of an empty marker file at
 * `outputs/<size>/<sha256>`. Anyone able to write the state dir (shared CI
 * cache, shared BLA_STATE_DIR) could plant one for an *unhardened* file —
 * its SHA-256 is public — and harden/lint would silently skip it forever.
 * Markers now carry an HMAC under a state-root-local secret; legacy empty
 * markers still count (compatibility) but classify as `legacy-unverified`
 * so reports can name them instead of skipping in silence.
 */

const roots: string[] = [];
afterEach(() => roots.splice(0).forEach((r) => rmSync(r, { recursive: true, force: true })));

function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  roots.push(dir);
  return dir;
}

function plantMarker(stateRoot: string, file: string, contents: string): string {
  const bytes = readFileSync(file);
  const sha = createHash("sha256").update(bytes).digest("hex");
  const dir = join(resolveBlaStateRoot(stateRoot), "outputs", String(bytes.length));
  mkdirSync(dir, { recursive: true });
  const marker = join(dir, sha);
  writeFileSync(marker, contents, "utf8");
  return marker;
}

describe("output registry marker authorship", () => {
  it("fresh registrations classify as authenticated", () => {
    const stateRoot = tempDir("bla-registry-state-");
    const dir = tempDir("bla-registry-file-");
    const file = join(dir, "app.js");
    writeFileSync(file, "export const x = 1;\n");

    registerBlaOutput(file, stateRoot);

    expect(classifyBlaOutput(file, stateRoot)).toBe("authenticated");
    expect(isKnownBlaOutput(file, stateRoot)).toBe(true);
    const marker = plantMarkerPeek(stateRoot, file);
    expect(readFileSync(marker, "utf8")).toMatch(/^[0-9a-f]{64}$/);
  });

  it("a planted empty legacy marker classifies legacy-unverified (still skipped, but named)", () => {
    const stateRoot = tempDir("bla-registry-state-");
    const dir = tempDir("bla-registry-file-");
    const file = join(dir, "app.js");
    writeFileSync(file, "export const y = 2;\n");

    plantMarker(stateRoot, file, "");

    expect(classifyBlaOutput(file, stateRoot)).toBe("legacy-unverified");
    expect(isKnownBlaOutput(file, stateRoot)).toBe(true);
  });

  it("a planted marker with garbage contents is unknown and does not skip the file", () => {
    const stateRoot = tempDir("bla-registry-state-");
    const dir = tempDir("bla-registry-file-");
    const file = join(dir, "app.js");
    writeFileSync(file, "export const z = 3;\n");

    plantMarker(stateRoot, file, "planted-by-someone-else");

    expect(classifyBlaOutput(file, stateRoot)).toBe("unknown");
    expect(isKnownBlaOutput(file, stateRoot)).toBe(false);
  });
});

function plantMarkerPeek(stateRoot: string, file: string): string {
  const bytes = readFileSync(file);
  const sha = createHash("sha256").update(bytes).digest("hex");
  return join(resolveBlaStateRoot(stateRoot), "outputs", String(bytes.length), sha);
}
