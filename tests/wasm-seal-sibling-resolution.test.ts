import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { resolveSiblingSealPath } from "../src/engine/wasm-seal-xor-known-plaintext-lint.js";
import { findSiblingSealSidecars } from "../src/engine/seal-commitment-lint.js";

// RF-02 (seal part): sibling-seal discovery must agree between the
// seal-commitment gate and the wasm known-plaintext lint. A seal named
// `entitlement-seal.json` is visible to one and invisible to the other today.
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function fixture(names: readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), "bla-seal-sib-"));
  dirs.push(dir);
  const wasm = join(dir, "core.wasm");
  writeFileSync(wasm, Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
  for (const n of names) writeFileSync(join(dir, n), "{}", "utf8");
  return { dir, wasm };
}

describe("sibling seal resolution agreement", () => {
  it.each(["entitlement-seal.json", "license-seal.json", "app.seal.json", "seal.json"])(
    "resolves %s in both lints",
    (name) => {
      const { dir, wasm } = fixture([name]);
      expect(resolveSiblingSealPath(wasm)).toBe(join(dir, name));
      expect(findSiblingSealSidecars(dir)).toContain(join(dir, name));
    },
  );
});
