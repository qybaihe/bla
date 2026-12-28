import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  computeSidecarBindingDigest,
  generateSidecarWasmCustomSection,
  verifyWasmSidecarCustomSection,
} from "../src/shields/runtime/sidecar-entangle.js";

/**
 * A `bla.sidecar.v1` note is attacker-controlled artifact content. Its
 * `sidecarPaths` labels must stay inside the verification `baseDir`, matching
 * the protect-time containment rule (`resolveContainedSidecarPath`) and the
 * JS/Python bound-sibling rule ("bound sibling path escapes"). Before this
 * check, `../secret.txt` or an absolute path was read and hashed.
 */
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("sidecar note verification stays inside baseDir", () => {
  it("refuses a ../ label that escapes baseDir even with a matching digest", () => {
    const root = mkdtempSync(join(tmpdir(), "bla-sidecar-verify-escape-"));
    dirs.push(root);
    const base = join(root, "app");
    writeFileSync(join(root, "secret.txt"), "outside-content\n", "utf8");
    mkdirSync(base, { recursive: true });

    const note = generateSidecarWasmCustomSection({
      entryPath: "entry.wasm",
      sidecarPaths: ["../secret.txt"],
      expectedHex: computeSidecarBindingDigest(
        { pathLabel: "entry.wasm", bytes: Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]) },
        [{ pathLabel: "../secret.txt", bytes: Buffer.from("outside-content\n") }],
        "bla-sidecar-v1",
        "sidecars",
      ).hex,
      softFold: false,
    });
    const wasm = Buffer.concat([
      Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]),
      note.sectionBytes,
    ]);
    const res = verifyWasmSidecarCustomSection({ wasmBytes: wasm, baseDir: base });
    expect(res.ok).toBe(false);
    expect(res.reason).toBeTruthy();
  });

  it("refuses an absolute sidecar label outside baseDir", () => {
    const root = mkdtempSync(join(tmpdir(), "bla-sidecar-verify-abs-"));
    dirs.push(root);
    const base = join(root, "app");
    const secretPath = join(root, "secret.txt");
    writeFileSync(secretPath, "outside-content\n", "utf8");
    mkdirSync(base, { recursive: true });

    const note = generateSidecarWasmCustomSection({
      entryPath: "entry.wasm",
      sidecarPaths: [secretPath],
      expectedHex: computeSidecarBindingDigest(
        { pathLabel: "entry.wasm", bytes: Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]) },
        [{ pathLabel: secretPath, bytes: Buffer.from("outside-content\n") }],
        "bla-sidecar-v1",
        "sidecars",
      ).hex,
      softFold: false,
    });
    const wasm = Buffer.concat([
      Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]),
      note.sectionBytes,
    ]);
    const res = verifyWasmSidecarCustomSection({ wasmBytes: wasm, baseDir: base });
    expect(res.ok).toBe(false);
  });

  it("still verifies a contained sidecar label", () => {
    const root = mkdtempSync(join(tmpdir(), "bla-sidecar-verify-ok-"));
    dirs.push(root);
    writeFileSync(join(root, "sib.bin"), "contained\n", "utf8");
    const note = generateSidecarWasmCustomSection({
      entryPath: "entry.wasm",
      sidecarPaths: ["sib.bin"],
      expectedHex: computeSidecarBindingDigest(
        { pathLabel: "entry.wasm", bytes: Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]) },
        [{ pathLabel: "sib.bin", bytes: Buffer.from("contained\n") }],
        "bla-sidecar-v1",
        "sidecars",
      ).hex,
      softFold: false,
    });
    const wasm = Buffer.concat([
      Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]),
      note.sectionBytes,
    ]);
    const res = verifyWasmSidecarCustomSection({ wasmBytes: wasm, baseDir: root });
    expect(res.ok).toBe(true);
  });
});
