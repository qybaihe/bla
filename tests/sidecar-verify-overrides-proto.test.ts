import { describe, expect, it } from "vitest";
import {
  collectSidecarVerifyParts,
  computeSidecarBindingDigest,
  generateSidecarWasmCustomSection,
  verifyWasmSidecarCustomSection,
} from "../src/shields/runtime/sidecar-entangle.js";

/**
 * `collectSidecarVerifyParts` looks up `overrides[label]` with a label parsed
 * from an attacker-controlled note. A plain-object `overrides` exposes
 * `constructor`/`__proto__`/`toString` on the prototype chain, so those labels
 * yielded a non-bytes value that later blew up inside `crypto.createHash`.
 */
describe("collectSidecarVerifyParts override lookup is own-property only", () => {
  it("does not resolve a prototype member as an override", () => {
    for (const label of ["__proto__", "constructor", "toString"]) {
      const out = collectSidecarVerifyParts({
        sidecarPaths: [label],
        overrides: {},
        missingPolicy: "fail",
      });
      // Must not return Object.prototype[constructor] as bytes.
      expect(out.ok).toBe(false);
      if (!out.ok) expect(out.reason).toBeTruthy();
    }
  });

  it("does not throw out of computeSidecarBindingDigest for a prototype label", () => {
    const out = collectSidecarVerifyParts({
      sidecarPaths: ["constructor"],
      overrides: {},
      baseDir: process.cwd(),
      missingPolicy: "marker",
    });
    expect(out.ok).toBe(true);
    if (out.ok) {
      expect(() =>
        computeSidecarBindingDigest(
          { pathLabel: "entry", bytes: Buffer.from("x") },
          out.parts,
          "seed",
          "sidecars",
        ),
      ).not.toThrow();
    }
  });

  it("still accepts a real own-property override", () => {
    const out = collectSidecarVerifyParts({
      sidecarPaths: ["sib.bin"],
      overrides: { "sib.bin": new TextEncoder().encode("hello") },
      missingPolicy: "fail",
    });
    expect(out.ok).toBe(true);
  });

  it("a crafted WASM note naming constructor returns ok:false without throwing", () => {
    const note = generateSidecarWasmCustomSection({
      entryPath: "entry.wasm",
      sidecarPaths: ["constructor"],
      expectedHex: "0".repeat(64),
      softFold: false,
    });
    const wasm = Buffer.concat([
      Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]),
      note.sectionBytes,
    ]);
    expect(() => verifyWasmSidecarCustomSection({ wasmBytes: wasm })).not.toThrow();
    expect(verifyWasmSidecarCustomSection({ wasmBytes: wasm }).ok).toBe(false);
  });
});
