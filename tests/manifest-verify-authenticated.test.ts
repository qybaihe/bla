import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyManifestFile } from "../src/core/manifest-verify.js";
import {
  generateManifestSigningKeyPair,
  signManifestPayload,
} from "../src/core/manifest-signing.js";

/**
 * Unpinned verification returns `ok: true` for a manifest signed by the key
 * embedded in it — an attacker can re-sign their own edits with a fresh
 * keypair. That default is documented and locked in; what release gates
 * need is a machine-readable distinction they can key on instead of
 * parsing the reason string. `authenticated` is exactly that: true only
 * when a caller-pinned trusted key matched. `ok` semantics are unchanged.
 */

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function signedManifest() {
  const base = mkdtempSync(join(tmpdir(), "bla-manifest-auth-"));
  dirs.push(base);
  const { privateKeyPem, publicKeyPem } = generateManifestSigningKeyPair();
  const payload: Record<string, unknown> = {
    schema: "bla-defense-manifest/v1",
    blaVersion: "3.10.9",
    detectedFormat: "javascript",
  };
  const signed = signManifestPayload(payload, privateKeyPem);
  const manifestPath = join(base, "app.js.bla-manifest.json");
  writeFileSync(manifestPath, JSON.stringify(signed, null, 2), "utf8");
  const keyPath = join(base, "trusted.pem");
  writeFileSync(keyPath, publicKeyPem, "utf8");
  return { manifestPath, keyPath };
}

describe("ManifestVerifyResult.authenticated", () => {
  it("is false for a valid but unpinned signature (ok stays true)", () => {
    const { manifestPath } = signedManifest();
    const result = verifyManifestFile(manifestPath);
    expect(result.ok).toBe(true);
    expect(result.authenticated).toBe(false);
  });

  it("is true only when the pinned key authenticated the manifest", () => {
    const { manifestPath, keyPath } = signedManifest();
    const result = verifyManifestFile(manifestPath, keyPath);
    expect(result.ok).toBe(true);
    expect(result.authenticated).toBe(true);
  });

  it("is false on every failure path", () => {
    const base = mkdtempSync(join(tmpdir(), "bla-manifest-auth-"));
    dirs.push(base);
    const unsignedPath = join(base, "unsigned.json");
    writeFileSync(unsignedPath, JSON.stringify({ schema: "x" }), "utf8");
    const result = verifyManifestFile(unsignedPath);
    expect(result.ok).toBe(false);
    expect(result.authenticated).toBe(false);
  });
});
