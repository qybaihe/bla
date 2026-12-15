import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyManifestFile } from "../src/core/manifest-verify.js";
import {
  generateManifestSigningKeyPair,
  signManifestPayload,
} from "../src/core/manifest-signing.js";

// SF-17/FE-01: an embedded-key-only signature proves nothing about who signed.
// Default verification must require authentication (pinned key); accepting an
// embedded-only signature needs the explicit allowEmbeddedKeyOnly opt-out.
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function signedManifest() {
  const base = mkdtempSync(join(tmpdir(), "bla-manifest-def-"));
  dirs.push(base);
  const { privateKeyPem, publicKeyPem } = generateManifestSigningKeyPair();
  const signed = signManifestPayload(
    { schema: "bla-defense-manifest/v1", blaVersion: "3.10.10", detectedFormat: "javascript" },
    privateKeyPem,
  );
  const manifestPath = join(base, "app.js.bla-manifest.json");
  writeFileSync(manifestPath, JSON.stringify(signed, null, 2), "utf8");
  const keyPath = join(base, "trusted.pem");
  writeFileSync(keyPath, publicKeyPem, "utf8");
  return { manifestPath, keyPath };
}

describe("verifyManifestFile requires authentication by default", () => {
  it("refuses embedded-key-only by default", () => {
    const { manifestPath } = signedManifest();
    const result = verifyManifestFile(manifestPath);
    expect(result.ok).toBe(false);
    expect(result.authenticated).toBe(false);
    expect(result.reason).toMatch(/not authenticated/i);
  });

  it("accepts embedded-only only with explicit allowEmbeddedKeyOnly", () => {
    const { manifestPath } = signedManifest();
    const result = verifyManifestFile(manifestPath, undefined, undefined, {
      allowEmbeddedKeyOnly: true,
    });
    expect(result.ok).toBe(true);
    expect(result.authenticated).toBe(false);
  });

  it("accepts a pinned-key manifest by default", () => {
    const { manifestPath, keyPath } = signedManifest();
    const result = verifyManifestFile(manifestPath, keyPath);
    expect(result.ok).toBe(true);
    expect(result.authenticated).toBe(true);
  });
});
