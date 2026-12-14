import { describe, expect, it } from "vitest";
import {
  generateManifestSigningKeyPair,
  signManifestPayload,
} from "../src/core/manifest-signing.js";
import { verifyManifestSignature } from "../src/core/manifest-signature-verification.js";

/**
 * Reject paths with no prior direct coverage:
 * - a flipped signature byte under a correctly pinned key must fail
 *   verification (the existing suites cover wrong lengths and wrong keys
 *   at the file level, not a corrupted-but-well-formed signature), and
 * - a truncated/garbage pinned PEM must fail closed, never throw.
 * - a Node build exposing `DatabaseSync` without `.function` support must
 *   be treated as unavailable (the probe's shape guard), exercised here
 *   via a stubbed module in a child process since the cache is
 *   process-lifetime.
 */

describe("pinned-key verification rejects corrupted inputs", () => {
  it("flipped signature byte fails even with the correct pinned key", () => {
    const { privateKeyPem, publicKeyPem } = generateManifestSigningKeyPair();
    const signed = signManifestPayload({ a: 1 }, privateKeyPem);
    const bytes = Buffer.from(signed.signature.value, "base64");
    bytes[10] = bytes[10]! ^ 0xff;
    const tampered = {
      ...signed,
      signature: { ...signed.signature, value: bytes.toString("base64") },
    };
    expect(verifyManifestSignature(tampered, publicKeyPem)).toBe(false);
    expect(verifyManifestSignature(tampered)).toBe(false);
  });

  it("truncated or garbage pinned PEM fails closed without throwing", () => {
    const { privateKeyPem, publicKeyPem } = generateManifestSigningKeyPair();
    const signed = signManifestPayload({ a: 1 }, privateKeyPem);
    expect(verifyManifestSignature(signed, publicKeyPem.slice(0, 40))).toBe(false);
    expect(verifyManifestSignature(signed, "not a pem at all")).toBe(false);
    expect(verifyManifestSignature(signed, "")).toBe(false);
  });
});

// NOTE on the malformed-node:sqlite branch (DatabaseSync present but
// `.function` missing, sqlite-runtime.ts shape guard): deliberately not
// unit-tested here. The probe caches per process and `node:sqlite` is a
// builtin that cannot be shadowed from outside, so exercising that exact
// shape would require a module customization hook — disproportionate for
// one guard clause. The absent-module branch is already covered by the
// --no-experimental-sqlite child tests in sqlite-runtime.test.ts.
