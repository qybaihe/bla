import { expect, it } from "vitest";
import { generateManifestSigningKeyPair, signManifestPayload, verifyManifestSignature } from "../src/core/manifest-signing.js";
it("replaces an existing signature without including it in the new signed payload", () => {
  const first = generateManifestSigningKeyPair(); const next = generateManifestSigningKeyPair();
  const original = signManifestPayload({ schema: "example", artifacts: ["a.js"] }, first.privateKeyPem);
  const snapshot = JSON.stringify(original);
  const resigned = signManifestPayload(original, next.privateKeyPem);
  expect(verifyManifestSignature(resigned, next.publicKeyPem)).toBe(true);
  expect(verifyManifestSignature(JSON.parse(JSON.stringify(resigned)), next.publicKeyPem)).toBe(true);
  expect(verifyManifestSignature(resigned, first.publicKeyPem)).toBe(false);
  expect(JSON.stringify(original)).toBe(snapshot);
});
it("can sign a payload carrying an unsigned signature placeholder", () => {
  const keys = generateManifestSigningKeyPair();
  const signed = signManifestPayload({ value: 1, signature: null }, keys.privateKeyPem);
  expect(verifyManifestSignature(signed, keys.publicKeyPem)).toBe(true);
});
