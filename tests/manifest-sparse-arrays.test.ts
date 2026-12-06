import { expect, it } from "vitest";
import { canonicalManifestJson, generateManifestSigningKeyPair, signManifestPayload, verifyManifestSignature } from "../src/core/manifest-signing.js";
it("canonicalizes array holes as JSON null values", () => {
  const values = new Array(3); values[1] = { z: 2, a: 1 };
  expect(canonicalManifestJson(values)).toBe('[null,{"a":1,"z":2},null]');
  expect(JSON.parse(canonicalManifestJson(values))).toEqual(JSON.parse(JSON.stringify(values)));
});
it("keeps a signed sparse-array payload verifiable after a JSON round trip", () => {
  const keys = generateManifestSigningKeyPair();
  const values = new Array(2); values[1] = "artifact";
  const signed = signManifestPayload({ values }, keys.privateKeyPem);
  expect(verifyManifestSignature(JSON.parse(JSON.stringify(signed)), keys.publicKeyPem)).toBe(true);
});
