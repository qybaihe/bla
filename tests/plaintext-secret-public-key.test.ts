import { describe, expect, it } from "vitest";
import {
  classifySensitiveLiteral,
  isShippedSecretLiteral,
} from "../src/engine/plaintext-secret-lint.js";

/**
 * A public key is not a secret, and an offline license validator legitimately
 * embeds one. The entitlement gate must not refuse such an artifact.
 */
const RSA_SPKI_BASE64 =
  "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx9v2k3mQp7ZtRn4sLd8Yb1Wc0EfGhIjKlMnOpQrStUvWx";
const ED25519_SPKI_BASE64 =
  "MCowBQYDK2VwAyEA1234567890abcdefghijklmnopqrstuvwxyzABCD";

describe("plaintext-secret lint: public key material is not a secret", () => {
  it("ignores SPKI base64 of a public key", () => {
    expect(classifySensitiveLiteral(RSA_SPKI_BASE64)).toBeNull();
    expect(classifySensitiveLiteral(ED25519_SPKI_BASE64)).toBeNull();
    expect(isShippedSecretLiteral(RSA_SPKI_BASE64)).toBe(false);
  });

  it("ignores a public key or certificate PEM block", () => {
    expect(
      classifySensitiveLiteral(
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA1234\n-----END PUBLIC KEY-----",
      ),
    ).toBeNull();
    expect(
      classifySensitiveLiteral(
        "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUyw==\n-----END CERTIFICATE-----",
      ),
    ).toBeNull();
  });

  it("still reports a private key block and a generic base64 blob", () => {
    expect(
      classifySensitiveLiteral(
        "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----",
      ),
    ).toBe("plaintext-pem-header");
    expect(
      classifySensitiveLiteral(
        "9f2c7b1e4d8a6053c9b2e7f13a4d60819e5c3b7a2f6d4e801c9b5a372648f0d1",
      ),
    ).toBe("plaintext-b64-or-hex");
  });

  it("still refuses a bundle literal that pairs a certificate with a private key", () => {
    expect(
      classifySensitiveLiteral(
        "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUyw==\n-----END CERTIFICATE-----\n" +
          "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEF\n-----END PRIVATE KEY-----",
      ),
    ).toBe("plaintext-pem-header");
    expect(
      classifySensitiveLiteral(
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA1234\n-----END PUBLIC KEY-----\n" +
          "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----",
      ),
    ).toBe("plaintext-pem-header");
  });

  it("does not let a public-key prefix or PEM header clear an embedded flag or non-base64 suffix", () => {
    expect(
      classifySensitiveLiteral("-----BEGIN PUBLIC KEY-----\nFLAG{hidden_in_pem_literal}\n-----END PUBLIC KEY-----"),
    ).toBe("plaintext-flag-literal");
    expect(classifySensitiveLiteral(`${ED25519_SPKI_BASE64} https://internal.example/hook`)).toBe(
      "plaintext-url-endpoint",
    );
  });
});
