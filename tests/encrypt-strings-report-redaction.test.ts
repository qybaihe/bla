import { describe, expect, it } from "vitest";
import {
  ENCRYPT_STRINGS_SCHEMA,
  redactEncryptStringsReport,
  type EncryptStringsReport,
} from "../src/engine/encrypt-strings.js";

/**
 * `EncryptStringsFileResult.literals` holds the cleartext values the pass just
 * removed. That is useful to a local operator, but the MCP tool returns the
 * report to the agent being blinded — so the agent-facing copy must not carry
 * the plaintext into its transcript.
 */
const SECRET = "sk-live-THIS-IS-THE-SECRET";
const URL = "https://internal.example/entitlement/key";

const report: EncryptStringsReport = {
  schema: ENCRYPT_STRINGS_SCHEMA,
  seedTag: "tag",
  files: [
    {
      path: "/tmp/a.js",
      relativeName: "a.js",
      encryptedCount: 2,
      skippedCount: 1,
      literals: [SECRET, URL],
      written: true,
      outPath: "/tmp/out/a.js",
    },
  ],
  totalEncrypted: 2,
  postLintClean: true,
  honestyNote: "note",
  status: "ok",
};

describe("encrypt-strings report redaction", () => {
  it("never puts the plaintext literals in the agent-facing copy", () => {
    const redacted = redactEncryptStringsReport(report);
    const serialized = JSON.stringify(redacted);
    expect(serialized).not.toContain(SECRET);
    expect(serialized).not.toContain("internal.example");
    expect(Object.keys(redacted.files[0]!)).not.toContain("literals");
  });

  it("keeps the counts and adds a stable per-literal fingerprint", () => {
    const redacted = redactEncryptStringsReport(report);
    expect(redacted.totalEncrypted).toBe(2);
    expect(redacted.files[0]!.encryptedCount).toBe(2);
    expect(redacted.files[0]!.literalFingerprints).toEqual([
      { chars: SECRET.length, sha256: expect.stringMatching(/^[0-9a-f]{16}$/) },
      { chars: URL.length, sha256: expect.stringMatching(/^[0-9a-f]{16}$/) },
    ]);
    // Same input, same fingerprint — the operator can still tell two runs apart.
    expect(redactEncryptStringsReport(report).files[0]!.literalFingerprints[0]!.sha256).toBe(
      redacted.files[0]!.literalFingerprints[0]!.sha256,
    );
  });
});
