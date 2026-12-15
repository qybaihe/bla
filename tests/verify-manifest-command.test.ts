import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { generateManifestSigningKeyPair, signManifestPayload } from "../src/core/manifest-signing.js";
import { verifyManifestFile } from "../src/core/manifest-verify.js";
import { runCli } from "../src/cli.js";

const tempDirs: string[] = [];
function createTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-verify-manifest-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("bla verify-manifest", () => {
  it("verifies a signed manifest with a pinned public key", () => {
    const dir = createTempDir();
    const pair = generateManifestSigningKeyPair();
    const manifestPath = join(dir, "manifest.json");
    const publicKeyPath = join(dir, "public.pem");
    const signed = signManifestPayload({ schema: "s", blaVersion: "2.1.0" }, pair.privateKeyPem);
    writeFileSync(manifestPath, JSON.stringify(signed, null, 2), "utf8");
    writeFileSync(publicKeyPath, pair.publicKeyPem, "utf8");

    const result = verifyManifestFile(manifestPath, publicKeyPath);
    expect(result).toMatchObject({ ok: true, signed: true, pinned: true });
  });

  it("rejects a manifest signed by a different key than the pinned one", () => {
    const dir = createTempDir();
    const trusted = generateManifestSigningKeyPair();
    const attacker = generateManifestSigningKeyPair();
    const manifestPath = join(dir, "manifest.json");
    const publicKeyPath = join(dir, "trusted.pem");
    writeFileSync(
      manifestPath,
      JSON.stringify(signManifestPayload({ a: 1 }, attacker.privateKeyPem)),
      "utf8",
    );
    writeFileSync(publicKeyPath, trusted.publicKeyPem, "utf8");

    const result = verifyManifestFile(manifestPath, publicKeyPath);
    expect(result.ok).toBe(false);
    expect(result.reason).toMatch(/does not match/);
  });

  it("rejects tampered and unsigned manifests", () => {
    const dir = createTempDir();
    const pair = generateManifestSigningKeyPair();
    const signed = signManifestPayload({ a: 1 }, pair.privateKeyPem);
    const tamperedPath = join(dir, "tampered.json");
    writeFileSync(tamperedPath, JSON.stringify({ ...signed, a: 2 }), "utf8");
    expect(verifyManifestFile(tamperedPath).ok).toBe(false);

    const unsignedPath = join(dir, "unsigned.json");
    writeFileSync(unsignedPath, JSON.stringify({ a: 1 }), "utf8");
    const unsigned = verifyManifestFile(unsignedPath);
    expect(unsigned).toMatchObject({ ok: false, signed: false });
    expect(unsigned.reason).toMatch(/unsigned/);
  });

  it("returns exit 0 for a valid manifest and 2 for an invalid one", async () => {    const dir = createTempDir();
    const pair = generateManifestSigningKeyPair();
    const manifestPath = join(dir, "manifest.json");
    const publicKeyPath = join(dir, "public.pem");
    writeFileSync(
      manifestPath,
      JSON.stringify(signManifestPayload({ a: 1 }, pair.privateKeyPem)),
      "utf8",
    );
    writeFileSync(publicKeyPath, pair.publicKeyPem, "utf8");

    await expect(
      runCli(["verify-manifest", manifestPath, "--public-key", publicKeyPath, "--json"]),
    ).resolves.toBe(0);
    writeFileSync(manifestPath, JSON.stringify({ a: 1 }), "utf8");
    await expect(runCli(["verify-manifest", manifestPath, "--json"])).resolves.toBe(2);
  });

  it("verifies adjacent file artifact SHA-256 and detects post-sign artifact tampering", async () => {
    const dir = createTempDir();
    const pair = generateManifestSigningKeyPair();
    const artifactPath = join(dir, "bundle.shielded.js");
    const manifestPath = `${artifactPath}.bla-manifest.json`;
    const publicKeyPath = join(dir, "public.pem");
    const content = "const x = 42;\n";
    writeFileSync(artifactPath, content, "utf8");
    const { createHash } = await import("node:crypto");
    const sha = createHash("sha256").update(content).digest("hex");
    const signed = signManifestPayload(
      {
        schema: "https://bla.tools/schemas/defense-manifest-v1.json",
        blaVersion: "3.1.0",
        protectedSha256: sha,
      },
      pair.privateKeyPem,
    );
    writeFileSync(manifestPath, JSON.stringify(signed, null, 2), "utf8");
    writeFileSync(publicKeyPath, pair.publicKeyPem, "utf8");

    const okRes = verifyManifestFile(manifestPath, publicKeyPath);
    expect(okRes).toMatchObject({
      ok: true,
      signed: true,
      pinned: true,
      artifactVerified: true,
    });

    // Tamper with the artifact without changing the signed manifest
    writeFileSync(artifactPath, "const x = 999;\n", "utf8");
    const badRes = verifyManifestFile(manifestPath, publicKeyPath);
    expect(badRes.ok).toBe(false);
    expect(badRes.artifactVerified).toBe(false);
    expect(badRes.reason).toMatch(/artifact SHA-256 mismatch/);
  });

  it("flags an unchecked artifact and can require verification", async () => {
    const dir = createTempDir();
    const pair = generateManifestSigningKeyPair();
    const manifestPath = join(dir, "bundle.js.bla-manifest.json");
    const publicKeyPath = join(dir, "public.pem");
    const signed = signManifestPayload(
      { schema: "s", blaVersion: "3.3.2", protectedSha256: "a".repeat(64) },
      pair.privateKeyPem,
    );
    writeFileSync(manifestPath, JSON.stringify(signed, null, 2), "utf8");
    writeFileSync(publicKeyPath, pair.publicKeyPem, "utf8");

    // The artifact is not on disk, so nothing was verified — say so.
    const unchecked = verifyManifestFile(manifestPath, publicKeyPath);
    expect(unchecked).toMatchObject({ ok: true, artifactVerified: false });
    expect(unchecked.reason).toMatch(/artifact NOT verified/);

    // --require-artifact turns that into a hard failure.
    const required = verifyManifestFile(manifestPath, publicKeyPath, undefined, {
      requireArtifact: true,
    });
    expect(required).toMatchObject({ ok: false, artifactVerified: false });
    expect(required.reason).toMatch(/artifact verification required/);

    await expect(
      runCli(["verify-manifest", manifestPath, "--public-key", publicKeyPath, "--require-artifact"]),
    ).resolves.toBe(2);
  });

  it("refuses to parse a manifest larger than the size cap", () => {
    const dir = createTempDir();
    const manifestPath = join(dir, "huge.bla-manifest.json");
    writeFileSync(
      manifestPath,
      JSON.stringify({ schema: "s", blaVersion: "3.6.1", padding: "x".repeat(3 * 1024 * 1024) }),
      "utf8",
    );

    const result = verifyManifestFile(manifestPath);
    expect(result.ok).toBe(false);
    expect(result.reason).toMatch(/limit/i);
  });

  it("does not follow a symlinked adjacent artifact", () => {
    const dir = createTempDir();
    const outside = join(dir, "outside.bin");
    writeFileSync(outside, "outside bytes\n", "utf8");
    const artifactPath = join(dir, "app.bin");
    try {
      symlinkSync(outside, artifactPath);
    } catch {
      // Windows without developer mode cannot create symlinks; nothing to test.
      return;
    }

    const pair = generateManifestSigningKeyPair();
    const digest = createHash("sha256").update("outside bytes\n").digest("hex");
    const manifestPath = join(dir, "app.bin.bla-manifest.json");
    writeFileSync(
      manifestPath,
      JSON.stringify(
        signManifestPayload(
          { schema: "s", blaVersion: "3.6.1", detectedFormat: "native", protectedSha256: digest },
          pair.privateKeyPem,
        ),
      ),
      "utf8",
    );

    // The manifest is beside a link, not beside the bytes it names: the link is
    // not a regular file, so it must not be hashed as the artifact.
    const result = verifyManifestFile(manifestPath, undefined, undefined, {
      allowEmbeddedKeyOnly: true,
    });
    expect(result.artifactVerified).toBe(false);
  });
});