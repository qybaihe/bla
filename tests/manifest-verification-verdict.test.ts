import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runCli } from "../src/cli.js";
import { createHash } from "node:crypto";
import {
  generateManifestSigningKeyPair,
  signManifestPayload,
} from "../src/core/manifest-signing.js";
import { verifyManifestFile } from "../src/core/manifest-verify.js";
import { defendTarget } from "../src/engine/defender.js";

/**
 * The attestation manifest is the artifact a CI job or a release check reads
 * after `--emit-manifest`. It records `defenseScore`, `counteredReaVectors` and
 * the counters, but not whether stage 4 actually passed: `overallSuccess` is
 * `verification.overallPassed`, while the manifest payload never carried that
 * verdict. A score on a failed run therefore looked exactly like a score on a
 * passing one.
 */

describe("defense manifest records the verification verdict", () => {
  let dir: string;
  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "bla-manifest-verdict-"));
  });
  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  function fixture(): string {
    const file = path.join(dir, "app.js");
    fs.writeFileSync(file, "'use strict';\nmodule.exports = { run: () => 1 };\n");
    return file;
  }

  it("writes verificationPassed next to the score", () => {
    const report = defendTarget({ inputPath: fixture(), emitManifest: true });
    expect(report.manifestPath).toBeDefined();
    const manifest = JSON.parse(fs.readFileSync(report.manifestPath!, "utf8")) as Record<string, unknown>;

    expect(typeof manifest.defenseScore).toBe("number");
    expect(typeof manifest.verificationPassed).toBe("boolean");
    expect(manifest.verificationPassed).toBe(report.verification.overallPassed);
  });

  it("surfaces the verdict through verify-manifest for a signed manifest", () => {
    const pair = generateManifestSigningKeyPair();
    const keyPath = path.join(dir, "key.pem");
    fs.writeFileSync(keyPath, pair.privateKeyPem);
    const report = defendTarget({
      inputPath: fixture(),
      emitManifest: true,
      signManifest: true,
      manifestSigningKeyPath: keyPath,
    });

    const result = verifyManifestFile(report.manifestPath!, undefined, undefined, {
      allowEmbeddedKeyOnly: true,
    });
    expect(result.ok).toBe(true);
    expect(result.verificationPassed).toBe(report.verification.overallPassed);
  });

  it("reports no verdict for an older manifest instead of inventing a pass", () => {
    const pair = generateManifestSigningKeyPair();
    const artifact = path.join(dir, "old.js");
    fs.writeFileSync(artifact, "module.exports = 1;\n");
    const artifactBytes = fs.readFileSync(artifact);
    const signed = signManifestPayload(
      {
        schema: "https://bla.tools/schemas/defense-manifest-v1.json",
        blaVersion: "3.8.3",
        protectedAt: new Date().toISOString(),
        attestationKind: "ed25519",
        inputSha256: "0".repeat(64),
        protectedSha256: createHash("sha256").update(artifactBytes).digest("hex"),
        detectedFormat: "javascript",
        intensity: "bankrupt",
        defenseScore: 88,
      },
      pair.privateKeyPem,
    );
    const manifestPath = `${artifact}.bla-manifest.json`;
    fs.writeFileSync(manifestPath, JSON.stringify(signed, null, 2));

    const result = verifyManifestFile(manifestPath, undefined, undefined, {
      allowEmbeddedKeyOnly: true,
    });
    expect(result.ok).toBe(true);
    expect(result.verificationPassed).toBeUndefined();
  });

  it("says the verdict on the CLI VALID line", async () => {
    const pair = generateManifestSigningKeyPair();
    const artifact = path.join(dir, "cli.js");
    fs.writeFileSync(artifact, "module.exports = 2;\n");
    const artifactBytes = fs.readFileSync(artifact);
    const signed = signManifestPayload(
      {
        schema: "https://bla.tools/schemas/defense-manifest-v1.json",
        blaVersion: "3.8.3",
        protectedAt: new Date().toISOString(),
        attestationKind: "ed25519",
        inputSha256: "0".repeat(64),
        protectedSha256: createHash("sha256").update(artifactBytes).digest("hex"),
        detectedFormat: "javascript",
        intensity: "bankrupt",
        defenseScore: 41,
        verificationPassed: false,
      },
      pair.privateKeyPem,
    );
    const manifestPath = `${artifact}.bla-manifest.json`;
    fs.writeFileSync(manifestPath, JSON.stringify(signed, null, 2));

    const lines: string[] = [];
    const spy = vi.spyOn(console, "log").mockImplementation((...args: unknown[]) => {
      lines.push(args.map(String).join(" "));
    });
    try {
      await expect(
        runCli(["verify-manifest", manifestPath, "--allow-embedded-key-only"]),
      ).resolves.toBe(0);
    } finally {
      spy.mockRestore();
    }
    expect(lines.join("\n")).toMatch(/VALID: .*verification failed for the run/);
  });
});