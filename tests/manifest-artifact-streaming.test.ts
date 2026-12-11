import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, symlinkSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { generateManifestSigningKeyPair, signManifestPayload } from "../src/core/manifest-signing.js";
import { verifyManifestFile } from "../src/core/manifest-verify.js";

const fsSpy = vi.hoisted(() => ({ forbiddenWholeFileRead: "" }));

vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    readFileSync: ((path: Parameters<typeof actual.readFileSync>[0], ...rest: unknown[]) => {
      if (typeof path === "string" && path === fsSpy.forbiddenWholeFileRead) {
        throw new Error("BLA_TEST_WHOLE_FILE_READ");
      }
      return (actual.readFileSync as (...args: unknown[]) => unknown)(path, ...rest);
    }) as typeof actual.readFileSync,
  };
});

const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-manifest-stream-"));
  tempDirs.push(dir);
  return dir;
}

function signedManifest(dir: string, artifact: Buffer): { manifestPath: string; keyPath: string } {
  const pair = generateManifestSigningKeyPair();
  const manifestPath = join(dir, "artifact.bla-manifest.json");
  const keyPath = join(dir, "public.pem");
  writeFileSync(
    manifestPath,
    JSON.stringify(
      signManifestPayload(
        {
          schema: "bla-manifest/v1",
          detectedFormat: "javascript",
          protectedSha256: createHash("sha256").update(artifact).digest("hex"),
        },
        pair.privateKeyPem,
      ),
      null,
      2,
    ),
    "utf8",
  );
  writeFileSync(keyPath, pair.publicKeyPem, "utf8");
  return { manifestPath, keyPath };
}

describe("manifest artifact verification reads", () => {
  it("verifies an artifact larger than one read chunk", () => {
    const dir = scratch();
    const artifact = Buffer.alloc(2 * 1024 * 1024 + 17, 0x41);
    const artifactPath = join(dir, "app.js");
    writeFileSync(artifactPath, artifact);
    const { manifestPath, keyPath } = signedManifest(dir, artifact);

    const result = verifyManifestFile(manifestPath, keyPath, artifactPath);
    expect(result).toMatchObject({ ok: true, artifactVerified: true });
  });

  it("hashes the artifact without a whole-file read", () => {
    const dir = scratch();
    const artifact = Buffer.alloc(1024 * 1024 + 3, 0x42);
    const artifactPath = join(dir, "app.js");
    writeFileSync(artifactPath, artifact);
    const { manifestPath, keyPath } = signedManifest(dir, artifact);

    fsSpy.forbiddenWholeFileRead = artifactPath;
    try {
      const result = verifyManifestFile(manifestPath, keyPath, artifactPath);
      expect(result).toMatchObject({ ok: true, artifactVerified: true });
    } finally {
      fsSpy.forbiddenWholeFileRead = "";
    }
  });

  it("refuses an artifact above the size ceiling instead of hashing it forever", () => {
    const dir = scratch();
    const artifactPath = join(dir, "huge.js");
    writeFileSync(artifactPath, "x");
    // Sparse: the file reports 256 MiB + 1 without writing those bytes.
    truncateSync(artifactPath, 256 * 1024 * 1024 + 1);
    const { manifestPath, keyPath } = signedManifest(dir, Buffer.from("x"));

    const result = verifyManifestFile(manifestPath, keyPath, artifactPath);

    expect(result).toMatchObject({ ok: false, artifactVerified: false });
    expect(result.reason).toMatch(/artifact ceiling/);
  });

  it("refuses a final-component symlink instead of hashing its target", () => {
    const dir = scratch();
    const artifact = Buffer.from("module.exports = 1;\n");
    const artifactPath = join(dir, "app.js");
    const linkPath = join(dir, "linked.js");
    writeFileSync(artifactPath, artifact);
    try {
      symlinkSync(artifactPath, linkPath);
    } catch {
      // Windows without developer mode cannot create symlinks; nothing to test.
      return;
    }
    const { manifestPath, keyPath } = signedManifest(dir, artifact);

    const result = verifyManifestFile(manifestPath, keyPath, linkPath);
    expect(result.ok).toBe(false);
    expect(result.artifactVerified).toBe(false);
    expect(result.reason).toMatch(/symlink|regular file/i);
  });

  it("reads the pinned public key through a guarded descriptor, not a whole-file read", () => {
    const dir = scratch();
    const artifact = Buffer.from("module.exports = 1;\n");
    const artifactPath = join(dir, "app.js");
    writeFileSync(artifactPath, artifact);
    const { manifestPath, keyPath } = signedManifest(dir, artifact);

    fsSpy.forbiddenWholeFileRead = keyPath;
    try {
      const result = verifyManifestFile(manifestPath, keyPath, artifactPath);
      expect(result).toMatchObject({ ok: true, pinned: true, artifactVerified: true });
    } finally {
      fsSpy.forbiddenWholeFileRead = "";
    }
  });

  it("refuses a symlinked pinned public key", () => {
    const dir = scratch();
    const artifact = Buffer.from("module.exports = 1;\n");
    const artifactPath = join(dir, "app.js");
    writeFileSync(artifactPath, artifact);
    const { manifestPath, keyPath } = signedManifest(dir, artifact);
    const aliasPath = join(dir, "alias.pem");
    try {
      symlinkSync(keyPath, aliasPath);
    } catch {
      // Windows without developer mode cannot create symlinks; nothing to test.
      return;
    }

    const result = verifyManifestFile(manifestPath, aliasPath, artifactPath);
    expect(result.ok).toBe(false);
    expect(result.pinned).toBe(false);
    expect(result.reason).toMatch(/symlink|regular file/i);
  });
});
