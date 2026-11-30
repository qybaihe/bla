import { createHash, createPublicKey } from "node:crypto";
import { closeSync, fstatSync, lstatSync, openSync, readFileSync, readSync, statSync } from "node:fs";
import { resolve } from "node:path";
import { verifyManifestSignature } from "./manifest-signing.js";

/**
 * A signed manifest is a few kilobytes. Anything past this is not a manifest we
 * can afford to parse on someone else's say-so (`statSync` guarantees it before
 * the read, so a multi-gigabyte file is never loaded).
 */
const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;

/** Read granularity for artifact hashing; verification must not load the artifact whole. */
const HASH_CHUNK_BYTES = 1024 * 1024;

/**
 * SHA-256 of a protected artifact, read through one descriptor in fixed chunks.
 *
 * `lstat` rejects a final-component symlink (the standalone `bla-readonly`
 * verifier applies the same rule), and the before/after `fstat` refuses an
 * artifact that changed while it was being hashed, so the digest always
 * describes the bytes that were actually observed.
 */
function hashArtifactBytesSync(absPath: string): string {
  const linkStats = lstatSync(absPath, { throwIfNoEntry: false });
  if (linkStats === undefined || linkStats.isSymbolicLink() || !linkStats.isFile()) {
    throw new Error(`${absPath} is not a regular file (symlinks are not followed)`);
  }
  const fd = openSync(absPath, "r");
  try {
    const before = fstatSync(fd);
    if (!before.isFile()) throw new Error(`${absPath} is not a regular file`);
    const hash = createHash("sha256");
    const chunk = Buffer.allocUnsafe(Math.min(HASH_CHUNK_BYTES, Math.max(1, before.size)));
    let offset = 0;
    for (;;) {
      const read = readSync(fd, chunk, 0, chunk.length, offset);
      if (read <= 0) break;
      hash.update(chunk.subarray(0, read));
      offset += read;
    }
    const after = fstatSync(fd);
    if (
      after.size !== before.size ||
      offset !== before.size ||
      after.mtimeMs !== before.mtimeMs
    ) {
      throw new Error("artifact changed while it was being hashed");
    }
    return hash.digest("hex");
  } finally {
    closeSync(fd);
  }
}

export interface ManifestVerifyResult {
  /** Signature bytes (and artifact digest, when checked) are valid. */
  readonly ok: boolean;
  /** A signature object is present. */
  readonly signed: boolean;
  /** The caller supplied a trusted public key that matched the embedded key. */
  readonly pinned: boolean;
  /** True when the protected artifact file's SHA-256 was checked and matched `protectedSha256`. */
  readonly artifactVerified: boolean;
  readonly reason: string;
}

function normalizePublicKeyPem(pem: string): string {
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== "ed25519") throw new TypeError("expected an Ed25519 public key");
  return String(key.export({ type: "spki", format: "pem" }));
}

/**
 * Verify a `.bla-manifest.json` file.
 *
 * Without `publicKeyPath`, this only proves the manifest was signed by the key
 * embedded in it (an attacker can re-sign their own edits). Supply
 * `publicKeyPath` to pin the trusted key.
 *
 * When `artifactPath` is supplied — or when `<artifact>.bla-manifest.json` sits
 * adjacent to a regular file `<artifact>` — `protectedSha256` in the manifest is
 * also checked against the on-disk artifact bytes.
 */
export function verifyManifestFile(
  manifestPath: string,
  publicKeyPath?: string,
  artifactPath?: string,
  options: { readonly requirePinnedKey?: boolean; readonly requireArtifact?: boolean } = {},
): ManifestVerifyResult {
  const absManifest = resolve(manifestPath);
  let manifest: Record<string, unknown>;
  try {
    const manifestStats = statSync(absManifest, { throwIfNoEntry: false });
    if (manifestStats !== undefined && manifestStats.size > MAX_MANIFEST_BYTES) {
      return {
        ok: false,
        signed: false,
        pinned: false,
        artifactVerified: false,
        reason: `manifest is ${manifestStats.size} bytes (limit ${MAX_MANIFEST_BYTES}); refusing to parse it`,
      };
    }
    const parsed: unknown = JSON.parse(readFileSync(absManifest, "utf8"));
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        ok: false,
        signed: false,
        pinned: false,
        artifactVerified: false,
        reason: "manifest must be a JSON object",
      };
    }
    manifest = parsed as Record<string, unknown>;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      signed: false,
      pinned: false,
      artifactVerified: false,
      reason: `cannot read manifest: ${message}`,
    };
  }

  const rawSignature = manifest.signature;
  const signed =
    rawSignature !== undefined &&
    rawSignature !== null &&
    typeof rawSignature === "object" &&
    typeof (rawSignature as { value?: unknown }).value === "string";
  if (!signed) {
    return {
      ok: false,
      signed: false,
      pinned: false,
      artifactVerified: false,
      reason: "manifest is unsigned",
    };
  }

  let pinned = false;
  if (publicKeyPath !== undefined) {
    const embedded = (rawSignature as { publicKey?: unknown }).publicKey;
    if (typeof embedded !== "string") {
      return {
        ok: false,
        signed: true,
        pinned: false,
        artifactVerified: false,
        reason: "manifest signature has no public key",
      };
    }
    try {
      const expected = normalizePublicKeyPem(readFileSync(resolve(publicKeyPath), "utf8"));
      const actual = normalizePublicKeyPem(embedded);
      if (expected !== actual) {
        return {
          ok: false,
          signed: true,
          pinned: false,
          artifactVerified: false,
          reason: "manifest public key does not match the pinned --public-key",
        };
      }
      pinned = true;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        signed: true,
        pinned: false,
        artifactVerified: false,
        reason: `cannot read pinned public key: ${message}`,
      };
    }
  }

  const sigOk = verifyManifestSignature(manifest);
  if (!sigOk) {
    return {
      ok: false,
      signed: true,
      pinned,
      artifactVerified: false,
      reason: "signature invalid",
    };
  }

  if (options.requirePinnedKey === true && !pinned) {
    return {
      ok: false,
      signed: true,
      pinned: false,
      artifactVerified: false,
      reason:
        "manifest signature is not authenticated: a pinned public key is required (pass --public-key <pem>)",
    };
  }

  let resolvedArtifactPath: string | undefined;
  if (artifactPath !== undefined) {
    resolvedArtifactPath = resolve(artifactPath);
  } else if (
    absManifest.endsWith(".bla-manifest.json") &&
    manifest.detectedFormat !== "directory"
  ) {
    const adjacent = absManifest.slice(0, -".bla-manifest.json".length);
    try {
      // lstat, not stat: a link placed beside the manifest is not the artifact
      // it points at, and auto-discovering it would hash bytes outside the tree.
      const adjacentStats = lstatSync(adjacent, { throwIfNoEntry: false });
      if (adjacentStats?.isFile() === true) {
        resolvedArtifactPath = adjacent;
      }
    } catch {
      // Ignore inaccessible or non-file adjacent paths when not explicitly requested.
    }
  }

  let artifactVerified = false;
  if (options.requireArtifact === true && resolvedArtifactPath === undefined) {
    return {
      ok: false,
      signed: true,
      pinned,
      artifactVerified: false,
      reason:
        "artifact verification required but no protected artifact was found; pass --artifact <path> or place the artifact next to the manifest",
    };
  }
  if (resolvedArtifactPath !== undefined) {
    const expectedSha = manifest.protectedSha256;
    if (typeof expectedSha !== "string" || !/^[0-9a-f]{64}$/i.test(expectedSha)) {
      return {
        ok: false,
        signed: true,
        pinned,
        artifactVerified: false,
        reason: "manifest is missing a valid 64-hex protectedSha256 field for artifact verification",
      };
    }
    try {
      const actualSha = hashArtifactBytesSync(resolvedArtifactPath);
      if (actualSha !== expectedSha.toLowerCase()) {
        return {
          ok: false,
          signed: true,
          pinned,
          artifactVerified: false,
          reason: `artifact SHA-256 mismatch (expected ${expectedSha.toLowerCase()}, got ${actualSha})`,
        };
      }
      artifactVerified = true;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      return {
        ok: false,
        signed: true,
        pinned,
        artifactVerified: false,
        reason: `cannot read artifact: ${message}`,
      };
    }
  }

  const keyNote = pinned
    ? "pinned key"
    : "embedded key only — pass --public-key to authenticate";
  const artifactNote = artifactVerified
    ? ", artifact SHA-256 verified"
    : typeof manifest.protectedSha256 === "string"
      ? ", artifact NOT verified — pass --artifact <path> or --require-artifact"
      : "";
  return {
    ok: true,
    signed: true,
    pinned,
    artifactVerified,
    reason: `signature valid (${keyNote}${artifactNote})`,
  };
}
