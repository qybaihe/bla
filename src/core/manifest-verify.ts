import { createHash, createPublicKey, timingSafeEqual } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
} from "node:fs";
import { resolve } from "node:path";
import { verifyManifestSignature } from "./manifest-signing.js";

/**
 * A signed manifest is a few kilobytes. Anything past this is not a manifest we
 * can afford to parse on someone else's say-so, so the read goes through one
 * guarded descriptor that refuses a symlink, caps the size, and re-checks the
 * file after the read.
 */
const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;

/** Read granularity for artifact hashing; verification must not load the artifact whole. */
const HASH_CHUNK_BYTES = 1024 * 1024;

/** A pinned public key is a small PEM; anything larger is not one we read. */
const MAX_PINNED_KEY_BYTES = 64 * 1024;

/**
 * Read a pinned public key through one guarded descriptor. A final-component
 * symlink is refused, the read is size-capped, and the descriptor is re-checked
 * against the pre-open `lstat`, so a path that swaps files between the two calls
 * cannot substitute another key.
 */
function readPinnedPublicKeyOrThrow(pemPath: string): string {
  const resolved = resolve(pemPath);
  const linkStats = lstatSync(resolved, { throwIfNoEntry: false });
  if (linkStats === undefined || linkStats.isSymbolicLink() || !linkStats.isFile()) {
    throw new Error(`${resolved} is not a regular file (symlinks are not followed)`);
  }
  if (linkStats.size > MAX_PINNED_KEY_BYTES) {
    throw new Error(`pinned public key exceeds the ${MAX_PINNED_KEY_BYTES}-byte size limit: ${resolved}`);
  }
  let fd: number | undefined;
  try {
    fd = openSync(
      resolved,
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    );
    const stat = fstatSync(fd);
    if (
      !stat.isFile() ||
      stat.dev !== linkStats.dev ||
      stat.ino !== linkStats.ino ||
      stat.size > MAX_PINNED_KEY_BYTES
    ) {
      throw new Error("pinned public key changed before opening");
    }
    const buffer = Buffer.alloc(stat.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = readSync(fd, buffer, length, buffer.length - length, null);
      if (count === 0) break;
      length += count;
    }
    const after = fstatSync(fd);
    if (
      length !== stat.size ||
      after.size !== stat.size ||
      after.mtimeMs !== stat.mtimeMs ||
      after.ctimeMs !== stat.ctimeMs
    ) {
      throw new Error("pinned public key changed while it was being read");
    }
    return buffer.subarray(0, length).toString("utf8");
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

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
  const fd = openSync(
    absPath,
    constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
  );
  try {
    const before = fstatSync(fd);
    if (
      !before.isFile() ||
      before.dev !== linkStats.dev ||
      before.ino !== linkStats.ino
    ) {
      throw new Error(`${absPath} changed before it could be hashed`);
    }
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
      after.mtimeMs !== before.mtimeMs ||
      after.ctimeMs !== before.ctimeMs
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
  /**
   * Machine-readable authentication verdict for release gates: true only
   * when a caller-pinned trusted key matched **and** the signature
   * verified. By default `ok` is false unless `authenticated` is true;
   * the only way to get `ok: true` with `authenticated: false` is the
   * explicit `allowEmbeddedKeyOnly` opt-out ("signed by the embedded key
   * only" — anyone can re-sign their own edits with a fresh keypair).
   */
  readonly authenticated: boolean;
  /** True when the protected artifact file's SHA-256 was checked and matched `protectedSha256`. */
  readonly artifactVerified: boolean;
  readonly reason: string;
  /**
   * The manifest's own stage-4 verdict. `undefined` when the manifest predates
   * the field: the run recorded no verdict, which is not a pass.
   */
  readonly verificationPassed?: boolean;
}

function normalizePublicKeyPem(pem: string): string {
  const key = createPublicKey(pem);
  if (key.asymmetricKeyType !== "ed25519") throw new TypeError("expected an Ed25519 public key");
  return String(key.export({ type: "spki", format: "pem" }));
}

/**
 * Verify a `.bla-manifest.json` file.
 *
 * Authentication is required by default: without a caller-pinned
 * `publicKeyPath` that matches the embedded key, the result is refused
 * (`ok: false`, "not authenticated") because an embedded-key-only signature
 * proves nothing (an attacker can re-sign their own edits). Pass
 * `allowEmbeddedKeyOnly: true` only to accept that weaker proof explicitly
 * (diagnostics), or `requirePinnedKey: true` to say the same thing loudly.
 *
 * When `artifactPath` is supplied — or when `<artifact>.bla-manifest.json` sits
 * adjacent to a regular file `<artifact>` — `protectedSha256` in the manifest is
 * also checked against the on-disk artifact bytes.
 */
/**
 * Read the attestation manifest through one guarded descriptor, the same way
 * the pinned key and the artifact hash are read. A final-component symlink is
 * refused, the read is capped at `MAX_MANIFEST_BYTES`, and the descriptor is
 * re-checked against the pre-open `lstat` so a path swapped between the two
 * calls cannot substitute another file. The earlier `statSync` plus
 * `readFileSync` shape promised a size guarantee it could not keep.
 */
function readManifestSourceOrThrow(absManifest: string): string {
  const linkStats = lstatSync(absManifest, { throwIfNoEntry: false });
  if (linkStats === undefined || linkStats.isSymbolicLink() || !linkStats.isFile()) {
    throw new Error(`${absManifest} is not a regular file (symlinks are not followed)`);
  }
  if (linkStats.size > MAX_MANIFEST_BYTES) {
    throw new Error(
      `manifest is ${linkStats.size} bytes (limit ${MAX_MANIFEST_BYTES}); refusing to parse it`,
    );
  }
  let fd: number | undefined;
  try {
    fd = openSync(
      absManifest,
      constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0),
    );
    const stat = fstatSync(fd);
    if (
      !stat.isFile() ||
      stat.dev !== linkStats.dev ||
      stat.ino !== linkStats.ino ||
      stat.size > MAX_MANIFEST_BYTES
    ) {
      throw new Error("manifest changed before opening");
    }
    const buffer = Buffer.alloc(stat.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = readSync(fd, buffer, length, buffer.length - length, null);
      if (count === 0) break;
      length += count;
    }
    const after = fstatSync(fd);
    if (
      length !== stat.size ||
      after.size !== stat.size ||
      after.mtimeMs !== stat.mtimeMs ||
      after.ctimeMs !== stat.ctimeMs
    ) {
      throw new Error("manifest changed while it was being read");
    }
    return buffer.subarray(0, length).toString("utf8");
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

export function verifyManifestFile(
  manifestPath: string,
  publicKeyPath?: string,
  artifactPath?: string,
  options: {
    readonly requirePinnedKey?: boolean;
    readonly requireArtifact?: boolean;
    /**
     * Explicit opt-out from the authenticated-by-default gate. When true, a
     * valid embedded-key-only signature yields `ok: true` with
     * `authenticated: false`. Default false.
     */
    readonly allowEmbeddedKeyOnly?: boolean;
  } = {},
): ManifestVerifyResult {
  const absManifest = resolve(manifestPath);
  let manifest: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(readManifestSourceOrThrow(absManifest));
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {
        ok: false,
        signed: false,
        pinned: false,
        authenticated: false,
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
      authenticated: false,
      artifactVerified: false,
      reason: `cannot read manifest: ${message}`,
    };
  }
  const verificationPassed =
    typeof manifest.verificationPassed === "boolean" ? manifest.verificationPassed : undefined;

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
      authenticated: false,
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
        authenticated: false,
        artifactVerified: false,
        reason: "manifest signature has no public key",
      };
    }
    try {
      // Byte compare, constant time, matching the DER comparison the
      // signature-level verifier already performs (manifest-signature-
      // verification.ts). The key is public, so this is defence in depth.
      const expected = Buffer.from(
        normalizePublicKeyPem(readPinnedPublicKeyOrThrow(publicKeyPath)),
        "utf8",
      );
      const actual = Buffer.from(normalizePublicKeyPem(embedded), "utf8");
      if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) {
        return {
          ok: false,
          signed: true,
          pinned: false,
          authenticated: false,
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
        authenticated: false,
        artifactVerified: false,
        reason: `cannot read pinned public key: ${message}`,
      };
    }
  }

  const sigOk = verifyManifestSignature(manifest);
  if (!sigOk) {
    // A manifest signed before `sorted-keys-v1` verifies over its original key
    // order, so a formatter or a JSON round-trip through a differently ordered
    // writer invalidates it. Say that, instead of a bare "signature invalid"
    // that reads like tampering.
    const legacySignature =
      (rawSignature as { canonicalization?: unknown }).canonicalization === undefined;
    return {
      ok: false,
      signed: true,
      pinned,
      authenticated: false,
      artifactVerified: false,
      reason: legacySignature
        ? "signature invalid (legacy pre-sorted-keys-v1 signature: it covers the original key order, so re-serialising or reordering the manifest invalidates it)"
        : "signature invalid",
    };
  }

  // Authenticated by default (SF-17): an embedded-key-only signature is not
  // accepted unless the caller opted in explicitly. `requirePinnedKey` keeps
  // its historical meaning and now matches the default.
  if (!pinned && options.allowEmbeddedKeyOnly !== true) {
    return {
      ok: false,
      signed: true,
      pinned: false,
      authenticated: false,
      artifactVerified: false,
      reason:
        "manifest signature is not authenticated: a pinned public key is required (pass --public-key <pem>), or pass allowEmbeddedKeyOnly to accept the embedded key only",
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
      authenticated: false,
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
        authenticated: false,
        artifactVerified: false,
        reason: "manifest is missing a valid 64-hex protectedSha256 field for artifact verification",
      };
    }
    try {
      const actualSha = hashArtifactBytesSync(resolvedArtifactPath);
      const expectedHex = expectedSha.toLowerCase();
      // Compare the digests as bytes, constant time, the way the pinned-key check
      // does. The digest is public (it is carried inside the signed manifest), so
      // this is defence in depth rather than a reachable timing oracle.
      const digestMismatch =
        actualSha.length !== expectedHex.length ||
        !timingSafeEqual(Buffer.from(actualSha, "hex"), Buffer.from(expectedHex, "hex"));
      if (digestMismatch) {
        return {
          ok: false,
          signed: true,
          pinned,
          authenticated: false,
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
        authenticated: false,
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
    authenticated: pinned,
    artifactVerified,
    reason: `signature valid (${keyNote}${artifactNote})`,
    ...(verificationPassed !== undefined ? { verificationPassed } : {}),
  };
}
