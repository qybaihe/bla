import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
} from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { canonicalManifestJson, type ManifestSignature } from "./manifest-signature-verification.js";

// Keep the original signing API; consumers that only verify can import the
// implementation without pulling in private-key handling or key generation.
export { canonicalManifestJson, verifyManifestSignature, type ManifestSignature } from "./manifest-signature-verification.js";

export interface ManifestSigningKeyPair {
  readonly privateKeyPem: string;
  readonly publicKeyPem: string;
}

/** Generate a fresh ed25519 keypair (PKCS8 private + SPKI public, PEM). */
export function generateManifestSigningKeyPair(): ManifestSigningKeyPair {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  return {
    privateKeyPem: String(privateKey.export({ type: "pkcs8", format: "pem" })),
    publicKeyPem: String(publicKey.export({ type: "spki", format: "pem" })),
  };
}

/**
 * Sign a manifest payload. Returns the payload plus an embedded `signature`.
 * The signature covers the payload serialized with recursively sorted keys.
 */
export function signManifestPayload<T extends object>(
  payload: T,
  privateKeyPem: string,
): T & { readonly signature: ManifestSignature } {
  const privateKey = createPrivateKey(privateKeyPem);
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new TypeError("Manifest signing requires an Ed25519 private key");
  }
  // Verification excludes the reserved signature member. Re-signing must use
  // the same payload rather than signing the signature that will be replaced.
  const { signature: _previous, ...unsigned } = payload as T & { signature?: unknown };
  const canonical = canonicalManifestJson(unsigned);
  const value = cryptoSign(null, Buffer.from(canonical, "utf8"), privateKey).toString("base64");
  const publicKeyPem = String(
    createPublicKey(privateKey).export({ type: "spki", format: "pem" }),
  );
  return {
    ...payload,
    signature: { algorithm: "ed25519", publicKey: publicKeyPem, value, canonicalization: "sorted-keys-v1" },
  };
}

/**
 * Resolve the signing private key PEM from an explicit path (required when
 * signing is requested — fail closed instead of silently emitting unsigned).
 */
export function readManifestSigningKeyOrThrow(keyPath: string): string {
  if (typeof keyPath !== "string" || keyPath.trim().length === 0) {
    throw new Error(
      "Manifest signing requires a private key path (CLI --manifest-key <path>, MCP manifest_key_path).",
    );
  }
  const resolved = isAbsolute(keyPath) ? keyPath : resolve(process.cwd(), keyPath);
  // A signing key is a security-relevant read: refuse a final-component symlink
  // (same rule manifest verification applies) so the key path cannot quietly
  // alias another file.
  const linkStats = lstatSync(resolved, { throwIfNoEntry: false });
  if (linkStats === undefined || linkStats.isSymbolicLink() || !linkStats.isFile()) {
    throw new Error(
      `Manifest signing key not readable: ${resolved} (expected a regular file; symlinks are not followed)`,
    );
  }
  const maxKeyBytes = 64 * 1024;
  if (linkStats.size > maxKeyBytes) {
    throw new Error(`Manifest signing key exceeds the 64 KiB size limit: ${resolved}`);
  }
  let fd: number | undefined;
  try {
    fd = openSync(resolved, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.dev !== linkStats.dev || stat.ino !== linkStats.ino || stat.size > maxKeyBytes) {
      throw new Error("Signing key changed before opening");
    }
    const buffer = Buffer.alloc(stat.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = readSync(fd, buffer, length, buffer.length - length, null);
      if (count === 0) break;
      length += count;
    }
    const after = fstatSync(fd);
    if (length !== stat.size || after.size !== stat.size ||
        after.mtimeMs !== stat.mtimeMs || after.ctimeMs !== stat.ctimeMs) {
      throw new Error("Signing key changed during reading");
    }
    return buffer.subarray(0, length).toString("utf8");
  } catch {
    throw new Error(`Manifest signing key not readable: ${resolved}`);
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}
