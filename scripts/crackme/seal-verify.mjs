/**
 * Shared seal verification for challenge runners (SF-11).
 *
 * A runner stages sealed artifacts into a temp dir and executes them. Before
 * any spawn, every staged byte must match the public commitment in SEAL.json
 * (sha256 + byte length). A mismatch — tampered `core.wasm`, swapped
 * `license.cjs`, truncated archive — refuses to run instead of executing
 * unverified code.
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export function sha256Hex(data) {
  return createHash("sha256").update(data).digest("hex");
}

/**
 * Verify `staged` (map of seal-relative path → absolute staged file) against
 * `seal` (parsed SEAL.json). Artifact maps live under `artifacts` (v6/v8/v9)
 * or `files` (v7). Throws on the first mismatch; returns the checked count.
 */
export function verifySealedArtifacts(seal, staged) {
  const table = seal.artifacts ?? seal.files;
  if (!table || typeof table !== "object") {
    throw new Error("SEAL.json carries no artifacts/files table; refusing to run unverified challenge code");
  }
  let checked = 0;
  for (const [rel, file] of Object.entries(staged)) {
    const entry = table[rel];
    if (!entry || typeof entry.sha256 !== "string") {
      throw new Error(`SEAL.json has no commitment for staged artifact ${rel}; refusing to run`);
    }
    const bytes = readFileSync(file);
    const actual = sha256Hex(bytes);
    if (actual !== entry.sha256.toLowerCase()) {
      throw new Error(`Seal mismatch for ${rel}: staged sha256 ${actual} != committed ${entry.sha256}`);
    }
    if (typeof entry.bytes === "number" && bytes.length !== entry.bytes) {
      throw new Error(`Seal mismatch for ${rel}: staged ${bytes.length} bytes != committed ${entry.bytes} bytes`);
    }
    checked++;
  }
  return checked;
}

/** Load `<versionDir>/SEAL.json` and verify `staged` against it. */
export function verifyRunnerSeal(versionDir, staged) {
  const sealPath = join(versionDir, "SEAL.json");
  let seal;
  try {
    seal = JSON.parse(readFileSync(sealPath, "utf8"));
  } catch (err) {
    throw new Error(`Cannot read ${sealPath} (${err.message}); refusing to run unverified challenge code`);
  }
  return verifySealedArtifacts(seal, staged);
}
