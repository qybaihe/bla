import { SeededPrng } from "../../core/prng.js";
import type { ProtectionIntensity } from "../../core/types.js";
import { REA_INTERNAL_LIMITS } from "../../identity.js";
import { ASAR_DECOY_DIRECTORY, type VirtualAsarFile } from "../formats/asar.js";

/**
 * REA ASAR header admission limits — values centralized in
 * `REA_INTERNAL_LIMITS` (`src/identity.ts`) so `verify:rea` drift checks cover
 * them alongside every other REA constant.
 */
export const REA_ASAR_HEADER_LIMITS = {
  DEFAULT_ASAR_MAX_HEADER_BYTES: REA_INTERNAL_LIMITS.ASAR_DEFAULT_MAX_HEADER_BYTES,
  MAXIMUM_ASAR_MAX_HEADER_BYTES: REA_INTERNAL_LIMITS.ASAR_MAXIMUM_MAX_HEADER_BYTES,
} as const;

export interface AsarHeaderAmplificationPlan {
  readonly files: readonly VirtualAsarFile[];
  readonly estimatedHeaderBytes: number;
  readonly exceedsDefaultAdmission: boolean;
}

/**
 * Generates virtual decoy enclave manifest entries inside an Electron `.asar`
 * archive so REA's `admitAsarHeader` trips `DEFAULT_ASAR_MAX_HEADER_BYTES`
 * (16 MiB) at bankrupt intensity. The Pickle JSON header grows through more
 * members with portable basenames and small bodies.
 */
export function generateAsarHeaderDecoyFiles(
  prng: SeededPrng,
  intensity: ProtectionIntensity = "balanced",
): readonly VirtualAsarFile[] {
  return planAsarHeaderAmplification(prng, intensity).files;
}

/** Two-segment plausible Electron asset roots (`packAsarBuffer` allocates `<parent>/<leaf>`). */
const ASAR_DECOY_ASSET_ROOTS: readonly { readonly dir: string; readonly kind: "locale" | "chunk" }[] = [
  { dir: "assets/i18n", kind: "locale" },
  { dir: "assets/locales", kind: "locale" },
  { dir: "assets/catalogs", kind: "locale" },
  { dir: "static/chunks", kind: "chunk" },
  { dir: "static/media", kind: "chunk" },
  { dir: "static/segments", kind: "chunk" },
];

const ASAR_DECOY_LOCALES: readonly string[] = [
  "en-US", "de-DE", "fr-FR", "ja-JP", "zh-CN", "es-ES", "ko-KR", "pt-BR",
];

const ASAR_DECOY_FILE_STEMS: readonly string[] = [
  "messages", "bundle", "chunk", "catalog", "segment", "manifest", "strings", "module",
];

/** Deterministic path-safe padding of an exact length (no `aaaa…` tell, fixed header cost). */
function buildPathPad(prng: SeededPrng, length: number): string {
  let out = "";
  while (out.length < length) {
    const word = prng.pick(["seg", "mod", "pkg", "sub", "idx", "ref", "tpl", "res"] as const);
    out += `${word}-${prng.hex(3)}-`;
  }
  const sliced = out.slice(0, length);
  return sliced.endsWith("-") ? `${sliced.slice(0, -1)}0` : sliced;
}

export function planAsarHeaderAmplification(
  prng: SeededPrng,
  intensity: ProtectionIntensity = "balanced",
): AsarHeaderAmplificationPlan {
  // At bankrupt intensity, basenames and integrity metadata alone
  // contribute more than 16 MiB to the header.
  // lower intensities: inventory chaff only (header stays well under admission).
  const count =
    intensity === "stealth"
      ? 4
      : intensity === "balanced"
        ? 8
        : intensity === "maximum"
          ? 64
          : 48_000;
  const pathPadLen =
    intensity === "stealth"
      ? 24
      : intensity === "balanced"
        ? 48
        : intensity === "maximum"
          ? 140
          : 150;
  const pathPrng = prng.derive("asar.header.paths");
  const root = pathPrng.pick(ASAR_DECOY_ASSET_ROOTS);
  const directory = root.dir;
  const bucket =
    root.kind === "locale"
      ? pathPrng.pick(ASAR_DECOY_LOCALES)
      : `${pathPrng.hex(8)}`;
  const fileStem = pathPrng.pick(ASAR_DECOY_FILE_STEMS);
  const tag = prng.hex(3);
  const pad = buildPathPad(pathPrng, pathPadLen);
  const files: VirtualAsarFile[] = [];

  for (let i = 0; i < count; i++) {
    const batch = Math.floor(i / 256);
    const relPath = `${directory}/${bucket}/batch-${batch}/${fileStem}-${tag}-${pad}_${i}.json`;
    const body = JSON.stringify({
      id: i,
      bucket,
      revision: prng.hex(8),
      bundled: true,
    });
    files.push({
      relativePath: relPath,
      content: Buffer.from(body, "utf8"),
      [ASAR_DECOY_DIRECTORY]: directory,
    });
  }

  // Lower bound using each basename and the packed-file integrity record.
  const estimatedHeaderBytes = files.reduce(
    (sum, f) => sum + f.relativePath.slice(f.relativePath.lastIndexOf("/") + 1).length + 185,
    64,
  );

  return {
    files,
    estimatedHeaderBytes,
    exceedsDefaultAdmission:
      estimatedHeaderBytes > REA_ASAR_HEADER_LIMITS.DEFAULT_ASAR_MAX_HEADER_BYTES,
  };
}
