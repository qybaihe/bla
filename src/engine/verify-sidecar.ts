import { dirname, resolve } from "node:path";
import { detectArtifactFormat } from "../core/detector.js";
import { readBoundedRegularFile } from "../core/bounded-read.js";
import { unpackAsarBuffer } from "../shields/formats/asar.js";
import { hasAsarSidecarRuntimePreamble } from "../shields/runtime/sidecar-loaders/asar.js";
import {
  BUN_SIDECAR_COMPANION_SUFFIX,
  MAX_SIDECAR_VERIFY_PART_BYTES,
  isGgufSidecarLoaderHookWired,
  isPycSidecarLoaderHookWired,
  isSafetensorsSidecarLoaderHookWired,
  isSqliteSidecarLoaderHookWired,
  isWasmSidecarLoaderHookWired,
  verifyAsarSidecarArchiveNote,
  verifyBunSidecarCompanionNote,
  verifyGgufSidecarMetadataNote,
  verifyPycSidecarMarshalNote,
  verifySafetensorsSidecarMetadataNote,
  verifyDexSidecarStringPoolNote,
  verifySqliteSidecarSchemaComment,
  verifyWasmSidecarCustomSection,
} from "../shields/runtime/sidecar-entangle.js";

/**
 * Ceiling on a sidecar-verifiable entry. The offline verifiers hash the entry in
 * memory, so a multi-gigabyte path (a sparse file, a mistyped glob) would exhaust
 * memory instead of reporting that it cannot be verified. 256 MiB keeps every
 * realistic entangled artifact — a JS bundle, an `.asar`, a `.wasm`, a native
 * executable — inside the bound.
 */
export const MAX_SIDECAR_ENTRY_BYTES = MAX_SIDECAR_VERIFY_PART_BYTES;

/** Ceiling on the `<entry>.bla-sidecar.v1.json` companion note (a small JSON note). */
const MAX_SIDECAR_COMPANION_BYTES = 8 * 1024 * 1024;

export type SidecarVerifierKind =
  | "entry-too-large"
  | "bun-companion-note"
  | "wasm-custom-section"
  | "asar-archive-note"
  | "pyc-marshal-note"
  | "gguf-metadata-note"
  | "safetensors-metadata-note"
  | "dex-string-pool-note"
  | "sqlite-schema-comment"
  | "runtime-only"
  | "entry-missing"
  | "entry-not-regular";

export type SidecarEnforcement =
  | "runtime-fail-closed"
  | "host-verify-only"
  | "not-applicable";

export interface SidecarVerifyReport {
  readonly ok: boolean;
  readonly entryPath: string;
  readonly format: string;
  readonly verifier: SidecarVerifierKind;
  readonly reason: string;
  /**
   * Whether the verified binding fails closed at runtime, is only checked by
   * this host verifier, or has no applicable binding to enforce.
   */
  readonly enforcement: SidecarEnforcement;
  /** True when a same-directory / in-archive runtime loader hook was detected. */
  readonly loaderHookApplied?: boolean;
  readonly expectedHex?: string;
  readonly measuredHex?: string;
}

function report(
  ok: boolean,
  entryPath: string,
  format: string,
  verifier: SidecarVerifierKind,
  reason: string,
  enforcement: SidecarEnforcement,
  extra: { expectedHex?: string; measuredHex?: string; loaderHookApplied?: boolean } = {},
): SidecarVerifyReport {
  return {
    ok,
    entryPath,
    format,
    verifier,
    reason,
    enforcement,
    ...(extra.loaderHookApplied !== undefined
      ? { loaderHookApplied: extra.loaderHookApplied }
      : {}),
    ...(extra.expectedHex !== undefined ? { expectedHex: extra.expectedHex } : {}),
    ...(extra.measuredHex !== undefined ? { measuredHex: extra.measuredHex } : {}),
  };
}

function asarHasRuntimePreamble(bytes: Buffer): boolean {
  try {
    return unpackAsarBuffer(bytes).some(
      (member) =>
        member.link === undefined &&
        /\.(?:[cm]?js)$/i.test(member.relativePath) &&
        hasAsarSidecarRuntimePreamble(Buffer.from(member.content).toString("utf8")),
    );
  } catch {
    return false;
  }
}

/**
 * Offline strip⇒fail verification for an artifact's sidecar entanglement.
 * Dispatches to the format-specific `verify*Sidecar*` host check; formats
 * whose binding only exists inside the runtime preamble are reported as
 * `runtime-only` instead of being silently treated as verified.
 */
export function verifySidecarTarget(
  entryPath: string,
  baseDir?: string,
): SidecarVerifyReport {
  const abs = resolve(entryPath);
  const entry = readBoundedRegularFile(abs, MAX_SIDECAR_ENTRY_BYTES);
  if (entry.kind === "missing") {
    return report(false, abs, "unknown", "entry-missing", "entry path not found", "not-applicable");
  }
  if (entry.kind === "not-regular") {
    return report(false, abs, "unknown", "entry-not-regular", entry.detail, "not-applicable");
  }
  const format = detectArtifactFormat(abs);
  if (entry.kind === "too-large") {
    return report(
      false,
      abs,
      format,
      "entry-too-large",
      `entry is ${entry.bytes} bytes, above the ${MAX_SIDECAR_ENTRY_BYTES}-byte offline-verify ceiling; refusing to read it whole`,
      "not-applicable",
    );
  }
  const bytes = entry.bytes;
  const dir = baseDir !== undefined ? resolve(baseDir) : dirname(abs);

  switch (format) {
    case "wasm": {
      const result = verifyWasmSidecarCustomSection({ wasmBytes: bytes, baseDir: dir });
      const loaderHookApplied = isWasmSidecarLoaderHookWired({ wasmBytes: bytes, wasmPath: abs });
      return report(
        result.ok,
        abs,
        format,
        "wasm-custom-section",
        result.ok
          ? "wasm sidecar custom section intact"
          : (result.reason ?? "wasm sidecar verification failed"),
        loaderHookApplied ? "runtime-fail-closed" : "host-verify-only",
        { expectedHex: result.expectedHex, measuredHex: result.measuredHex, loaderHookApplied },
      );
    }
    case "electron-asar": {
      const result = verifyAsarSidecarArchiveNote({ asarBytes: bytes });
      const loaderHookApplied = asarHasRuntimePreamble(bytes);
      return report(
        result.ok,
        abs,
        format,
        "asar-archive-note",
        result.ok
          ? "asar archive note intact"
          : (result.reason ?? "asar sidecar verification failed"),
        loaderHookApplied ? "runtime-fail-closed" : "host-verify-only",
        { expectedHex: result.expectedHex, measuredHex: result.measuredHex, loaderHookApplied },
      );
    }
    case "python-pyc": {
      const result = verifyPycSidecarMarshalNote({ entryBytes: bytes, baseDir: dir });
      const loaderHookApplied = isPycSidecarLoaderHookWired({ pycBytes: bytes, pycPath: abs });
      return report(
        result.ok,
        abs,
        format,
        "pyc-marshal-note",
        result.ok
          ? "pyc marshal note intact"
          : (result.reason ?? "pyc sidecar verification failed"),
        loaderHookApplied ? "runtime-fail-closed" : "host-verify-only",
        { expectedHex: result.expectedHex, measuredHex: result.measuredHex, loaderHookApplied },
      );
    }
    case "model-gguf": {
      const result = verifyGgufSidecarMetadataNote({ entryBytes: bytes, baseDir: dir });
      const loaderHookApplied = isGgufSidecarLoaderHookWired({ ggufBytes: bytes, ggufPath: abs });
      return report(
        result.ok,
        abs,
        format,
        "gguf-metadata-note",
        result.ok
          ? "gguf metadata note intact"
          : (result.reason ?? "gguf sidecar verification failed"),
        loaderHookApplied ? "runtime-fail-closed" : "host-verify-only",
        { expectedHex: result.expectedHex, measuredHex: result.measuredHex, loaderHookApplied },
      );
    }
    case "model-safetensors": {
      const result = verifySafetensorsSidecarMetadataNote({
        entryBytes: bytes,
        baseDir: dir,
      });
      const loaderHookApplied = isSafetensorsSidecarLoaderHookWired({
        safetensorsBytes: bytes,
        safetensorsPath: abs,
      });
      return report(
        result.ok,
        abs,
        format,
        "safetensors-metadata-note",
        result.ok
          ? "safetensors metadata note intact"
          : (result.reason ?? "safetensors sidecar verification failed"),
        loaderHookApplied ? "runtime-fail-closed" : "host-verify-only",
        { expectedHex: result.expectedHex, measuredHex: result.measuredHex, loaderHookApplied },
      );
    }
    case "android-dex": {
      const result = verifyDexSidecarStringPoolNote({
        entryBytes: bytes,
        baseDir: dir,
      });
      return report(
        result.ok,
        abs,
        format,
        "dex-string-pool-note",
        result.ok
          ? "dex string-pool note intact"
          : (result.reason ?? "dex sidecar verification failed"),
        "host-verify-only",
        { expectedHex: result.expectedHex, measuredHex: result.measuredHex },
      );
    }
    case "sqlite": {
      const result = verifySqliteSidecarSchemaComment({
        entryBytes: bytes,
        baseDir: dir,
      });
      const loaderHookApplied = isSqliteSidecarLoaderHookWired({
        sqliteBytes: bytes,
        sqlitePath: abs,
      });
      return report(
        result.ok,
        abs,
        format,
        "sqlite-schema-comment",
        result.ok
          ? "sqlite schema-comment note intact"
          : (result.reason ?? "sqlite sidecar verification failed"),
        loaderHookApplied ? "runtime-fail-closed" : "host-verify-only",
        { expectedHex: result.expectedHex, measuredHex: result.measuredHex, loaderHookApplied },
      );
    }
    case "native-elf":
    case "native-macho":
    case "native-pe": {
      const companionPath = `${abs}${BUN_SIDECAR_COMPANION_SUFFIX}`;
      const companion = readBoundedRegularFile(companionPath, MAX_SIDECAR_COMPANION_BYTES);
      if (companion.kind === "missing") break;
      if (companion.kind === "too-large") {
        return report(
          false,
          abs,
          format,
          "bun-companion-note",
          `companion note is ${companion.bytes} bytes, above the ${MAX_SIDECAR_COMPANION_BYTES}-byte ceiling; refusing to read it whole`,
          "host-verify-only",
        );
      }
      if (companion.kind === "not-regular") {
        return report(
          false,
          abs,
          format,
          "bun-companion-note",
          `companion note ${companion.detail}`,
          "host-verify-only",
        );
      }
      {
        const result = verifyBunSidecarCompanionNote({
          noteBytes: companion.bytes,
          baseDir: dir,
        });
        return report(
          result.ok,
          abs,
          format,
          "bun-companion-note",
          result.ok
            ? "bun companion note intact"
            : (result.reason ?? "bun companion note verification failed"),
          "host-verify-only",
          { expectedHex: result.expectedHex, measuredHex: result.measuredHex, loaderHookApplied: false },
        );
      }
      break;
    }
  }
  const runtimeEnforced =
    format === "javascript" ||
    format === "typescript" ||
    format === "html-bundle" ||
    format === "python-source";
  return report(
    false,
    abs,
    format,
    "runtime-only",
    runtimeEnforced
      ? `no offline sidecar verifier for ${format}; strip⇒fail binding is checked at runtime`
      : `no offline sidecar verifier for ${format} and no runtime loader hook was detected`,
    runtimeEnforced ? "runtime-fail-closed" : "not-applicable",
  );
}
