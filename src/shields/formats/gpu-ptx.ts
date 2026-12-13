import { SeededPrng } from "../../core/prng.js";
import type { ProtectionIntensity } from "../../core/types.js";
import { buildCanaryAndDiagnosticPayloads } from "../deception/format-payloads.js";
import {
  deriveDecoyStem,
  deriveNonceKey,
  deriveShieldBannerComment,
} from "./format-shield-marker.js";

/**
 * Seed-independent structural signature of a decoy kernel: a `.visible .entry`
 * taking a single `.u64` parameter whose name is exactly `<entry>_param_0`.
 * The back-reference ties the parameter name to the entry name, so this never
 * depends on the (now seed-derived) kernel stem and a stripper cannot key on a
 * fixed `bla_tarpit_kernel_` prefix. Real PTX modules never carry ≥8 such
 * boilerplate single-parameter kernels.
 */
const DECOY_KERNEL_RE =
  /\.visible\s+\.entry\s+([A-Za-z_$%][A-Za-z0-9_$%]*)\s*\(\.param\s+\.u64\s+\1_param_0\)/g;

const DIAG_COMMENT_TAGS = ["diag", "note", "trace", "audit", "probe", "perf"] as const;

export interface GpuPtxInspection {
  readonly looksLikePtx: boolean;
  readonly entryCount: number;
  readonly decoyEntryCount: number;
  readonly diagnosticCommentCount: number;
  readonly blaProtected: boolean;
}

export function inspectGpuPtx(text: string): GpuPtxInspection {
  const looksLikePtx =
    /\.version\s+\d/.test(text) &&
    (/\.entry\s+\w/.test(text) || /\.target\s+sm_/.test(text));
  const entryCount = (text.match(/\.entry\s+/g) ?? []).length;
  const decoyEntryCount = (text.match(DECOY_KERNEL_RE) ?? []).length;
  const diagnosticCommentCount = (text.match(/^\/\/ \w[\w-]*: /gm) ?? []).length;
  return {
    looksLikePtx,
    entryCount,
    decoyEntryCount,
    diagnosticCommentCount,
    // Recognition is purely structural: a PTX module carrying >=8 single-u64
    // boilerplate decoy kernels is BLA-protected regardless of any (now
    // seed-derived) banner/comment literal a stripper might try to excise.
    blaProtected: looksLikePtx && decoyEntryCount >= 8,
  };
}

/**
 * Protects NVIDIA PTX text modules by appending decoy `.entry` kernels and
 * canary/diagnostic comments. Preserves the original module body verbatim so
 * existing kernels stay byte-identical (runtime-equivalent).
 *
 * SPIR-V / fatbinary / CUDA object mutation is intentionally NOT attempted —
 * those containers have brittle structural hashes; corrupting them would violate
 * the red line. Firmware images are likewise skipped (see module doc below).
 */
export function protectGpuPtxText(
  input: string,
  options: {
    readonly intensity?: ProtectionIntensity;
    readonly seed?: string;
  } = {},
): {
  readonly text: string;
  readonly entriesInjected: number;
  readonly canaryTokensEmbedded: number;
  readonly diagnosticsEmbedded: number;
} {
  if (input.trim().length === 0) {
    throw new Error(
      "Refusing to synthesize GPU PTX module: input text is empty.",
    );
  }
  const intensity = options.intensity ?? "balanced";
  const prng = new SeededPrng(options.seed ?? "bla-ptx-shield");
  const deception = buildCanaryAndDiagnosticPayloads(prng, intensity);

  const base = input.endsWith("\n") ? input : `${input}\n`;
  // Reserve all identifier tokens, covering declarations and definitions
  // regardless of storage class, linkage, signature, or initializer syntax.
  const identifiers = new Set(
    input.replace(/\/\*[\s\S]*?\*\/|\/\/[^\r\n]*|"(?:\\[\s\S]|[^"\\])*"/g, " ")
      .match(/[A-Za-z_$%][A-Za-z0-9_$%]*/g) ?? [],
  );

  const entryTarget =
    intensity === "bankrupt" ? 128 : intensity === "maximum" ? 48 : 16;

  // Seed-derived decoy kernel stem + decorative banner/comment tags: no fixed
  // `[BLA-PTX-SHIELD]` / `bla_tarpit_kernel_` literal survives across builds.
  const kernelStem = deriveDecoyStem(prng);
  const diagTag = prng.pick(DIAG_COMMENT_TAGS);
  const canaryKey = deriveNonceKey(prng);
  const parts: string[] = [
    base,
    `\n// ${deriveShieldBannerComment(prng)}\n`,
  ];
  for (const rec of deception.textRecords.slice(0, 8)) {
    parts.push(`// ${diagTag}: ${rec.replace(/\n/g, " ")}\n`);
  }
  let nextIndex = 0;
  for (let i = 0; i < entryTarget; i++) {
    const suffix = prng.hex(4);
    let name: string;
    do {
      name = `${kernelStem}_${nextIndex++}_${suffix}`;
    } while (identifiers.has(name) || identifiers.has(`${name}_param_0`));
    identifiers.add(name);
    parts.push(
      `.visible .entry ${name}(.param .u64 ${name}_param_0)\n`,
      `{\n`,
      `  .reg .b64 %rd<2>;\n`,
      `  ld.param.u64 %rd1, [${name}_param_0];\n`,
      `  // ${canaryKey}=${prng.hex(8)}\n`,
      `  ret;\n`,
      `}\n\n`,
    );
  }

  return {
    text: parts.join(""),
    entriesInjected: entryTarget,
    canaryTokensEmbedded: deception.canary.syntheticCanaryTokens.length,
    diagnosticsEmbedded: deception.diagnostics.diagnosticsInjected.length,
  };
}

/**
 * Generic firmware images (raw flash dumps, U-Boot ITB, Android boot.img,
 * DfuSe with trailing CRC, signed ESP images, etc.) are NOT mutated by BLA:
 * boot signatures / CRCs / vendor headers would break. Microsoft UF2 is the
 * exception — see `firmware-uf2.ts` — because not-main-flash comment
 * blocks are ignored by bootloaders by spec (REA #8230).
 */
export const FIRMWARE_HARDENING_SKIP_REASON =
  "Generic firmware images are skipped (boot signatures/CRCs/vendor headers). UF2 is hardened separately via not-main-flash comment blocks (firmware-uf2).";

/**
 * SPIR-V modules, CUDA fatbinaries, and AMD GPU code objects are skipped:
 * their containers carry structural hashes / embedded ELF slices where a
 * generic trailer would break loader validation. PTX text remains the only
 * safely append-only GPU surface BLA hardens.
 */
export const GPU_OBJECT_HARDENING_SKIP_REASON =
  "SPIR-V / CUDA fatbinary / AMD GPU objects are skipped: brittle structural hashes and embedded ELF slices make generic mutation unsafe. Only PTX text is hardened.";
