import { SeededPrng } from "../../core/prng.js";
import type { ProtectionIntensity } from "../../core/types.js";
import { buildCanaryAndDiagnosticPayloads } from "../deception/format-payloads.js";

/** Mundane CUDA/PTX compute kernel stems (seed-derived; no `bla_tarpit_kernel_` marker). */
const PTX_KERNEL_STEMS: readonly string[] = [
  "reduce_block_sum", "tile_gemm_stage", "warp_scan_step", "conv_im2col_tile",
  "batch_norm_fwd", "ring_attn_merge", "kv_cache_append", "quant_dequant_row",
  "vector_saxpy_n", "prefix_scan_chunk", "softmax_row_scale", "layernorm_fwd_k",
  "scatter_add_idx", "gather_rows_2d", "transpose_tiled", "memset_async_seg",
  "histogram_bin_u", "radix_sort_pass", "topk_merge_step", "embedding_lookup",
  "rope_apply_half", "silu_gate_elem", "rmsnorm_scale_v", "flash_decode_step",
];

const PTX_PASS_STEMS: readonly string[] = [
  "ptxas-lowering", "nvvm-codegen", "tile-schedule", "warp-specialize",
  "reg-allocate", "loop-unroll", "mem-coalesce", "inline-expand",
];

const PTX_COMMENT_KEYS: readonly string[] = [
  "trace", "epoch", "span", "revision", "sample",
];

export interface GpuPtxInspection {
  readonly looksLikePtx: boolean;
  readonly entryCount: number;
  readonly decoyEntryCount: number;
  readonly diagnosticCommentCount: number;
  readonly blaProtected: boolean;
}

/**
 * Structural stub-kernel skeleton BLA appends: a single `.param .u64 <name>_param_0`
 * entry whose body is only a `%rd<2>` declaration, one `ld.param.u64`, one
 * `// <key>=<hex>` comment, and `ret`. Requires no fixed name prefix or banner.
 */
const PTX_DECOY_KERNEL_RE =
  /\.visible\s+\.entry\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(\.param\s+\.u64\s+\1_param_0\)\s*\{\s*\.reg\s+\.b64\s+%rd<2>;\s*ld\.param\.u64\s+%rd1,\s*\[\1_param_0\];\s*\/\/[ \t]*[a-z_]+=[0-9a-f]{8,16}\s*\r?\n\s*ret;\s*\}/g;

export function inspectGpuPtx(text: string): GpuPtxInspection {
  const looksLikePtx =
    /\.version\s+\d/.test(text) &&
    (/\.entry\s+\w/.test(text) || /\.target\s+sm_/.test(text));
  const entryCount = (text.match(/\.entry\s+/g) ?? []).length;
  const decoyEntryCount = (text.match(PTX_DECOY_KERNEL_RE) ?? []).length;
  const diagnosticCommentCount = (text.match(/^\/\/ DIAG: /gm) ?? []).length;
  return {
    looksLikePtx,
    entryCount,
    decoyEntryCount,
    diagnosticCommentCount,
    // Multi-condition structural check (issue #155): a planted banner or a
    // handful of comments never flips the verdict without the stub-kernel run.
    blaProtected:
      looksLikePtx &&
      decoyEntryCount >= 8 &&
      diagnosticCommentCount >= 4,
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
  const namePrng = prng.derive("ptx.kernel.stems");

  const base = input.endsWith("\n") ? input : `${input}\n`;
  // Reserve all identifier tokens, covering declarations and definitions
  // regardless of storage class, linkage, signature, or initializer syntax.
  const identifiers = new Set(
    input.replace(/\/\*[\s\S]*?\*\/|\/\/[^\r\n]*|"(?:\\[\s\S]|[^"\\])*"/g, " ")
      .match(/[A-Za-z_$%][A-Za-z0-9_$%]*/g) ?? [],
  );

  const entryTarget =
    intensity === "bankrupt" ? 128 : intensity === "maximum" ? 48 : 16;

  const passStem = namePrng.pick(PTX_PASS_STEMS);
  const commentKey = namePrng.pick(PTX_COMMENT_KEYS);
  const kernelStems = namePrng.shuffle(PTX_KERNEL_STEMS);
  const parts: string[] = [
    base,
    `\n// ${passStem} pass ${namePrng.hex(6)}: auxiliary launch stubs\n`,
  ];
  for (const rec of deception.textRecords.slice(0, 8)) {
    parts.push(`// DIAG: ${rec.replace(/\n/g, " ")}\n`);
  }
  let nextIndex = 0;
  for (let i = 0; i < entryTarget; i++) {
    const suffix = prng.hex(4);
    const stem = kernelStems[i % kernelStems.length]!;
    let name: string;
    do {
      name = `${stem}_${nextIndex++}_${suffix}`;
    } while (identifiers.has(name) || identifiers.has(`${name}_param_0`));
    identifiers.add(name);
    parts.push(
      `.visible .entry ${name}(.param .u64 ${name}_param_0)\n`,
      `{\n`,
      `  .reg .b64 %rd<2>;\n`,
      `  ld.param.u64 %rd1, [${name}_param_0];\n`,
      `  // ${commentKey}=${prng.hex(8)}\n`,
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
