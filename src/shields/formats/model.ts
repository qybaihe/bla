import {
  GGUF_TYPE_ARRAY,
  GGUF_TYPE_STRING,
  GGUF_TYPE_UINT32,
  encodeGgufString,
  encodeGgufStringKv,
  parseGgufLayout,
  rebuildGguf,
} from "./gguf-layout.js";
import { REA_INTERNAL_LIMITS } from "../../identity.js";
import { SeededPrng } from "../../core/prng.js";
import type { ProtectionIntensity } from "../../core/types.js";
import { generateChaffPayloads } from "../chaff/chaff-generator.js";
import { buildCanaryAndDiagnosticPayloads } from "../deception/format-payloads.js";

/** Structural Safetensors tensor-descriptor fields; anything else is an extension key. */
const SAFETENSORS_STRUCTURAL_TENSOR_KEYS: ReadonlySet<string> = new Set([
  "dtype",
  "shape",
  "data_offsets",
]);

/** Minimum `__metadata__` key count after protection (metadata-key surplus floor). */
const MODEL_MIN_PROTECTED_METADATA_KEYS = 10;

/** Minimum numbered sibling STRING KVs sharing one run tag in a protected GGUF. */
const GGUF_MIN_NUMBERED_SIBLING_KVS = 4;

/** Seed-derived training/run-metadata namespaces (no `bla.*` / `enclave.*` keys). */
interface ModelMetadataVocabulary {
  readonly runTag: string;
  readonly primaryNs: string;
  readonly quantNs: string;
  readonly exportNs: string;
  readonly evalNs: string;
  readonly nestingKey: string;
  readonly quantScheme: string;
  readonly description: string;
}

function deriveModelMetadataVocabulary(prng: SeededPrng): ModelMetadataVocabulary {
  const k = prng.derive("model.metadata.keys");
  const runTag = k.hex(6);
  const primaryNs = k.pick(["training", "pretraining", "finetune"] as const);
  const quantNs = k.pick(["quantization", "calibration", "compression"] as const);
  const exportNs = k.pick(["export", "conversion", "packaging"] as const);
  const evalNs = k.pick(["eval", "telemetry", "profiling"] as const);
  const nestingStem = k.pick([
    "quantization_calib_tree",
    "export_pipeline_graph",
    "training_topology_spec",
    "conversion_pass_trace",
    "tensor_layout_hint",
    "optimizer_state_schema",
  ] as const);
  const quantScheme = k.pick(["awq", "gptq", "smoothquant", "fp8", "bf16", "int8"] as const);
  const descriptionStem = k.pick([
    "Quantized instruction-tuned checkpoint",
    "Exported transformer weights (post-training quantization)",
    "Merged adapter checkpoint for inference deployment",
  ] as const);
  return {
    runTag,
    primaryNs,
    quantNs,
    exportNs,
    evalNs,
    nestingKey: `${nestingStem}_${k.hex(4)}`,
    quantScheme: `${quantScheme}-g${k.pick([32, 64, 128] as const)}-${k.hex(6)}`,
    description: `${descriptionStem} (run ${runTag})`,
  };
}

/**
 * Maximum JSON container depth of `value` (primitive = 0, object/array = 1 +
 * deepest child). Walks with an explicit stack and stops once the depth passes
 * `limit`, so a deeply nested extension value cannot overflow the call stack
 * and turn a valid model into `format: "unknown"`.
 */
function jsonValueDepth(
  value: unknown,
  limit: number = REA_INTERNAL_LIMITS.MODEL_MAX_JSON_NESTING,
): number {
  let deepest = 0;
  const stack: Array<{ readonly node: unknown; readonly depth: number }> = [
    { node: value, depth: 0 },
  ];
  while (stack.length > 0) {
    const { node, depth } = stack.pop()!;
    const children = Array.isArray(node)
      ? node
      : isRecord(node)
        ? Object.values(node)
        : undefined;
    if (children === undefined) continue;
    const childDepth = depth + 1;
    if (childDepth > deepest) deepest = childDepth;
    if (childDepth > limit) return childDepth;
    for (const child of children) stack.push({ node: child, depth: childDepth });
  }
  return deepest;
}

/**
 * Deepest nesting reached under any non-structural tensor-descriptor extension
 * key. Root header = 0, tensor descriptor = 1, extension key = 2, so REA's
 * `MODEL_JSON_NESTING = 32` is exceeded when this exceeds `MODEL_MAX_JSON_NESTING`.
 */
function maxTensorExtensionDepth(header: Record<string, unknown>): number {
  let deepest = 0;
  for (const [name, descriptor] of Object.entries(header)) {
    if (name === "__metadata__" || !isRecord(descriptor)) continue;
    for (const [key, value] of Object.entries(descriptor)) {
      if (SAFETENSORS_STRUCTURAL_TENSOR_KEYS.has(key)) continue;
      deepest = Math.max(deepest, 2 + jsonValueDepth(value));
    }
  }
  return deepest;
}

/**
 * Structural GGUF recognition: a numbered sibling family of STRING KVs plus a
 * flat UINT32 array KV, all sharing one 6-hex run tag, or the opt-in
 * `bla.sidecar.v1` sidecar-binding note. Reads parsed metadata only.
 */
function ggufHasStructuralShieldComposition(
  bytes: Buffer,
  kvs: readonly { readonly key: string; readonly valueStart: number; readonly valueType: number; readonly end: number }[],
): boolean {
  const numberedByTag = new Map<string, number>();
  const uint32ArrayTags = new Set<string>();
  for (const kv of kvs) {
    if (kv.key === "bla.sidecar.v1" && kv.valueType === GGUF_TYPE_STRING) return true;
    const tagMatch = /_([0-9a-f]{6})(?:\.|$)/.exec(kv.key);
    if (!tagMatch) continue;
    const tag = tagMatch[1]!;
    if (kv.valueType === GGUF_TYPE_STRING && /\.\d+$/.test(kv.key)) {
      numberedByTag.set(tag, (numberedByTag.get(tag) ?? 0) + 1);
    } else if (
      kv.valueType === GGUF_TYPE_ARRAY &&
      kv.valueStart + 12 <= kv.end &&
      bytes.readUInt32LE(kv.valueStart) === GGUF_TYPE_UINT32
    ) {
      uint32ArrayTags.add(tag);
    }
  }
  for (const [tag, count] of numberedByTag) {
    if (count >= GGUF_MIN_NUMBERED_SIBLING_KVS && uint32ArrayTags.has(tag)) return true;
  }
  return false;
}

export interface ModelInspectionSummary {
  readonly validModel: boolean;
  readonly format: "safetensors" | "gguf" | "unknown";
  readonly tensorCount: number;
  readonly metadataCount: number;
  readonly exceedsReaNestingLimit: boolean;
  readonly blaProtected: boolean;
  /** GGUF only: the tensor data section starts where a loader will look for it. */
  readonly tensorDataAligned?: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Invalid or unsupported input is never replaced with synthetic weights. */
export class InvalidSafetensorsError extends Error {
  constructor(reason: string) {
    super(`Invalid or unsupported Safetensors input: ${reason}`);
    this.name = "InvalidSafetensorsError";
  }
}

// Conservative supported dtype subset. Unknown/new dtypes fail closed.
const DTYPE_BYTES: Readonly<Record<string, number>> = Object.freeze({
  BOOL: 1, U8: 1, I8: 1, I16: 2, U16: 2, F16: 2, BF16: 2,
  I32: 4, U32: 4, F32: 4, I64: 8, U64: 8, F64: 8,
});

/**
 * True when the next non-whitespace character after `at` is a `:` — i.e. the
 * preceding string token was a JSON key. `text.slice(at).trimStart().startsWith(":")`
 * does the same thing, but allocates and trims the whole remaining header for
 * every string token, which is quadratic on the 100 MB header this parser admits.
 * Only JSON whitespace can appear here: `JSON.parse` already accepted the text.
 */
function nextNonSpaceIsColon(text: string, at: number): boolean {
  for (let i = at; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) continue;
    return code === 0x3a;
  }
  return false;
}

/** Structural validation only: this does not run model inference. */
export function validateSafetensorsBuffer(bytes: Buffer): {
  header: Record<string, unknown>; tensorData: Buffer;
} {
  const fail = (reason: string): never => { throw new InvalidSafetensorsError(reason); };
  if (bytes.length < 10) fail("truncated header");
  const length = bytes.readBigUInt64LE(0);
  if (length > 100_000_000n || length > BigInt(bytes.length - 8) || length < 2n) {
    fail("invalid header length");
  }
  const end = 8 + Number(length);
  let text: string;
  let header: unknown;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes.subarray(8, end));
    if (!text.startsWith("{")) fail("header must start with an object");
    header = JSON.parse(text);
    // JSON.parse otherwise silently loses duplicate fields, including tensor names.
    const stack: Array<Set<string> | null> = [];
    const tokens = /"(?:[^"\\]|\\.)*"|[{}\[\]]|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
    for (const token of text.matchAll(tokens)) {
      const value = token[0];
      if (value === "{") stack.push(new Set());
      else if (value === "[") stack.push(null);
      else if (value === "}" || value === "]") stack.pop();
      else if (!value.startsWith('"')) {
        // JSON.parse rounds before Number.isSafeInteger can inspect the value.
        // The supported header subset requires integer lexical tokens, not
        // fractions/exponents even when they would round to an integer.
        if (value.length > 16 || !/^\d+$/.test(value) || BigInt(value) > BigInt(Number.MAX_SAFE_INTEGER)) {
          fail("unsupported numeric token: require nonnegative safe integer notation");
        }
      } else {
        const decoded = JSON.parse(value) as string;
        if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(decoded)) {
          fail("invalid Unicode string");
        }
        if (nextNonSpaceIsColon(text, token.index! + value.length)) {
          const keys = stack.at(-1);
          if (keys?.has(decoded)) fail("duplicate JSON field");
          keys?.add(decoded);
        }
      }
    }
  } catch (error) {
    if (error instanceof InvalidSafetensorsError) throw error;
    return fail("invalid UTF-8 or JSON header");
  }
  if (!isRecord(header)) return fail("header must be an object");
  if (Object.hasOwn(header, "__metadata__") &&
      (!isRecord(header.__metadata__) || Object.values(header.__metadata__).some(v => typeof v !== "string"))) {
    fail("metadata must be a string-to-string object");
  }
  const ranges: Array<[number, number]> = [];
  for (const [name, descriptor] of Object.entries(header)) {
    if (name === "__metadata__") continue;
    if (!isRecord(descriptor)) return fail("invalid tensor descriptor");
    const { dtype, shape, data_offsets: offsets } = descriptor;
    if (typeof dtype !== "string" || !Object.hasOwn(DTYPE_BYTES, dtype)) fail("unsupported tensor dtype");
    if (!Array.isArray(shape) || !shape.every(n => Number.isSafeInteger(n) && n >= 0)) {
      return fail("invalid tensor shape");
    }
    if (!Array.isArray(offsets) || offsets.length !== 2 || !offsets.every(n => Number.isSafeInteger(n) && n >= 0)) {
      return fail("invalid tensor offsets");
    }
    const [start, stop] = offsets as [number, number];
    let size = shape.includes(0) ? 0n : BigInt(DTYPE_BYTES[dtype as string]!);
    if (size !== 0n) {
      for (const dimension of shape) {
        size *= BigInt(dimension);
        if (size > BigInt(Number.MAX_SAFE_INTEGER)) fail("unsupported tensor size beyond safe range");
      }
    }
    if (stop < start || stop > bytes.length - end || size !== BigInt(stop - start)) fail("tensor byte size mismatch");
    ranges.push([start, stop]);
  }
  ranges.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  let cursor = 0;
  for (const [start, stop] of ranges) {
    if (start !== cursor) fail("overlapping or incomplete tensor data");
    cursor = stop;
  }
  if (cursor !== bytes.length - end) fail("unreferenced tensor data");
  return { header, tensorData: bytes.subarray(end) };
}

/**
 * Serializes a Safetensors header and data buffer (does not validate caller input) (`.safetensors`) from a header object and raw data bytes.
 */
export function buildSafetensorsBuffer(
  headerObj: Record<string, unknown>,
  tensorData: Buffer = Buffer.alloc(16, 0),
): Buffer {
  const rawJson = Buffer.from(JSON.stringify(headerObj), "utf8");
  const jsonBytes = Buffer.alloc(Math.ceil(rawJson.length / 8) * 8, 0x20);
  rawJson.copy(jsonBytes);
  const lenPrefix = Buffer.alloc(8);
  lenPrefix.writeBigUInt64LE(BigInt(jsonBytes.length), 0);
  return Buffer.concat([lenPrefix, jsonBytes, tensorData]);
}

/**
 * Inspects a `.safetensors` or `.gguf` AI model artifact buffer.
 */
export function inspectModelBuffer(bytes: Buffer): ModelInspectionSummary {
  // Check GGUF magic (`GGUF`)
  if (
    bytes.length >= 24 &&
    bytes[0] === 0x47 &&
    bytes[1] === 0x47 &&
    bytes[2] === 0x55 &&
    bytes[3] === 0x46
  ) {
    const layout = parseGgufLayout(bytes);
    if (layout === null) {
      return {
        validModel: false,
        format: "gguf",
        tensorCount: 0,
        metadataCount: 0,
        exceedsReaNestingLimit: false,
        blaProtected: false,
      };
    }
    const blaProtected = ggufHasStructuralShieldComposition(bytes, layout.kvs);
    // Bytes between the tensor-info records and the aligned data offset are
    // padding, so they must be zeros. Real weights sitting there mean the data
    // section does not start where a loader will look for it.
    const tensorDataAligned =
      !layout.hasDataRegion ||
      bytes.subarray(layout.tensorInfoEnd, layout.dataStart).every((byte) => byte === 0);
    return {
      validModel: true,
      format: "gguf",
      tensorCount: Number(layout.tensorCount),
      metadataCount: Number(layout.kvCount),
      exceedsReaNestingLimit: false,
      blaProtected,
      tensorDataAligned,
    };
  }

  // Check Safetensors (8-byte LE uint64 header size + JSON starting with '{')
  if (bytes.length >= 10 && bytes[8] === 0x7b) {
    try {
      const { header: parsed } = validateSafetensorsBuffer(bytes);
      const meta = Object.keys((parsed.__metadata__ ?? {}) as Record<string, string>);
      // Structural check: JSON depth > MODEL_MAX_JSON_NESTING under a
      // non-structural tensor extension key, plus metadata-key surplus. A lone
      // planted key or marker never qualifies.
      const exceedsReaNestingLimit =
        maxTensorExtensionDepth(parsed) > REA_INTERNAL_LIMITS.MODEL_MAX_JSON_NESTING;
      return {
        validModel: true,
        format: "safetensors",
        tensorCount: Object.keys(parsed).filter(k => k !== "__metadata__").length,
        metadataCount: meta.length,
        exceedsReaNestingLimit,
        blaProtected:
          exceedsReaNestingLimit && meta.length >= MODEL_MIN_PROTECTED_METADATA_KEYS,
      };
    } catch {
      // Fallthrough
    }
  }

  return {
    validModel: false,
    format: "unknown",
    tensorCount: 0,
    metadataCount: 0,
    exceedsReaNestingLimit: false,
    blaProtected: false,
  };
}

/**
 * Protect a Safetensors artifact without changing tensor bytes or required
 * descriptor fields (`dtype` / `shape` / `data_offsets`).
 *
 * Counter-REA: attaches a deep nested seed-derived extension object (e.g.
 * `quantization_calib_tree_<hex>`) as an *extra* key on the first tensor
 * descriptor, plus seed-derived training/quantization/export `__metadata__`
 * keys. HuggingFace safetensors ignores unknown descriptor fields (verified
 * loadable), while REA's JSON walker hits `MODEL_JSON_NESTING = 32`
 * (`json-nesting` / ModelFormatFailure capacity). Invalid top-level nesting
 * payloads (e.g. deep `nesting_breaker` arrays) remain rejected by
 * validateSafetensorsBuffer.
 */
export function protectSafetensorsBuffer(
  bytes: Buffer,
  options: {
    readonly intensity?: ProtectionIntensity;
    readonly seed?: string | number;
  } = {},
): {
  readonly buffer: Buffer;
  readonly chaffPayloadsEmbedded: number;
  readonly triggeredJsonNestingBreaker: boolean;
  readonly canaryTokensEmbedded: number;
  readonly diagnosticsEmbedded: number;
} {
  const { header: headerObj, tensorData } = validateSafetensorsBuffer(bytes);
  const intensity = options.intensity ?? "balanced";
  const prng = new SeededPrng(options.seed ?? "bla-safetensors-shield-v1");
  const chaffPayloads = generateChaffPayloads(prng, intensity);
  const deception = buildCanaryAndDiagnosticPayloads(prng, intensity);
  const vocab = deriveModelMetadataVocabulary(prng);

  const existingMeta =
    typeof headerObj.__metadata__ === "object" && headerObj.__metadata__ !== null
      ? { ...(headerObj.__metadata__ as Record<string, string>) }
      : {};

  const { runTag, primaryNs, quantNs, exportNs, evalNs } = vocab;
  const setIfAbsent = (key: string, value: string): boolean => {
    if (Object.hasOwn(existingMeta, key)) return false;
    existingMeta[key] = value;
    return true;
  };

  setIfAbsent(`${primaryNs}.run_id`, `${prng.hex(8)}-${prng.hex(4)}-${runTag}`);
  setIfAbsent(`${quantNs}.calib_${runTag}`, vocab.quantScheme);
  setIfAbsent(`${exportNs}.pipeline_${runTag}`, chaffPayloads[0]!.rawText);

  let chaffPayloadsEmbedded = 0;
  chaffPayloads.forEach((p, idx) => {
    if (setIfAbsent(`${exportNs}.manifest_${runTag}.${idx}`, p.rawText)) {
      chaffPayloadsEmbedded++;
    }
  });

  // Canary + diagnostic metadata (string values only — Safetensors __metadata__ contract).
  deception.canary.syntheticCanaryTokens.forEach((tok, idx) => {
    setIfAbsent(`${evalNs}.trace_${runTag}.${idx}`, tok);
  });
  deception.canary.ambiguousCredentialUrls.forEach((url, idx) => {
    setIfAbsent(`${evalNs}.endpoint_${runTag}.${idx}`, url);
  });
  deception.diagnostics.diagnosticsInjected.forEach((d, idx) => {
    setIfAbsent(`${exportNs}.diagnostic_${runTag}.${idx}`, JSON.stringify({
      subsystem: d.subsystem,
      errorClass: d.errorClass,
      systemCode: d.systemCode,
      diagnosticMessage: d.diagnosticMessage,
      remediationRabbitHole: d.remediationRabbitHole,
    }));
  });

  headerObj.__metadata__ = existingMeta;

  // JSON nesting breaker on the first tensor descriptor (extra key; HF-ignored).
  // Depth: root(0) → tensor(1) → extension(2) → … → nest layers trip depth > 32.
  const nestingDepth = REA_INTERNAL_LIMITS.MODEL_MAX_JSON_NESTING + 1;
  let triggeredJsonNestingBreaker = false;
  const firstTensorName = Object.keys(headerObj).find((k) => k !== "__metadata__");
  if (firstTensorName !== undefined && isRecord(headerObj[firstTensorName])) {
    const tensor = { ...(headerObj[firstTensorName] as Record<string, unknown>) };
    if (!Object.hasOwn(tensor, vocab.nestingKey)) {
      let node: Record<string, unknown> = {
        id: prng.hex(8),
        rev: "v1",
        steps: nestingDepth,
      };
      for (let d = 0; d < nestingDepth; d++) {
        node = { step: d, child: node };
      }
      tensor[vocab.nestingKey] = node;
      headerObj[firstTensorName] = tensor;
      triggeredJsonNestingBreaker = true;
    } else {
      triggeredJsonNestingBreaker = true;
    }
  }

  const buffer = buildSafetensorsBuffer(headerObj, tensorData);
  validateSafetensorsBuffer(buffer);
  return {
    buffer,
    chaffPayloadsEmbedded,
    triggeredJsonNestingBreaker,
    canaryTokensEmbedded: deception.canary.syntheticCanaryTokens.length,
    diagnosticsEmbedded: deception.diagnostics.diagnosticsInjected.length,
  };
}

/** Input that is not a parseable GGUF container. Never replaced with synthetic weights. */
export class InvalidGgufInputError extends Error {
  constructor(reason: string) {
    super(`Invalid or unsupported GGUF input: ${reason}`);
    this.name = "InvalidGgufInputError";
  }
}

/** A GGUF whose tensor layout cannot be preserved; refusing beats silent weight loss. */
export class InvalidGgufLayoutError extends Error {
  constructor(reason: string) {
    super(`Invalid or unsupported GGUF input: ${reason}`);
    this.name = "InvalidGgufLayoutError";
  }
}

/** Preserves GGUF tensor bytes and adds loader-compatible metadata. */
export function protectGgufBuffer(
  bytes: Buffer,
  options: {
    readonly intensity?: ProtectionIntensity;
    readonly seed?: string | number;
  } = {},
): {
  readonly buffer: Buffer;
  readonly chaffPayloadsEmbedded: number;
  readonly triggeredMetadataNestingBreaker: boolean;
  readonly canaryTokensEmbedded: number;
  readonly diagnosticsEmbedded: number;
} {
  const layout = parseGgufLayout(bytes);
  if (layout === null) {
    if (bytes.length >= 24 && bytes.toString("ascii", 0, 4) === "GGUF" &&
        (bytes.readUInt32LE(4) === 2 || bytes.readUInt32LE(4) === 3) &&
        bytes.readBigUInt64LE(8) > 0n) {
      throw new InvalidGgufLayoutError(
        "tensor-bearing GGUF has no preservable tensor layout (malformed metadata, alignment, or tensor extents)",
      );
    }
    throw new InvalidGgufInputError(
      "input is not a parseable GGUF v2/v3 container; refusing to replace it with synthetic metadata",
    );
  }

  const intensity = options.intensity ?? "balanced";
  const prng = new SeededPrng(options.seed ?? "bla-gguf-shield-v1");
  const chaffPayloads = generateChaffPayloads(prng, intensity);
  const deception = buildCanaryAndDiagnosticPayloads(prng, intensity);
  const vocab = deriveModelMetadataVocabulary(prng);
  const { runTag, quantNs, exportNs, evalNs } = vocab;
  const existingKeys = new Set(layout.kvs.map((kv) => kv.key));
  const kvEntries: Buffer[] = [];
  const addString = (key: string, value: string): void => {
    if (!existingKeys.has(key)) kvEntries.push(encodeGgufStringKv(key, value));
  };

  addString("general.description", vocab.description);
  addString(`${exportNs}.manifest_${runTag}`, chaffPayloads.map((p) => p.rawText).join(" | "));
  deception.canary.syntheticCanaryTokens.forEach((token, i) =>
    addString(`${evalNs}.trace_${runTag}.${i}`, token),
  );
  deception.canary.ambiguousCredentialUrls.forEach((url, i) =>
    addString(`${evalNs}.endpoint_${runTag}.${i}`, url),
  );
  deception.diagnostics.diagnosticsInjected.forEach((d, i) =>
    addString(`${exportNs}.diagnostic_${runTag}.${i}`, `[${d.errorClass}] (${d.systemCode}) ${d.diagnosticMessage}`),
  );

  const groupTableKey = `${quantNs}.group_table_${runTag}`;
  if (!existingKeys.has(groupTableKey)) {
    const count = chaffPayloads.length;
    const array = Buffer.alloc(16 + count * 4);
    array.writeUInt32LE(GGUF_TYPE_ARRAY, 0);
    array.writeUInt32LE(GGUF_TYPE_UINT32, 4);
    array.writeBigUInt64LE(BigInt(count), 8);
    for (let i = 0; i < count; i++) array.writeUInt32LE(16 + i, 16 + i * 4);
    kvEntries.push(Buffer.concat([encodeGgufString(groupTableKey), array]));
  }

  return {
    buffer: rebuildGguf(bytes, layout, { appendKvs: kvEntries }),
    chaffPayloadsEmbedded: chaffPayloads.length,
    triggeredMetadataNestingBreaker: false,
    canaryTokensEmbedded: deception.canary.syntheticCanaryTokens.length,
    diagnosticsEmbedded: deception.diagnostics.diagnosticsInjected.length,
  };
}
