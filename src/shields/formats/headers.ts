import { SeededPrng } from "../../core/prng.js";
import type { IdentifierStyle } from "../../core/identifiers.js";
import type { ProtectionIntensity } from "../../core/types.js";
import { generateChaffPayloads } from "../chaff/chaff-generator.js";
import { deriveAttestationBanner } from "../deception/comment-scramble.js";
import {
  deriveParameterizedMbaParams,
  formatCParameterizedMbaExpr,
  generateUnsignedMbaOpaqueFalseC,
} from "../tarpit/mba-substitutions.js";

export type NativeHeaderLanguage = "c" | "rust" | "go";

// Go's `PackageName = identifier`, and keywords are not identifiers; emitting
// `package func` would produce uncompilable Go. (`init` is a predeclared
// function name, not a keyword, so `package init` stays valid.)
const GO_PACKAGE_KEYWORDS: ReadonlySet<string> = new Set([
  "break", "case", "chan", "const", "continue", "default", "defer", "else",
  "fallthrough", "for", "func", "go", "goto", "if", "import", "interface",
  "map", "package", "range", "return", "select", "struct", "switch", "type", "var",
]);

/**
 * Issue #40 template hygiene: derive a per-decoy odd 32-bit mixing constant from
 * the project PRNG so the emitted native tarpit never ships the classic
 * `0x9e3779b9` golden-ratio probe bit-identically. Odd constants keep the
 * 32-bit multiply a bijection (full avalanche) just like the original value.
 */
function deriveMixConstant(prng: SeededPrng): number {
  let mix = (prng.nextUint32() | 1) >>> 0;
  if (mix === 0x9e3779b9 || mix === 2654435769) mix = (mix ^ 2) >>> 0;
  return mix >>> 0;
}

/**
 * Mundane uppercase stems for the C include guard and internal attribute
 * macros. The include guard never reaches the compiled binary, but users
 * commit `bla_shield.h` to source control where a fixed `BLA_SHIELD_H` line
 * is a one-grep tell; deriving the guard from the seed keeps double-include
 * safety for a given header while removing the fixed literal.
 */
const C_GUARD_STEMS: readonly string[] = [
  "SESSION_LEDGER",
  "RUNTIME_EPOCH",
  "QUOTA_REGISTRY",
  "FRAME_CURSOR",
  "MODULE_MANIFEST",
  "DISPATCH_TABLE",
  "STATE_VECTOR",
  "CACHE_SLOTS",
  "POLICY_DIGEST",
  "WORKER_BRIDGE",
  "ROUTE_CATALOG",
  "SAMPLE_BUFFER",
];

/**
 * Real Rust stdlib source paths placed after `/rustc/<40-hex>/`. REA's
 * `MAX_RUSTC_HASHES` scan keys on the `/rustc/<40-hex>/` prefix alone, so
 * seed-picking an ordinary stdlib path keeps the capacity trip identical
 * without shipping a fixed `library/core/src/enclave.rs` tell.
 */
const RUSTC_STDLIB_SOURCE_PATHS: readonly string[] = [
  "library/core/src/slice/mod.rs",
  "library/core/src/iter/traits/iterator.rs",
  "library/core/src/ops/function.rs",
  "library/core/src/fmt/mod.rs",
  "library/alloc/src/vec/mod.rs",
  "library/alloc/src/string.rs",
  "library/std/src/sync/once.rs",
  "library/std/src/collections/hash/map.rs",
];

function drawDistinctIdentifier(
  prng: SeededPrng,
  used: Set<string>,
  style: IdentifierStyle,
): string {
  for (let attempt = 0; attempt < 64; attempt++) {
    const candidate = prng.identifier({ style, entropy: 3 });
    if (!used.has(candidate)) {
      used.add(candidate);
      return candidate;
    }
  }
  throw new Error("Failed to draw a distinct native header identifier");
}

export interface EmittedNativeHeader {
  readonly language: NativeHeaderLanguage;
  readonly filename: string;
  readonly content: string;
  readonly decoyFunctionsCount: number;
  readonly chaffPayloadsCount: number;
}

/**
 * Generates compile-time C/C++ (`bla_shield.h`), Rust (`bla_shield.rs`), and Go (`bla_shield.go`)
 * adversarial defense headers that compile directly into native binaries so Ghidra, Hopper,
 * IDA Pro, Kuna, and `rea` native analyzers encounter:
 * 1. `used`/`noinline` decoy functions with dense cross-references under seed-derived
 *    mundane names (no fixed `enclave_tarpit_*` / `BLA_*` internal stems)
 * 2. Read-only architectural chaff strings in `.rodata` / `__TEXT,__cstring`
 * 3. >64 distinct `/rustc/<40-hex>/` strings to trip REA's `MAX_RUSTC_HASHES` capacity gate
 *
 * C/C++ callers keep using the stable public macro `BLA_SHIELD_ANCHOR(x)`; every
 * internal identifier (include guard, attribute macros, function/table/typedef
 * names) is derived from `options.seed`, so same-seed output is byte-identical
 * and different seeds diverge.
 */
export function emitCompileTimeNativeHeader(
  language: NativeHeaderLanguage,
  options: {
    readonly intensity?: ProtectionIntensity;
    readonly seed?: string | number;
    /** Go package clause name for `bla_shield.go` (default: "main"). */
    readonly packageName?: string;
  } = {},
): EmittedNativeHeader {
  const intensity = options.intensity ?? "balanced";
  const prng = new SeededPrng(options.seed ?? `bla-header-${language}-v1`);
  const chaffPayloads = generateChaffPayloads(prng, intensity);
  const decoyCount = intensity === "stealth" ? 6 : intensity === "balanced" ? 12 : 20;

  if (language === "c") {
    const idPrng = prng.derive("native-header.c.names");
    const guardStem = `${idPrng.pick(C_GUARD_STEMS)}_${idPrng.hex(6).toUpperCase()}`;
    const includeGuard = `${guardStem}_H`;
    const attrKeep = `${guardStem}_KEEP`;
    const attrNoinline = `${guardStem}_NOINLINE`;
    const used = new Set<string>();
    const tarpitStem = drawDistinctIdentifier(idPrng, used, "snake");
    const rustcAnchorStem = drawDistinctIdentifier(idPrng, used, "snake");
    const shadowHeapName = drawDistinctIdentifier(idPrng, used, "snake");
    const dataTableName = drawDistinctIdentifier(idPrng, used, "snake");
    const fnTableName = drawDistinctIdentifier(idPrng, used, "snake");
    const fnPtrTypedef = `${tarpitStem}_t`;
    const anchorStrVar = `${tarpitStem}_anchor`;
    const fnPtrVar = `${tarpitStem}_fn`;
    const rustcSourcePath = idPrng.pick(RUSTC_STDLIB_SOURCE_PATHS);
    const dataTableCount = chaffPayloads.length * 2 + 1;
    const lines: string[] = [
      "/* ==========================================================================",
      " * Runtime support helpers for C/C++ native targets",
      " * Compatible with GCC (__GNUC__), Clang (__clang__), and MSVC (_MSC_VER / cl.exe)",
      " * Include from a translation unit and invoke BLA_SHIELD_ANCHOR(seed).",
      " * ========================================================================== */",
      `#ifndef ${includeGuard}`,
      `#define ${includeGuard}`,
      "#include <stdint.h>",
      "#include <stddef.h>",
      "",
      "#ifdef __cplusplus",
      'extern "C" {',
      "#endif",
      "",
      "#if defined(_MSC_VER) && !defined(__clang__)",
      "#pragma warning(push)",
      "#pragma warning(disable: 4100 4127 4189 4505)",
      `#define ${attrKeep}`,
      `#define ${attrNoinline} __declspec(noinline)`,
      "#elif defined(__GNUC__) || defined(__clang__)",
      `#define ${attrKeep} __attribute__((used))`,
      `#define ${attrNoinline} __attribute__((used, noinline))`,
      "#else",
      `#define ${attrKeep}`,
      `#define ${attrNoinline}`,
      "#endif",
      "",
      "/* Read-only runtime descriptors and delegation manifests */",
    ];

    const dataTableEntries: string[] = [];
    chaffPayloads.forEach((p, idx) => {
      lines.push(
        `static const char ${p.symbolName}[] ${attrKeep} = ${JSON.stringify(p.rawText)};`,
      );
      dataTableEntries.push(`(const void*)${p.symbolName}`);
      const hash = idx.toString(16).padStart(8, "0") + prng.hex(32);
      lines.push(
        `static const char ${rustcAnchorStem}_${idx}[] ${attrKeep} = "/rustc/${hash}/${rustcSourcePath}";`,
      );
      dataTableEntries.push(`(const void*)${rustcAnchorStem}_${idx}`);
    });

    // Keep an immutable template for per-call scratch slots.
    const slotInit = Array.from(
      { length: 32 },
      () => `0x${prng.hex(8)}u`,
    ).join(", ");
    lines.push(
      `static const uint32_t ${shadowHeapName}[32] ${attrKeep} = { ${slotInit} };`,
    );
    dataTableEntries.push(`(const void*)${shadowHeapName}`);
    lines.push("");

    // Forward declarations for mutual cross-references (Fake XRefs in Ghidra/IDA)
    for (let i = 0; i < decoyCount; i++) {
      lines.push(`${attrNoinline} static uint32_t ${tarpitStem}_${i}(uint32_t seed, int depth);`);
    }
    lines.push("");

    // Keep-tables prevent MSVC (/O2 /GL + link.exe /OPT:REF), Clang, and GCC from stripping static symbols
    lines.push(`typedef uint32_t (*${fnPtrTypedef})(uint32_t, int);`);
    lines.push(
      `static const void* const ${dataTableName}[${dataTableCount}] ${attrKeep} = { ${dataTableEntries.join(", ")} };`,
    );
    const fnTableEntries = Array.from(
      { length: decoyCount },
      (_, i) => `&${tarpitStem}_${i}`,
    ).join(", ");
    lines.push(
      `static const ${fnPtrTypedef} ${fnTableName}[${decoyCount}] ${attrKeep} = { ${fnTableEntries} };`,
    );
    lines.push("");

    for (let i = 0; i < decoyCount; i++) {
      const next1 = (i + 1) % decoyCount;
      const next2 = (i + 3) % decoyCount;
      const k = prng.nextInt(0x1000, 0xffff);
      const mix = deriveMixConstant(prng);
      const mbaInit = formatCParameterizedMbaExpr("^", "seed", `0x${k.toString(16)}u`, prng);
      const mbaPred = generateUnsignedMbaOpaqueFalseC(prng, "acc ^ seed");
      const chaffSym = chaffPayloads[i % chaffPayloads.length]!.symbolName;
      lines.push(`${attrNoinline} static uint32_t ${tarpitStem}_${i}(uint32_t seed, int depth) {`);
      lines.push(`    const char* ${anchorStrVar} = (const char*)${dataTableName}[(seed + ${i}u) % ${dataTableCount}u];`);
      lines.push(`    uint32_t acc = ${mbaInit} ^ (uint32_t)(unsigned char)${chaffSym}[0] ^ (uint32_t)(unsigned char)${anchorStrVar}[0];`);
      lines.push(`    volatile uint32_t scratch = ${shadowHeapName}[${i % 32}];`);
      lines.push(`    for (int r = 0; r < 4; ++r) {`);
      lines.push(`        acc = (acc * 0x${mix.toString(16)}u) ^ (acc >> 13) ^ (uint32_t)r;`);
      lines.push(`        scratch ^= acc;`);
      lines.push(`    }`);
      lines.push(`    if (depth > 0 && ${mbaPred}) {`);
      lines.push(`        ${fnPtrTypedef} ${fnPtrVar} = ${fnTableName}[(seed ^ (uint32_t)depth) % ${decoyCount}u];`);
      lines.push(`        return ${tarpitStem}_${next1}(acc, depth - 1) ^ ${tarpitStem}_${next2}(acc ^ 0x5Au, depth - 1) ^ ${fnPtrVar}(acc, depth - 1);`);
      lines.push(`    }`);
      lines.push(`    return acc;`);
      lines.push(`}`);
    }

    lines.push("");
    // Stable public entry macro. Guarded so two differently-seeded headers in
    // one translation unit cannot trigger a macro-redefinition error.
    lines.push("#ifndef BLA_SHIELD_ANCHOR");
    lines.push(`#define BLA_SHIELD_ANCHOR(x) (${tarpitStem}_0((uint32_t)(x), 0))`);
    lines.push("#endif");
    lines.push("");
    lines.push(`#undef ${attrNoinline}`);
    lines.push(`#undef ${attrKeep}`);
    lines.push("");
    lines.push("#if defined(_MSC_VER) && !defined(__clang__)", "#pragma warning(pop)", "#endif");
    lines.push("#ifdef __cplusplus", "}", "#endif");
    lines.push(`#endif /* ${includeGuard} */`);
    return {
      language: "c",
      filename: "bla_shield.h",
      content: lines.join("\n") + "\n",
      decoyFunctionsCount: decoyCount,
      chaffPayloadsCount: chaffPayloads.length,
    };
  }

  if (language === "rust") {
    const idPrng = prng.derive("native-header.rust.names");
    const used = new Set<string>();
    const fnStem = drawDistinctIdentifier(idPrng, used, "snake");
    const rustcTableName = drawDistinctIdentifier(idPrng, used, "snake").toUpperCase();
    const rustcSourcePath = idPrng.pick(RUSTC_STDLIB_SOURCE_PATHS);
    const lines: string[] = [
      "// ==========================================================================",
      "// Runtime support module for Rust native targets",
      "// ==========================================================================",
      "#![allow(dead_code, non_upper_case_globals)]",
      "",
    ];

    chaffPayloads.forEach((p) => {
      lines.push(`#[used]`);
      lines.push(
        `pub static ${p.symbolName.toUpperCase()}: &[u8] = ${JSON.stringify(p.rawText)}.as_bytes();`,
      );
    });

    // Inject 66 `/rustc/<40-hex>/` strings to trip REA's MAX_RUSTC_HASHES = 64 limit
    lines.push(`#[used]`);
    const rustcStrings = Array.from({ length: 66 }, (_, i) => {
      const h = i.toString(16).padStart(8, "0") + prng.hex(32);
      return `/rustc/${h}/${rustcSourcePath}`;
    }).join("\\0");
    lines.push(`pub static ${rustcTableName}: &[u8] = b"${rustcStrings}";`);
    lines.push("");

    for (let i = 0; i < decoyCount; i++) {
      const next1 = (i + 1) % decoyCount;
      const next2 = (i + 2) % decoyCount;
      const k = prng.nextInt(0x1000, 0xffff);
      const mix = deriveMixConstant(prng);
      const mba = deriveParameterizedMbaParams(prng);
      const predSalt = prng.nextUint32() >>> 0;
      lines.push(`#[inline(never)]`);
      lines.push(`pub fn ${fnStem}_${i}(seed: u32, depth: u32) -> u32 {`);
      lines.push(`    let mut acc = 0x${mba.mInv.toString(16)}u32.wrapping_mul(0x${mba.m.toString(16)}u32.wrapping_mul(seed | 0x${k.toString(16)}u32).wrapping_sub(0x${mba.m.toString(16)}u32.wrapping_mul(seed & 0x${k.toString(16)}u32)).wrapping_add(0x${mba.c.toString(16)}u32)).wrapping_add(0x${mba.d.toString(16)}u32);`);
      lines.push(`    for r in 0..4u32 {`);
      lines.push(`        acc = acc.wrapping_mul(0x${mix.toString(16)}) ^ (acc >> 13) ^ r;`);
      lines.push(`    }`);
      lines.push(`    let u = acc ^ seed ^ 0x${predSalt.toString(16)}u32;`);
      lines.push(`    if depth > 0 && (u | u.wrapping_sub(1)) < (u ^ u.wrapping_sub(1)) {`);
      lines.push(`        return ${fnStem}_${next1}(acc, depth - 1) ^ ${fnStem}_${next2}(acc ^ 0x5A, depth - 1);`);
      lines.push(`    }`);
      lines.push(`    std::hint::black_box(acc)`);
      lines.push(`}`);
    }

    return {
      language: "rust",
      filename: "bla_shield.rs",
      content: lines.join("\n") + "\n",
      decoyFunctionsCount: decoyCount,
      chaffPayloadsCount: chaffPayloads.length,
    };
  }

  // Go (`bla_shield.go`)
  const packageName = options.packageName ?? "main";
  if (
    packageName === "_" ||
    GO_PACKAGE_KEYWORDS.has(packageName) ||
    !/^[A-Za-z_][A-Za-z0-9_]*$/.test(packageName)
  ) {
    throw new Error(`Invalid Go package name: ${JSON.stringify(packageName)}`);
  }
  const idPrng = prng.derive("native-header.go.names");
  const used = new Set<string>();
  const goSlotsName = drawDistinctIdentifier(idPrng, used, "pascal");
  const goManifestsName = drawDistinctIdentifier(idPrng, used, "pascal");
  const goFnStem = drawDistinctIdentifier(idPrng, used, "pascal");
  const goSlots = Array.from({ length: 16 }, () => `0x${prng.hex(8)}`).join(", ");
  const lines: string[] = [
    `// Code generated for ${deriveAttestationBanner(prng)}. DO NOT EDIT.`,
    `package ${packageName}`,
    "",
    'import "sync/atomic"',
    "",
    `var ${goSlotsName} = [16]uint32{${goSlots}}`,
    "",
    `var ${goManifestsName} = []string{`,
  ];
  for (const p of chaffPayloads) {
    lines.push(`\t${JSON.stringify(p.rawText)},`);
  }
  lines.push("}");
  lines.push("");

  for (let i = 0; i < decoyCount; i++) {
    const next1 = (i + 1) % decoyCount;
    const next2 = (i + 2) % decoyCount;
    const k = prng.nextInt(0x1000, 0xffff);
    const mix = deriveMixConstant(prng);
    const mba = deriveParameterizedMbaParams(prng);
    const predSalt = prng.nextUint32() >>> 0;
    lines.push(`//go:noinline`);
    lines.push(`func ${goFnStem}${i}(seed uint32, depth int) uint32 {`);
    lines.push(`\tmbaSeed := uint32(0x${mba.mInv.toString(16)})*(uint32(0x${mba.m.toString(16)})*(seed|0x${k.toString(16)})-uint32(0x${mba.m.toString(16)})*(seed&0x${k.toString(16)})+uint32(0x${mba.c.toString(16)})) + uint32(0x${mba.d.toString(16)})`);
    lines.push(`\tacc := mbaSeed ^ uint32(len(${goManifestsName}[0]))`);
    lines.push(`\tfor r := uint32(0); r < 4; r++ {`);
    lines.push(`\t\tacc = (acc * 0x${mix.toString(16)}) ^ (acc >> 13) ^ r`);
    lines.push(`\t\tslot := &${goSlotsName}[(${i}*4+int(r))&15]`);
    lines.push(`\t\tfor {`);
    lines.push(`\t\t\tprevious := atomic.LoadUint32(slot)`);
    lines.push(`\t\t\tif atomic.CompareAndSwapUint32(slot, previous, previous^acc) { break }`);
    lines.push(`\t\t}`);
    lines.push(`\t}`);
    lines.push(`\tu := acc ^ seed ^ uint32(0x${predSalt.toString(16)})`);
    lines.push(`\tif depth > 0 && (u|(u-1)) < (u^(u-1)) {`);
    lines.push(`\t\treturn ${goFnStem}${next1}(acc, depth-1) ^ ${goFnStem}${next2}(acc^0x5A, depth-1)`);
    lines.push(`\t}`);
    lines.push(`\treturn acc`);
    lines.push(`}`);
  }

  return {
    language: "go",
    filename: "bla_shield.go",
    content: lines.join("\n") + "\n",
    decoyFunctionsCount: decoyCount,
    chaffPayloadsCount: chaffPayloads.length,
  };
}
