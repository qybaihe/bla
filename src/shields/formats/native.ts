import {
  detectBunStandaloneGraph,
  type BunCarrierDetection,
} from "./bun-standalone.js";
import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { deflateSync } from "node:zlib";
import { REA_INTERNAL_LIMITS } from "../../identity.js";
import { hasManagedClrMetadata } from "../../core/detector.js";
import { SeededPrng } from "../../core/prng.js";
import type { ArtifactFormat, ProtectionIntensity } from "../../core/types.js";
import {
  generateChaffPayloads,
  type ChaffAddressContext,
} from "../chaff/chaff-generator.js";
import { generateCanaryHoneypot } from "../deception/canary-honeypot.js";
import { generateSystemDiagnosticDecoy } from "../deception/system-diagnostic-decoy.js";
import { generateCognitiveArmorTrigger } from "../deception/cognitive-armor-trigger.js";
import {
  buildDecoyElectronFuseSentinels,
  hardenElectronFusesWithContext,
  inspectElectronFusesInBuffer,
  type ElectronHardeningContext,
  type ElectronHardeningReport,
} from "./electron-fuses.js";
import {
  buildGoBuildInfoExhaustionPayload,
  buildFlutterPoolExhaustionPayload,
} from "./go-flutter-exhaustion.js";

export class InvalidNativeBinaryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidNativeBinaryError";
  }
}

/**
 * Composition the native shield actually writes, in the order
 * `protectNativeBinary` emits it.
 *
 * A protection verdict must reflect work BLA did, not bytes the artifact
 * happened to carry: an unmodified binary can plant 65 `/rustc/<hash>/`
 * strings, 33 Electron fuse sentinels and a Dart snapshot header without ever
 * being hardened, and the resource-limit counts alone then read as
 * "protected" (the same spoof class PR #658 fixed for archive / .NET / IL2CPP
 * / DEX / BEAM).
 *
 * `protectNativeBinary` writes a composed block whose members appear together
 * and in order — the `.dep-v0` header, the `/rustc/<hash>/library/core/src/
 * enclave_guard.rs` lines, the framed Go buildinfo, the fuse sentinels, the
 * Dart pool, the chaff symbols, the canary/diagnostic lines and the cargo
 * -auditable graph — or, for ELF/PE, that block inside a mapped `R-X` decoy
 * section carrying a seed-derived 8-byte name. Requiring the composition (not
 * any single marker) is what makes the verdict unforgeable by planting loose
 * strings.
 */
const NATIVE_SHIELD_COMPOSITION_MARKERS = [
  // The cargo-auditable header the shield prefixes its block with.
  "\0.dep-v0\0",
  // The rustc decoy paths: only the shield writes this exact crate path.
  "/rustc/",
  "library/core/src/enclave_guard.rs",
  // The canary / diagnostic / cognitive-armor lines of the decoy block.
  "PROTECTED_CANARY_CREDENTIAL=",
  "TRANSPORT_ENDPOINT=",
  "attestation_interlock(",
] as const;

/**
 * True when the buffer carries the native shield's composed output.
 *
 * Both the mapped-section layouts (ELF/PE) and the EOF-trailer layout
 * (Mach-O and any binary the shield could not map) end up containing the same
 * members, so one composition test covers every format the shield supports.
 */
export function nativeShieldCompositionIsPresent(bytes: Buffer): boolean {
  const text = bytes.toString("latin1");
  if (!text.includes("\0.dep-v0\0")) return false;
  // Every marker must be present, and the rustc decoy path must be one the
  // shield emits rather than any `/rustc/<hash>/` string.
  for (const marker of NATIVE_SHIELD_COMPOSITION_MARKERS) {
    if (!text.includes(marker)) return false;
  }
  // The shield writes the decoy rustc paths as one contiguous run; a planted
  // file that happens to carry the crate path still has to carry the rest of
  // the composition above.
  return /\/rustc\/[0-9a-f]{8}[0-9a-f]{32}\/library\/core\/src\/enclave_guard\.rs/.test(text);
}

/**
 * Seed-derived section names for the injected ELF / PE decoy section
 * (Proposal 1, issues #176 / #157).
 *
 * Every candidate is exactly 8 ASCII bytes — the same width as the retired fixed
 * `.enclave` literal and the exact width of a COFF `IMAGE_SECTION_HEADER.Name` —
 * so the ELF `.shstrtab` growth (`"<name>\0"` = 9 bytes) and the PE payload
 * prefix (`"\0<name>\0"` = 10 bytes) stay byte-identical across seeds and the
 * published benchmark tables do not drift.
 *
 * Candidates are toolchain-idiomatic *executable* section names: Clang/LLVM/
 * MinGW `.text$*` subsections plus GNU ld / LLD x86 CET-IBT `.plt.sec` and
 * `.plt.got` (both `SHF_ALLOC | SHF_EXECINSTR`, 16-byte aligned) for ELF, and
 * MSVC `link.exe` / `lld-link` `.text$*` code subsections for PE. Real linkers
 * never mark `.rdata$*` or `.pdata` executable, so only `.text$*` names pair
 * honestly with `IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ`.
 *
 * Honesty: polymorphic naming removes the single greppable `.enclave` tell and
 * raises the maintenance cost of a static de-blinder that drops one named
 * section and restores `e_phoff`, but it does NOT rewrite `.text` control flow
 * and does NOT stop a white-box analyst who disassembles the mapped islands.
 * The `native-postlink-cfg-untouched` defenseScore cap therefore stays at 78
 * (`src/engine/defense-score-honesty.ts`); in-CFG native tarpits still require
 * compile-time headers (`bla emit-headers`).
 */
export const NATIVE_DECOY_SECTION_NAME_BYTES = 8;

/** Architecture-neutral ELF executable decoy section names (8 ASCII bytes each). */
export const ELF_DECOY_SECTION_NAMES: readonly string[] = Object.freeze([
  ".text$mn",
  ".text$zz",
  ".text$lp",
  ".text$di",
  ".text$yd",
  ".text$ac",
  ".text$px",
  ".text$cf",
]);

/** x86 / x86-64 ELF pool: adds CET-IBT `.plt.sec` and `.plt.got` (8 ASCII bytes each). */
export const ELF_X86_DECOY_SECTION_NAMES: readonly string[] = Object.freeze([
  ...ELF_DECOY_SECTION_NAMES,
  ".plt.sec",
  ".plt.got",
]);

/** Windows PE COFF decoy section names (8 ASCII bytes each, no NUL terminator needed). */
export const PE_DECOY_SECTION_NAMES: readonly string[] = Object.freeze([
  ".text$mn",
  ".text$zz",
  ".text$lp",
  ".text$di",
  ".text$yd",
  ".text$ac",
  ".text$px",
  ".text$00",
  ".text$01",
  ".text$02",
]);

export function elfDecoySectionNamePool(machine: number): readonly string[] {
  return machine === 0x3e || machine === 0x03
    ? ELF_X86_DECOY_SECTION_NAMES
    : ELF_DECOY_SECTION_NAMES;
}

/**
 * Deterministically picks a candidate from `pool`, skipping names already
 * present in the input's section table so the injected section never shadows a
 * real `.plt.sec` / `.text$mn` the linker already emitted.
 */
function pickPolymorphicSectionName(
  prng: SeededPrng,
  pool: readonly string[],
  taken?: ReadonlySet<string>,
): string {
  const start = prng.nextInt(0, pool.length - 1);
  for (let i = 0; i < pool.length; i++) {
    const candidate = pool[(start + i) % pool.length]!;
    if (!taken || !taken.has(candidate)) return candidate;
  }
  return pool[start]!;
}

/**
 * Seed-derived plausible C++ type names for the Itanium (`_ZTS<len><name>`) and
 * MSVC (`.?AV<name>@<ns>@<ns>@@`) RTTI descriptors planted beside the mapped
 * islands (Proposal 1, issues #176 / #157). Replaces the fixed
 * `_ZTS31EnclaveRing0AttestationVerifier` / `.?AVEnclaveRing0Transport` stems a
 * static de-blinder could grep for. Roughly 2/3 mundane domain stems and 1/3
 * security stems, matching the weave playbook's identifier-stem ratio, and
 * never a self-identifying `Enclave` / `Ring0` / `Bla` token.
 */
const RTTI_MUNDANE_STEMS: readonly string[] = Object.freeze([
  "Session", "Ledger", "Quota", "Epoch", "Stream", "Frame", "Packet", "Buffer",
  "Cache", "Index", "Record", "Segment", "Channel", "Socket", "Pipeline",
  "Worker", "Registry", "Manifest", "Snapshot", "Journal", "Cursor", "Handle",
  "Window", "Metric", "Batch", "Arena", "Table", "Queue", "Timer", "Router",
]);

const RTTI_SECURITY_STEMS: readonly string[] = Object.freeze([
  "Attest", "Seal", "Quote", "Token", "Cipher", "Digest", "Lease", "Grant",
  "Policy", "Vault", "Signer", "Commit", "Nonce", "Ticket", "Claim", "Guard",
]);

const RTTI_ROLE_STEMS: readonly string[] = Object.freeze([
  "Transport", "Resolver", "Provider", "Adapter", "Broker", "Dispatcher",
  "Tracker", "Manager", "Monitor", "Store", "Codec", "Framer", "Binder",
  "Controller", "Context", "Verifier", "Sealer", "Validator", "Negotiator",
]);

const RTTI_SUFFIXES: readonly string[] = Object.freeze([
  "Impl", "Context", "Handler", "Service", "Worker", "State", "Entry", "Node",
  "View", "Base", "Internal", "V2",
]);

const MSVC_RTTI_NAMESPACES: readonly string[] = Object.freeze([
  "core", "runtime", "net", "crypto", "session", "storage", "transport",
  "auth", "platform", "detail", "internal", "v2",
]);

const NATIVE_RTTI_CLASS_COUNT = 8;

/**
 * Floor for the ELF RTTI string block. Seed-derived C++ type names keep their
 * natural variable lengths, while the block as a whole is zero-padded to a
 * fixed 16-aligned size (max 8 × 41 = 328 B) so the mapped ELF section's byte
 * length does not vary with the seed.
 */
const ELF_RTTI_BLOCK_MIN_BYTES = 384;

function buildSeedDerivedCppTypeNames(prng: SeededPrng, count: number): string[] {
  const seen = new Set<string>();
  const names: string[] = [];
  while (names.length < count) {
    const head =
      prng.nextInt(0, 2) === 0
        ? prng.pick(RTTI_SECURITY_STEMS)
        : prng.pick(RTTI_MUNDANE_STEMS);
    const mid = prng.pick(RTTI_MUNDANE_STEMS);
    const role = prng.pick(RTTI_ROLE_STEMS);
    const suffix = prng.nextInt(0, 1) === 0 ? prng.pick(RTTI_SUFFIXES) : "";
    const candidate = `${head}${mid}${role}${suffix}`;
    if (seen.has(candidate)) continue;
    seen.add(candidate);
    names.push(candidate);
  }
  return names;
}

/** Itanium C++ ABI typeinfo name: `_ZTS` + decimal byte length + identifier. */
function buildItaniumRttiSymbols(prng: SeededPrng, count: number): string[] {
  return buildSeedDerivedCppTypeNames(prng, count).map(
    (name) => `_ZTS${name.length}${name}`,
  );
}

/** MSVC C++ RTTI type descriptor: `.?AV<Class>@<ns>@<ns>@@`. */
function buildMsvcRttiDescriptors(prng: SeededPrng, count: number): string[] {
  return buildSeedDerivedCppTypeNames(prng, count).map(
    (name) =>
      `.?AV${name}@${prng.pick(MSVC_RTTI_NAMESPACES)}@${prng.pick(MSVC_RTTI_NAMESPACES)}@@`,
  );
}

/** Validates an Itanium `_ZTS<len><ident>` symbol's self-describing length prefix. */
export function isValidItaniumRttiSymbol(symbol: string): boolean {
  const match = /^_ZTS(\d+)([A-Za-z_][A-Za-z0-9_]*)$/.exec(symbol);
  if (!match) return false;
  return Number(match[1]) === match[2]!.length;
}

/**
 * Fixed-width PE CodeView PDB path stems. `PE_PDB_WORKSPACES` entries are 21
 * chars and `PE_PDB_CRATE_STEMS` entries are 14 chars — the exact widths of the
 * retired `enclave-ring0-runtime` / `enclave_quorum` literals — so the PE decoy
 * payload keeps the same byte length for every seed.
 */
const PE_PDB_WORKSPACES: readonly string[] = Object.freeze([
  "session-ledger-native",
  "epochs-stream-runtime",
  "workers-quota-runtime",
  "channel-frames-native",
]);

const PE_PDB_CRATE_STEMS: readonly string[] = Object.freeze([
  "session_ledger",
  "quorum_channel",
  "epoch_dispatch",
  "ledger_session",
  "channel_quorum",
  "packet_framers",
]);

const ISLAND_STRIDE = 64;

/**
 * Structural thresholds for recognizing a mapped BLA island payload without
 * keying on a section name or a fixed RTTI string (Proposal 1, issue #155
 * spoof class). `MIN_STRUCTURAL_ISLANDS` matches `stealth`'s `fnCount` (8);
 * every island except the last two carries a `CALL`/`BL` edge and every island
 * carries one PC-relative data xref, so real runs clear the edge/xref floors
 * with margin.
 */
const MIN_STRUCTURAL_ISLANDS = 8;
const MIN_STRUCTURAL_CALL_EDGES = 4;
const MIN_STRUCTURAL_DATA_XREFS = 4;
const MIN_STRUCTURAL_RTTI = 4;
/** Bounds the prologue search inside any single section/segment on hostile inputs. */
const MAX_ISLAND_PROLOGUE_SCAN_BYTES = 4 * 1024 * 1024;

type NativeIslandArch = "x64" | "x86" | "arm64";

/** Mirrors `buildLinuxElfDecoyCodeAndRttiPayload`'s `e_machine` -> island arch mapping. */
function islandArchForElfMachine(machine: number): NativeIslandArch {
  return machine === 0xb7 ? "arm64" : machine === 0x03 ? "x86" : "x64";
}

/** Mirrors `buildWindowsPeDecoyCodeAndRttiPayload`'s COFF `Machine` -> island arch mapping. */
function islandArchForPeMachine(machine: number): NativeIslandArch {
  return machine === 0x014c ? "x86" : machine === 0xaa64 ? "arm64" : "x64";
}

const X64_ISLAND_PROLOGUE = Buffer.from([
  0xf3, 0x0f, 0x1e, 0xfa, // endbr64
  0x55, // push rbp
  0x48, 0x89, 0xe5, // mov rbp, rsp
  0x48, 0x83, 0xec, 0x30, // sub rsp, 0x30
]);

const X86_ISLAND_PROLOGUE = Buffer.from([
  0x55, // push ebp
  0x89, 0xe5, // mov ebp, esp
  0x83, 0xec, 0x18, // sub esp, 0x18
  0x8b, 0x45, 0x08, // mov eax, [ebp + 8]
  0xe8, 0x00, 0x00, 0x00, 0x00, // call $+5
  0x5a, // pop edx
  0x8d, 0x92, // lea edx, [edx + disp32]
]);

const ARM64_ISLAND_PROLOGUE = Buffer.alloc(12);
ARM64_ISLAND_PROLOGUE.writeUInt32LE(0xd503245f, 0); // bti c
ARM64_ISLAND_PROLOGUE.writeUInt32LE(0xa9be7bfd, 4); // stp x29, x30, [sp, #-32]!
ARM64_ISLAND_PROLOGUE.writeUInt32LE(0x910003fd, 8); // mov x29, sp

function islandPrologueFor(arch: NativeIslandArch): Buffer {
  return arch === "arm64"
    ? ARM64_ISLAND_PROLOGUE
    : arch === "x86"
      ? X86_ISLAND_PROLOGUE
      : X64_ISLAND_PROLOGUE;
}

function signExtend32(value: number, bits: number): number {
  const shift = 32 - bits;
  return (value << shift) >> shift;
}

function matchesNativeIslandAt(
  bytes: Buffer,
  off: number,
  arch: NativeIslandArch,
): boolean {
  if (off < 0 || off + ISLAND_STRIDE > bytes.length) return false;
  const prologue = islandPrologueFor(arch);
  if (
    bytes.compare(prologue, 0, prologue.length, off, off + prologue.length) !== 0
  ) {
    return false;
  }
  if (arch === "arm64") {
    return bytes.readUInt32LE(off + 0x30) === 0xd65f03c0; // ret
  }
  // Both the i386 and x86-64 island frames end with `pop ebp/rbp; ret` at 45..46.
  return bytes[off + 45] === 0x5d && bytes[off + 46] === 0xc3;
}

interface NativeIslandRunSummary {
  readonly islands: number;
  readonly callEdges: number;
  readonly dataXrefs: number;
  readonly islandBytes: number;
}

/**
 * Scans a candidate mapped region for BLA's mapped `R-X` island cadence:
 * consecutive 64-byte strides sharing the architecture's CET `endbr64` / BTI
 * `bti c` / i386 frame prologue, wired into an intra-island `CALL`/`BL` DAG
 * whose targets land on 64-byte island boundaries, with PC-relative `LEA`/`ADR`
 * data xrefs pointing past the island run into the RTTI/dispatch data area.
 */
function scanNativeIslandRun(
  bytes: Buffer,
  baseOff: number,
  regionLen: number,
  arch: NativeIslandArch,
): NativeIslandRunSummary {
  const maxIslands = Math.floor(regionLen / ISLAND_STRIDE);
  let islands = 0;
  while (
    islands < maxIslands &&
    matchesNativeIslandAt(bytes, baseOff + islands * ISLAND_STRIDE, arch)
  ) {
    islands++;
  }
  const islandBytes = islands * ISLAND_STRIDE;
  if (islands === 0) {
    return { islands: 0, callEdges: 0, dataXrefs: 0, islandBytes: 0 };
  }
  let callEdges = 0;
  let dataXrefs = 0;
  for (let i = 0; i < islands; i++) {
    const rel = i * ISLAND_STRIDE;
    const off = baseOff + rel;
    let callTarget: number | undefined;
    let dataTarget: number | undefined;
    if (arch === "arm64") {
      // `>>> 0`: JS bitwise `&` returns a signed int32, so an instruction with
      // bit 31 set (`bl` = 0x94……) would otherwise never equal 0x94000000.
      const bl = bytes.readUInt32LE(off + 0x28);
      if (((bl & 0xfc000000) >>> 0) === 0x94000000) {
        callTarget = rel + 0x28 + signExtend32(bl & 0x03ffffff, 26) * 4;
      }
      const adr = bytes.readUInt32LE(off + 0x10);
      if (((adr & 0x9f00001f) >>> 0) === 0x10000001) {
        const imm = ((((adr >>> 5) & 0x7ffff) << 2) | ((adr >>> 29) & 0x3)) >>> 0;
        dataTarget = rel + 0x10 + signExtend32(imm, 21);
      }
    } else if (arch === "x86") {
      if (bytes[off + 0x20] === 0xe8) {
        callTarget = rel + 0x25 + bytes.readInt32LE(off + 0x21);
      }
      dataTarget = rel + 0x0e + bytes.readInt32LE(off + 0x11);
    } else {
      if (bytes[off + 0x24] === 0xe8) {
        callTarget = rel + 0x29 + bytes.readInt32LE(off + 0x25);
      }
      if (
        bytes[off + 0x10] === 0x48 &&
        bytes[off + 0x11] === 0x8d &&
        bytes[off + 0x12] === 0x15
      ) {
        dataTarget = rel + 0x17 + bytes.readInt32LE(off + 0x13);
      }
    }
    if (
      callTarget !== undefined &&
      callTarget >= 0 &&
      callTarget < islandBytes &&
      callTarget % ISLAND_STRIDE === 0 &&
      callTarget !== rel
    ) {
      callEdges++;
    }
    if (
      dataTarget !== undefined &&
      dataTarget >= islandBytes &&
      dataTarget < regionLen
    ) {
      dataXrefs++;
    }
  }
  return { islands, callEdges, dataXrefs, islandBytes };
}

function countValidItaniumRtti(text: string): number {
  const found = new Set<string>();
  for (const match of text.matchAll(/_ZTS\d+[A-Za-z_][A-Za-z0-9_]*/g)) {
    if (isValidItaniumRttiSymbol(match[0])) found.add(match[0]);
  }
  return found.size;
}

function countMsvcRtti(text: string): number {
  const found = new Set<string>();
  for (const match of text.matchAll(
    /\.\?AV[A-Za-z_][A-Za-z0-9_]*(?:@[A-Za-z0-9_]+)*@@/g,
  )) {
    found.add(match[0]);
  }
  return found.size;
}

/**
 * Structural recognizer for a mapped BLA native island payload. Requires ALL of:
 * >= 8 consecutive 64-byte prologue-matched islands, >= 4 intra-island
 * `CALL`/`BL` DAG edges landing on island boundaries, >= 4 PC-relative data
 * xrefs into the trailing data area, >= 4 self-consistent RTTI descriptors in
 * that data area, and the composed `.dep-v0` decoy payload. A renamed empty
 * section, a planted RTTI string, or an ordinary `.text` full of `endbr64`
 * cannot satisfy this composition.
 */
function hasStructuralNativeIslandPayload(
  bytes: Buffer,
  baseOff: number,
  regionLen: number,
  arch: NativeIslandArch,
  rtti: "itanium" | "msvc",
): boolean {
  if (baseOff < 0 || regionLen <= 0 || baseOff + regionLen > bytes.length) {
    return false;
  }
  const run = scanNativeIslandRun(bytes, baseOff, regionLen, arch);
  if (
    run.islands < MIN_STRUCTURAL_ISLANDS ||
    run.callEdges < MIN_STRUCTURAL_CALL_EDGES ||
    run.dataXrefs < MIN_STRUCTURAL_DATA_XREFS
  ) {
    return false;
  }
  const dataSlice = bytes.subarray(baseOff + run.islandBytes, baseOff + regionLen);
  const dataText = dataSlice.toString("latin1");
  const rttiCount =
    rtti === "itanium" ? countValidItaniumRtti(dataText) : countMsvcRtti(dataText);
  if (rttiCount < MIN_STRUCTURAL_RTTI) return false;
  return nativeShieldCompositionIsPresent(dataSlice);
}

/**
 * Locates the island run inside a mapped region. ELF `PT_LOAD` scans require
 * 16-byte alignment (the payload sits at `alignUp(phTableBytes, 16)` after the
 * relocated program-header table); PE slack planting can land at
 * `rawPtr + virtualSize`, so its fallback searches without an alignment filter.
 */
function regionHasNativeIslands(
  bytes: Buffer,
  regionOff: number,
  regionLen: number,
  arch: NativeIslandArch,
  rtti: "itanium" | "msvc",
  alignment: 1 | 16,
): boolean {
  if (regionOff < 0 || regionLen < MIN_STRUCTURAL_ISLANDS * ISLAND_STRIDE) {
    return false;
  }
  const end = Math.min(bytes.length, regionOff + regionLen);
  if (hasStructuralNativeIslandPayload(bytes, regionOff, end - regionOff, arch, rtti)) {
    return true;
  }
  const scanEnd = Math.min(end, regionOff + MAX_ISLAND_PROLOGUE_SCAN_BYTES);
  const prologue = islandPrologueFor(arch);
  let from = regionOff;
  while (from + prologue.length <= scanEnd) {
    const hit = bytes.indexOf(prologue, from);
    if (hit < 0 || hit >= scanEnd) return false;
    if (
      (hit - regionOff) % alignment === 0 &&
      hasStructuralNativeIslandPayload(bytes, hit, end - hit, arch, rtti)
    ) {
      return true;
    }
    from = hit + 1;
  }
  return false;
}

/**
 * Structural replacement for the legacy `.enclave` / fixed `_ZTS31EnclaveRing0…`
 * ELF64 probes: recognizes the injected `R-X` `SHT_PROGBITS` (`SHF_ALLOC |
 * SHF_EXECINSTR`) section — or, on a stripped `e_shnum === 0` image, the
 * `PF_R | PF_X` `PT_LOAD` segment — by its island cadence, never by name.
 */
function hasMappedElf64IslandSection(
  bytes: Buffer,
  layout: Elf64LayoutSummary,
): boolean {
  const machine = bytes.length >= 20 ? bytes.readUInt16LE(18) : 0x3e;
  const arch = islandArchForElfMachine(machine);
  const rxLoads = layout.programHeaders.filter(
    (ph) => ph.type === 1 && (ph.flags & 5) === 5 && ph.filesz > 0,
  );
  if (rxLoads.length === 0) return false;
  const inRxLoad = (off: number, len: number): boolean =>
    len > 0 &&
    rxLoads.some((ph) => off >= ph.offset && off + len <= ph.offset + ph.filesz);

  for (const sh of layout.sectionHeaders) {
    if (sh.index === 0 || sh.type !== 1 || (sh.flags & 6n) !== 6n || sh.size <= 0) {
      continue;
    }
    if (!inRxLoad(sh.offset, sh.size)) continue;
    if (hasStructuralNativeIslandPayload(bytes, sh.offset, sh.size, arch, "itanium")) {
      return true;
    }
  }
  for (const ph of rxLoads) {
    if (regionHasNativeIslands(bytes, ph.offset, ph.filesz, arch, "itanium", 16)) {
      return true;
    }
  }
  return false;
}

/** ELF32 twin of {@link hasMappedElf64IslandSection}. */
function hasMappedElf32IslandSection(bytes: Buffer): boolean {
  if (bytes.length < 52 || bytes[4] !== 1 || bytes[5] !== 1) return false;
  const machine = bytes.readUInt16LE(18);
  const arch = islandArchForElfMachine(machine);
  const phoff = bytes.readUInt32LE(28);
  const shoff = bytes.readUInt32LE(32);
  const phentsize = bytes.readUInt16LE(42);
  const phnum = bytes.readUInt16LE(44);
  const shentsize = bytes.readUInt16LE(46);
  const shnum = bytes.readUInt16LE(48);

  const rxLoads: Array<{ readonly offset: number; readonly filesz: number }> = [];
  if (phnum > 0 && phentsize >= 32 && phoff + phnum * phentsize <= bytes.length) {
    for (let i = 0; i < phnum; i++) {
      const ph = phoff + i * phentsize;
      if (bytes.readUInt32LE(ph) !== 1) continue;
      const flags = bytes.readUInt32LE(ph + 24);
      const offset = bytes.readUInt32LE(ph + 4);
      const filesz = bytes.readUInt32LE(ph + 16);
      if ((flags & 5) === 5 && filesz > 0 && offset + filesz <= bytes.length) {
        rxLoads.push({ offset, filesz });
      }
    }
  }
  if (rxLoads.length === 0) return false;
  const inRxLoad = (off: number, len: number): boolean =>
    len > 0 &&
    rxLoads.some((r) => off >= r.offset && off + len <= r.offset + r.filesz);

  if (shnum > 0 && shentsize >= 40 && shoff + shnum * shentsize <= bytes.length) {
    for (let s = 1; s < shnum; s++) {
      const sh = shoff + s * shentsize;
      if (bytes.readUInt32LE(sh + 4) !== 1) continue; // SHT_PROGBITS
      if ((bytes.readUInt32LE(sh + 8) & 6) !== 6) continue; // SHF_ALLOC | SHF_EXECINSTR
      const offset = bytes.readUInt32LE(sh + 16);
      const size = bytes.readUInt32LE(sh + 20);
      if (!inRxLoad(offset, size)) continue;
      if (hasStructuralNativeIslandPayload(bytes, offset, size, arch, "itanium")) {
        return true;
      }
    }
  }
  for (const r of rxLoads) {
    if (regionHasNativeIslands(bytes, r.offset, r.filesz, arch, "itanium", 16)) {
      return true;
    }
  }
  return false;
}

export interface Elf64ProgramHeaderSummary {
  readonly index: number;
  readonly type: number;
  readonly flags: number;
  readonly offset: number;
  readonly vaddr: bigint;
  readonly paddr: bigint;
  readonly filesz: number;
  readonly memsz: bigint;
  readonly align: bigint;
}

export interface Elf64SectionHeaderSummary {
  readonly index: number;
  readonly nameOffset: number;
  readonly type: number;
  readonly flags: bigint;
  readonly addr: bigint;
  readonly offset: number;
  readonly size: number;
}

export interface Elf64LayoutSummary {
  readonly phoff: number;
  readonly phentsize: number;
  readonly phnum: number;
  readonly shoff: number;
  readonly shentsize: number;
  readonly shnum: number;
  readonly shstrndx: number;
  readonly programHeaders: readonly Elf64ProgramHeaderSummary[];
  readonly sectionHeaders: readonly Elf64SectionHeaderSummary[];
}

export interface NativeBinaryInspection {
  readonly format: "native-elf" | "native-macho" | "native-pe" | "unknown";
  readonly architecture: string;
  readonly bits: 32 | 64;
  readonly rustcCommitHashesCount: number;
  readonly electronFuseSentinelsCount: number;
  readonly dartSnapshotHashesCount: number;
  readonly dartPoolPackageUriCount: number;
  readonly dartPoolTokenCount: number;
  readonly hasRustDepV0: boolean;
  readonly hasGoBuildInfo: boolean;
  readonly goBuildInfoFramed: boolean;
  readonly peMappedSectionInjected?: boolean;
  readonly peMsvcRttiClassesCount?: number;
  readonly elfMappedSectionInjected?: boolean;
  readonly elfItaniumRttiClassesCount?: number;
  readonly nativeMappedSectionInjected?: boolean;
  readonly nativeShieldCompositionPresent: boolean;
  readonly extractedStringsCount: number;
  readonly blaProtected: boolean;
}

const MAX_SAFE_BIGINT = BigInt(Number.MAX_SAFE_INTEGER);

/**
 * Validates ELF64 little-endian header, program headers (`PT_LOAD`, `p_filesz <= p_memsz`,
 * non-overlapping virtual address ranges, in-bounds file ranges), and section headers
 * (in-bounds file ranges, valid `e_shstrndx`, non-overlapping file-backed sections).
 */
export function validateElf64Layout(bytes: Buffer): Elf64LayoutSummary {
  if (
    bytes.length < 64 ||
    bytes[0] !== 0x7f ||
    bytes[1] !== 0x45 ||
    bytes[2] !== 0x4c ||
    bytes[3] !== 0x46
  ) {
    throw new InvalidNativeBinaryError(
      "Invalid or truncated ELF header (minimum 64 bytes required)",
    );
  }

  if (bytes[4] !== 2 || bytes[5] !== 1) {
    throw new InvalidNativeBinaryError(
      "Unsupported ELF class or endianness (expected ELF64 little-endian)",
    );
  }

  const phoffBig = bytes.readBigUInt64LE(32);
  const shoffBig = bytes.readBigUInt64LE(40);
  const ehsize = bytes.readUInt16LE(52);
  const phentsize = bytes.readUInt16LE(54);
  const phnumField = bytes.readUInt16LE(56);
  const shentsize = bytes.readUInt16LE(58);
  const shnumField = bytes.readUInt16LE(60);
  const shstrndxField = bytes.readUInt16LE(62);

  // Extended numbering (gABI): PN_XNUM in e_phnum, 0 in e_shnum (with
  // e_shoff != 0), and SHN_XINDEX in e_shstrndx mean the true values live
  // in section header 0 (sh_info / sh_size / sh_link). Reading the
  // sentinels literally misparses a valid extended-numbered binary as a
  // tiny/empty header — validation passes on garbage and the injector
  // can relocate the wrong table. Resolve them before anything else;
  // a missing/unreadable section header 0 is a malformed file, not zero.
  let phnum = phnumField;
  let shnum = shnumField;
  let shstrndx = shstrndxField;
  const needsShdr0 =
    phnumField === 0xffff || shnumField === 0 || shstrndxField === 0xffff;
  if (needsShdr0 && shoffBig > 0n) {
    if (shoffBig > MAX_SAFE_BIGINT || Number(shoffBig) + 64 > bytes.length) {
      throw new InvalidNativeBinaryError(
        "ELF64 extended numbering needs section header 0, which is out of bounds",
      );
    }
    const shdr0 = Number(shoffBig);
    if (phnumField === 0xffff) {
      const truePhnum = bytes.readUInt32LE(shdr0 + 44); // sh_info
      if (truePhnum > Number.MAX_SAFE_INTEGER) {
        throw new InvalidNativeBinaryError("ELF64 extended e_phnum exceeds safe integer range");
      }
      phnum = truePhnum;
    }
    if (shnumField === 0) {
      const trueShnumBig = bytes.readBigUInt64LE(shdr0 + 32); // sh_size
      if (trueShnumBig > MAX_SAFE_BIGINT) {
        throw new InvalidNativeBinaryError("ELF64 extended e_shnum exceeds safe integer range");
      }
      shnum = Number(trueShnumBig);
    }
    if (shstrndxField === 0xffff) {
      shstrndx = bytes.readUInt32LE(shdr0 + 40); // sh_link
    }
  } else if (phnumField === 0xffff || shstrndxField === 0xffff) {
    throw new InvalidNativeBinaryError(
      "ELF64 extended numbering sentinel without a section header table to resolve it from",
    );
  }

  if (ehsize !== 0 && (ehsize < 64 || ehsize > bytes.length)) {
    throw new InvalidNativeBinaryError(`Invalid ELF64 e_ehsize: ${ehsize}`);
  }

  if (phoffBig > MAX_SAFE_BIGINT || shoffBig > MAX_SAFE_BIGINT) {
    throw new InvalidNativeBinaryError(
      "ELF64 header table offsets exceed safe integer range",
    );
  }

  const phoff = Number(phoffBig);
  const shoff = Number(shoffBig);

  const programHeaders: Elf64ProgramHeaderSummary[] = [];
  const phTableEnd = phnum > 0 ? phoff + phnum * phentsize : 0;

  if (phnum > 0) {
    if (
      phentsize < 56 ||
      phoff < 64 ||
      !Number.isSafeInteger(phTableEnd) ||
      phTableEnd > bytes.length
    ) {
      throw new InvalidNativeBinaryError(
        "ELF64 program header table out of bounds or malformed",
      );
    }

    for (let i = 0; i < phnum; i++) {
      const phdr = phoff + i * phentsize;
      const pType = bytes.readUInt32LE(phdr);
      const pFlags = bytes.readUInt32LE(phdr + 4);
      const pOffsetBig = bytes.readBigUInt64LE(phdr + 8);
      const pVaddrBig = bytes.readBigUInt64LE(phdr + 16);
      const pPaddrBig = bytes.readBigUInt64LE(phdr + 24);
      const pFileszBig = bytes.readBigUInt64LE(phdr + 32);
      const pMemszBig = bytes.readBigUInt64LE(phdr + 40);
      const pAlignBig = bytes.readBigUInt64LE(phdr + 48);

      if (pOffsetBig > MAX_SAFE_BIGINT || pFileszBig > MAX_SAFE_BIGINT) {
        throw new InvalidNativeBinaryError(
          `ELF64 program header ${i} file offset/size exceeds safe integer range`,
        );
      }

      const pOffset = Number(pOffsetBig);
      const pFilesz = Number(pFileszBig);
      if (
        !Number.isSafeInteger(pOffset + pFilesz) ||
        pOffset + pFilesz > bytes.length
      ) {
        throw new InvalidNativeBinaryError(
          `ELF64 program header ${i} file range [${pOffset}, ${pOffset + pFilesz}) out of bounds (${bytes.length})`,
        );
      }

      if (pType === 1) {
        // PT_LOAD
        if (pMemszBig < pFileszBig) {
          throw new InvalidNativeBinaryError(
            `ELF64 PT_LOAD segment ${i} has p_memsz (${pMemszBig}) < p_filesz (${pFileszBig})`,
          );
        }
      }

      programHeaders.push({
        index: i,
        type: pType,
        flags: pFlags,
        offset: pOffset,
        vaddr: pVaddrBig,
        paddr: pPaddrBig,
        filesz: pFilesz,
        memsz: pMemszBig,
        align: pAlignBig,
      });
    }

    // Verify no two PT_LOAD segments have overlapping virtual address ranges.
    // Sort once and compare neighbours, like the section check above: `e_phnum`
    // is read from the file (up to 65535), so the pairwise scan was O(n^2) and a
    // 1.8 MB ELF with 32k PT_LOAD entries occupied the process for ~18s per
    // call - and validateElf64Layout runs several times per protection pass.
    const loadSegments = programHeaders
      .filter((ph) => ph.type === 1 && ph.memsz > 0n)
      .sort((a, b) => (a.vaddr < b.vaddr ? -1 : a.vaddr > b.vaddr ? 1 : 0));
    for (let i = 1; i < loadSegments.length; i++) {
      const prev = loadSegments[i - 1]!;
      const cur = loadSegments[i]!;
      if (prev.vaddr + prev.memsz > cur.vaddr) {
        throw new InvalidNativeBinaryError(
          `ELF64 PT_LOAD segments ${prev.index} and ${cur.index} have overlapping virtual address ranges`,
        );
      }
    }
  }

  const sectionHeaders: Elf64SectionHeaderSummary[] = [];
  const shTableEnd = shnum > 0 ? shoff + shnum * shentsize : 0;

  if (shnum > 0) {
    if (
      shentsize < 64 ||
      shoff < 64 ||
      !Number.isSafeInteger(shTableEnd) ||
      shTableEnd > bytes.length
    ) {
      throw new InvalidNativeBinaryError(
        "ELF64 section header table out of bounds or malformed",
      );
    }

    if (phnum > 0 && phoff < shTableEnd && shoff < phTableEnd) {
      throw new InvalidNativeBinaryError(
        "ELF64 section header table overlaps program header table",
      );
    }

    if (shstrndx !== 0 && shstrndx >= shnum) {
      throw new InvalidNativeBinaryError(
        `ELF64 e_shstrndx (${shstrndx}) out of bounds for e_shnum (${shnum})`,
      );
    }

    for (let s = 0; s < shnum; s++) {
      const shdr = shoff + s * shentsize;
      const shName = bytes.readUInt32LE(shdr);
      const shType = bytes.readUInt32LE(shdr + 4);
      const shFlags = bytes.readBigUInt64LE(shdr + 8);
      const shAddr = bytes.readBigUInt64LE(shdr + 16);
      const shOffsetBig = bytes.readBigUInt64LE(shdr + 24);
      const shSizeBig = bytes.readBigUInt64LE(shdr + 32);

      if (shOffsetBig > MAX_SAFE_BIGINT || shSizeBig > MAX_SAFE_BIGINT) {
        throw new InvalidNativeBinaryError(
          `ELF64 section ${s} offset/size exceeds safe integer range`,
        );
      }

      const shOffset = Number(shOffsetBig);
      const shSize = Number(shSizeBig);

      // File-backed sections: not SHT_NULL (0) and not SHT_NOBITS (8)
      if (s >= 1 && shType !== 0 && shType !== 8) {
        if (
          !Number.isSafeInteger(shOffset + shSize) ||
          shOffset + shSize > bytes.length
        ) {
          throw new InvalidNativeBinaryError(
            `ELF64 section ${s} file range [${shOffset}, ${shOffset + shSize}) out of bounds (${bytes.length})`,
          );
        }

        if (shSize > 0) {
          if (shOffset < 64) {
            throw new InvalidNativeBinaryError(
              `ELF64 section ${s} overlaps ELF64 header`,
            );
          }
          if (
            phnum > 0 &&
            shOffset < phTableEnd &&
            phoff < shOffset + shSize
          ) {
            throw new InvalidNativeBinaryError(
              `ELF64 section ${s} overlaps program header table`,
            );
          }
          if (shOffset < shTableEnd && shoff < shOffset + shSize) {
            throw new InvalidNativeBinaryError(
              `ELF64 section ${s} overlaps section header table`,
            );
          }
        }
      }

      sectionHeaders.push({
        index: s,
        nameOffset: shName,
        type: shType,
        flags: shFlags,
        addr: shAddr,
        offset: shOffset,
        size: shSize,
      });
    }

    // Verify no two non-empty file-backed sections overlap in file range.
    // Sort once and compare neighbours: the previous pairwise scan was O(n^2)
    // and kept a max-section-count ELF (~65k sections) busy for ~18s per call,
    // and validateElf64Layout runs several times per protection pass.
    const fileBackedSections = sectionHeaders
      .filter((sec) => sec.index >= 1 && sec.type !== 0 && sec.type !== 8 && sec.size > 0)
      .sort((a, b) => a.offset - b.offset || a.size - b.size);
    for (let i = 1; i < fileBackedSections.length; i++) {
      const prev = fileBackedSections[i - 1]!;
      const cur = fileBackedSections[i]!;
      if (prev.offset + prev.size > cur.offset) {
        throw new InvalidNativeBinaryError(
          `ELF64 sections ${prev.index} and ${cur.index} have overlapping file ranges`,
        );
      }
    }
  }

  return {
    phoff,
    phentsize,
    phnum,
    shoff,
    shentsize,
    shnum,
    shstrndx,
    programHeaders,
    sectionHeaders,
  };
}

/**
 * Validates either ELF64 or ELF32 little-endian layout so 32-bit x86/ARM ELF
 * binaries validate cleanly instead of failing on `EI_CLASS !== 2`.
 */
export function validateElfLayout(bytes: Buffer): {
  readonly bits: 32 | 64;
  readonly elf64?: Elf64LayoutSummary;
} {
  if (
    bytes.length < 52 ||
    bytes[0] !== 0x7f ||
    bytes[1] !== 0x45 ||
    bytes[2] !== 0x4c ||
    bytes[3] !== 0x46
  ) {
    throw new InvalidNativeBinaryError(
      "Invalid or truncated ELF header (minimum 52 bytes required)",
    );
  }
  if (bytes[4] === 2) {
    return { bits: 64, elf64: validateElf64Layout(bytes) };
  }
  if (bytes[4] !== 1 || bytes[5] !== 1) {
    throw new InvalidNativeBinaryError(
      "Unsupported ELF class or endianness (expected little-endian ELF32 or ELF64)",
    );
  }
  const phoff = bytes.readUInt32LE(28);
  const shoff = bytes.readUInt32LE(32);
  const ehsize = bytes.readUInt16LE(40);
  const phentsize = bytes.readUInt16LE(42);
  const phnumField = bytes.readUInt16LE(44);
  const shentsize = bytes.readUInt16LE(46);
  const shnumField = bytes.readUInt16LE(48);
  const shstrndxField = bytes.readUInt16LE(50);

  // Extended numbering, ELF32 twin of the ELF64 resolution above.
  let phnum = phnumField;
  let shnum = shnumField;
  let shstrndx = shstrndxField;
  const needsShdr0 =
    phnumField === 0xffff || shnumField === 0 || shstrndxField === 0xffff;
  if (needsShdr0 && shoff > 0) {
    if (shoff + 40 > bytes.length) {
      throw new InvalidNativeBinaryError(
        "ELF32 extended numbering needs section header 0, which is out of bounds",
      );
    }
    if (phnumField === 0xffff) phnum = bytes.readUInt32LE(shoff + 28); // sh_info
    if (shnumField === 0) shnum = bytes.readUInt32LE(shoff + 20); // sh_size
    if (shstrndxField === 0xffff) shstrndx = bytes.readUInt32LE(shoff + 24); // sh_link
  } else if (phnumField === 0xffff || shstrndxField === 0xffff) {
    throw new InvalidNativeBinaryError(
      "ELF32 extended numbering sentinel without a section header table to resolve it from",
    );
  }

  if (ehsize !== 0 && (ehsize < 52 || ehsize > bytes.length)) {
    throw new InvalidNativeBinaryError(`Invalid ELF32 e_ehsize: ${ehsize}`);
  }
  if (phnum > 0) {
    if (phentsize < 32 || phoff < 52 || phoff + phnum * phentsize > bytes.length) {
      throw new InvalidNativeBinaryError(
        "ELF32 program header table out of bounds or malformed",
      );
    }
    for (let i = 0; i < phnum; i++) {
      const ph = phoff + i * phentsize;
      const pOffset = bytes.readUInt32LE(ph + 4);
      const pFilesz = bytes.readUInt32LE(ph + 16);
      const pMemsz = bytes.readUInt32LE(ph + 20);
      if (pFilesz > pMemsz || pOffset + pFilesz > bytes.length) {
        throw new InvalidNativeBinaryError(
          `ELF32 program header ${i} out of file bounds or filesz > memsz`,
        );
      }
    }
  }
  if (shnum > 0) {
    if (shentsize < 40 || shoff < 52 || shoff + shnum * shentsize > bytes.length) {
      throw new InvalidNativeBinaryError(
        "ELF32 section header table out of bounds or malformed",
      );
    }
    if (shstrndx !== 0 && shstrndx >= shnum) {
      throw new InvalidNativeBinaryError(
        `ELF32 e_shstrndx (${shstrndx}) out of bounds for e_shnum (${shnum})`,
      );
    }
    for (let s = 0; s < shnum; s++) {
      const sh = shoff + s * shentsize;
      const shType = bytes.readUInt32LE(sh + 4);
      const shOffset = bytes.readUInt32LE(sh + 16);
      const shSize = bytes.readUInt32LE(sh + 20);
      if (shType !== 0 && shType !== 8 && shSize > 0 && shOffset + shSize > bytes.length) {
        throw new InvalidNativeBinaryError(`ELF32 section ${s} exceeds file bounds`);
      }
    }
  }
  return { bits: 32 };
}

export function inspectNativeBinary(bytes: Buffer): NativeBinaryInspection {
  let format: NativeBinaryInspection["format"] = "unknown";
  let bits: 32 | 64 = 64;
  let architecture = "unknown";

  if (
    bytes.length >= 20 &&
    bytes[0] === 0x7f &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46
  ) {
    format = "native-elf";
    bits = bytes[4] === 1 ? 32 : 64;
    const machine = bytes.readUInt16LE(18);
    architecture =
      machine === 0x3e
        ? "x86_64"
        : machine === 0xb7
          ? "aarch64"
          : machine === 0x03
            ? "x86"
            : `elf-machine-${machine}`;
  } else if (bytes.length >= 8) {
    const magicBE = bytes.readUInt32BE(0);
    if (
      magicBE === 0xfeedfacf ||
      magicBE === 0xcffaedfe ||
      magicBE === 0xfeedface ||
      magicBE === 0xcefaedfe ||
      magicBE === 0xcafebabe
    ) {
      format = "native-macho";
      bits = magicBE === 0xfeedfacf || magicBE === 0xcffaedfe ? 64 : 32;
      architecture = "macho-darwin";
    } else if (bytes[0] === 0x4d && bytes[1] === 0x5a) {
      format = "native-pe";
      architecture = "pe-windows";
      if (bytes.length >= 0x40) {
        const lfanew = bytes.readUInt32LE(0x3c);
        if (
          lfanew >= 0x40 &&
          lfanew + 24 <= bytes.length &&
          bytes.readUInt32LE(lfanew) === 0x00004550
        ) {
          const machine = bytes.readUInt16LE(lfanew + 4);
          if (machine === 0x8664) {
            architecture = "x86_64-pe-windows";
            bits = 64;
          } else if (machine === 0xaa64) {
            architecture = "aarch64-pe-windows";
            bits = 64;
          } else if (machine === 0x014c) {
            architecture = "x86-pe-windows";
            bits = 32;
          }
        }
      }
    }
  }

  const textLatin1 = bytes.toString("latin1");
  const rttiMatches = textLatin1.match(/\.\?AV[A-Za-z0-9_@]+@@/g);
  const peMsvcRttiClassesCount = rttiMatches ? rttiMatches.length : 0;
  const peMappedSectionInjected =
    format === "native-pe" &&
    peMsvcRttiClassesCount >= 4 &&
    hasMappedWindowsPeIslandSection(bytes);

  let elfMappedSectionInjected = false;
  let elfItaniumRttiClassesCount = 0;
  let elfMappedGoOrFlutterPlanted = false;
  if (format === "native-elf" && bits === 64) {
    try {
      const layout = validateElf64Layout(bytes);
      const loadRanges = layout.programHeaders
        .filter((ph) => ph.type === 1 && ph.filesz > 0)
        .map((ph) => ({ start: ph.offset, end: ph.offset + ph.filesz }));
      const inPtLoad = (off: number, len: number): boolean =>
        len > 0 && loadRanges.some((r) => off >= r.start && off + len <= r.end);

      const itaniumMatches = new Set<string>();
      for (const r of loadRanges) {
        const sliceLatin1 = bytes.subarray(r.start, r.end).toString("latin1");
        const zts = sliceLatin1.match(/_ZTS\d+[A-Za-z0-9_]+/g);
        if (zts) {
          for (const m of zts) itaniumMatches.add(m);
        }
      }
      elfItaniumRttiClassesCount = itaniumMatches.size;
      // Structural recognition only: never key on the injected section's name
      // (now seed-derived) or on a fixed RTTI literal.
      elfMappedSectionInjected = hasMappedElf64IslandSection(bytes, layout);

      const secNames = resolveElf64SectionNames(bytes, layout);
      const goSec = secNames.get(".go.buildinfo");
      if (
        goSec &&
        inPtLoad(goSec.offset, goSec.size) &&
        bytes
          .subarray(goSec.offset, goSec.offset + goSec.size)
          .includes(Buffer.from("ff20476f206275696c64696e663a", "hex"))
      ) {
        elfMappedGoOrFlutterPlanted = true;
      }
      const isoSec = secNames.get(".isolate");
      if (
        isoSec &&
        inPtLoad(isoSec.offset, isoSec.size) &&
        bytes
          .subarray(isoSec.offset, isoSec.offset + isoSec.size)
          .includes(Buffer.from("package:", "ascii"))
      ) {
        elfMappedGoOrFlutterPlanted = true;
      }
    } catch {
      // Truncated / synthetic ELF headers fall back to unmapped inspection
    }
  } else if (format === "native-elf" && bits === 32 && bytes.length >= 52) {
    try {
      validateElfLayout(bytes);
      const phoff = bytes.readUInt32LE(28);
      const phentsize = bytes.readUInt16LE(42);
      const phnum = bytes.readUInt16LE(44);
      const itaniumMatches = new Set<string>();
      for (let i = 0; i < phnum; i++) {
        const ph = phoff + i * phentsize;
        if (ph + 32 > bytes.length) break;
        const pType = bytes.readUInt32LE(ph);
        const pOffset = bytes.readUInt32LE(ph + 4);
        const pFilesz = bytes.readUInt32LE(ph + 16);
        if (pType === 1 && pFilesz > 0 && pOffset + pFilesz <= bytes.length) {
          const sliceLatin1 = bytes
            .subarray(pOffset, pOffset + pFilesz)
            .toString("latin1");
          const zts = sliceLatin1.match(/_ZTS\d+[A-Za-z0-9_]+/g);
          if (zts) {
            for (const m of zts) itaniumMatches.add(m);
          }
        }
      }
      elfItaniumRttiClassesCount = itaniumMatches.size;
      elfMappedSectionInjected = hasMappedElf32IslandSection(bytes);
    } catch {
      // Truncated / synthetic ELF32 headers fall back to unmapped inspection
    }
  }
  const nativeMappedSectionInjected = Boolean(
    peMappedSectionInjected ||
      elfMappedSectionInjected ||
      elfMappedGoOrFlutterPlanted,
  );
  const rustcMatches = new Set<string>();
  const rustcRegex = /\/rustc\/([0-9a-f]{40})\//g;
  let match: RegExpExecArray | null;
  while ((match = rustcRegex.exec(textLatin1)) !== null) {
    if (match[1]) rustcMatches.add(match[1]);
  }

  const fuseInspection = inspectElectronFusesInBuffer(bytes);

  // Count Dart AOT snapshot magic headers (`0xf5, 0xf5, 0xdc, 0xdc`)
  const dartMagic = Buffer.from([0xf5, 0xf5, 0xdc, 0xdc]);
  let dartSnapshotHashesCount = 0;
  let dPos = 0;
  while (dPos <= bytes.length - 52) {
    const found = bytes.indexOf(dartMagic, dPos);
    if (found < 0) break;
    dartSnapshotHashesCount++;
    dPos = found + 4;
    if (dartSnapshotHashesCount >= 128) break;
  }

  const hasRustDepV0 = textLatin1.includes(".dep-v0");
  const hasGoBuildInfo =
    textLatin1.includes(".go.buildinfo") ||
    textLatin1.includes("__go_buildinfo") ||
    textLatin1.includes("\xff Go buildinf:") ||
    textLatin1.includes("[BLA-GO-BUILDINFO]");
  const goBuildInfoFramed =
    textLatin1.includes("[BLA-GO-BUILDINFO]") ||
    textLatin1.includes(".gopclntab") ||
    textLatin1.includes("runtime.moduledata");

  let dartPoolPackageUriCount = 0;
  let dartPoolTokenCount = 0;
  for (const run of textLatin1.split("\0")) {
    if (run.startsWith("package:") || run.startsWith("dart:")) {
      dartPoolPackageUriCount++;
    } else if (
      run.length >= 5 &&
      run.length <= 128 &&
      /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(run)
    ) {
      dartPoolTokenCount++;
    }
  }

  const printableMatches = textLatin1.match(/[A-Za-z0-9_/:.-]{6,}/g) ?? [];
  // A protection verdict must reflect work BLA did, not bytes the artifact
  // carried: an unmodified binary can plant 65 `/rustc/<hash>/` strings, 33
  // Electron fuse sentinels and a Dart snapshot header and then satisfy the
  // resource-limit counts on their own (the spoof class PR #658 fixed for
  // archive / .NET / IL2CPP / DEX / BEAM). Require the composition a real
  // `protectNativeBinary` run writes before calling the artifact protected.
  const nativeShieldCompositionPresent = nativeShieldCompositionIsPresent(bytes);
  const blaProtected =
    format !== "unknown" &&
    nativeShieldCompositionPresent &&
    rustcMatches.size > REA_INTERNAL_LIMITS.RUST_MAX_COMMIT_HASHES &&
    fuseInspection.exceedsReaSentinelLimit &&
    (dartSnapshotHashesCount >
      REA_INTERNAL_LIMITS.DART_MAX_SNAPSHOT_HASH_CANDIDATES ||
      hasRustDepV0);

  return {
    format,
    architecture,
    bits,
    rustcCommitHashesCount: rustcMatches.size,
    electronFuseSentinelsCount: fuseInspection.sentinelCount,
    dartSnapshotHashesCount,
    dartPoolPackageUriCount,
    dartPoolTokenCount,
    hasRustDepV0,
    hasGoBuildInfo,
    goBuildInfoFramed,
    peMappedSectionInjected,
    peMsvcRttiClassesCount,
    elfMappedSectionInjected,
    elfItaniumRttiClassesCount,
    nativeMappedSectionInjected,
    nativeShieldCompositionPresent,
    extractedStringsCount: printableMatches.length,
    blaProtected,
  };
}

/**
 * Structural replacement for the legacy `.enclave` / `.?AVEnclaveRing0Transport`
 * PE probe: recognizes the appended `R-X` COFF section
 * (`IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ`) — or a
 * slack-planted island run — by its 64-byte island prologue cadence,
 * intra-section `CALL`/`BL` DAG, MSVC RTTI descriptors, and composed decoy
 * payload, never by section name or a single fixed string.
 */
function hasMappedWindowsPeIslandSection(bytes: Buffer): boolean {
  if (bytes.length < 0x100 || bytes[0] !== 0x4d || bytes[1] !== 0x5a) {
    return false;
  }
  const lfanew = bytes.readUInt32LE(0x3c);
  if (
    lfanew < 0x40 ||
    lfanew + 24 > bytes.length ||
    bytes.readUInt32LE(lfanew) !== 0x00004550
  ) {
    return false;
  }
  const machine = bytes.readUInt16LE(lfanew + 4);
  const arch = islandArchForPeMachine(machine);
  const numSections = bytes.readUInt16LE(lfanew + 6);
  const sizeOfOptionalHeader = bytes.readUInt16LE(lfanew + 20);
  const secTableOff = lfanew + 24 + sizeOfOptionalHeader;
  if (
    numSections === 0 ||
    numSections > 96 ||
    secTableOff + numSections * 40 > bytes.length
  ) {
    return false;
  }
  const sections: Array<{
    readonly rawPtr: number;
    readonly rawSize: number;
    readonly chars: number;
  }> = [];
  for (let i = 0; i < numSections; i++) {
    const shOff = secTableOff + i * 40;
    const rawSize = bytes.readUInt32LE(shOff + 16);
    const rawPtr = bytes.readUInt32LE(shOff + 20);
    const chars = bytes.readUInt32LE(shOff + 36);
    if (rawPtr > 0 && rawSize > 0 && rawPtr + rawSize <= bytes.length) {
      sections.push({ rawPtr, rawSize, chars });
    }
  }
  for (const sec of sections) {
    if ((sec.chars & 0x60000020) !== 0x60000020) continue;
    if (
      hasStructuralNativeIslandPayload(bytes, sec.rawPtr, sec.rawSize, arch, "msvc")
    ) {
      return true;
    }
  }
  for (const sec of sections) {
    if (regionHasNativeIslands(bytes, sec.rawPtr, sec.rawSize, arch, "msvc", 1)) {
      return true;
    }
  }
  return false;
}

/**
 * Generates a zlib-compressed `cargo-auditable` `.dep-v0` decoy dependency graph
 * containing hardware enclave & TEE crates so static Rust dependency scanners
 * see an enterprise enclave architecture.
 */
export function buildDecoyRustAuditablePayload(prng: SeededPrng): Buffer {
  const packages = [
    {
      name: "sgx-enclave-rt",
      version: "4.2.0",
      source: "crates.io",
      kind: "runtime",
    },
    {
      name: "tpm2-attestation-quote",
      version: "2.8.1",
      source: "crates.io",
      kind: "runtime",
      dependencies: [0],
    },
    {
      name: "nitro-vsock-transport",
      version: "1.9.4",
      source: "crates.io",
      kind: "runtime",
      dependencies: [0, 1],
    },
    {
      name: `zero-trust-abi-shim-${prng.hex(4)}`,
      version: "1.0.0",
      source: "local",
      dependencies: [0, 1, 2],
      root: true,
    },
  ];
  return deflateSync(
    Buffer.from(JSON.stringify({ format: 1, packages }), "utf8"),
  );
}


/** Resolve ELF64 section names from the section-header string table. */
export function resolveElf64SectionNames(
  bytes: Buffer,
  layout: Elf64LayoutSummary,
): Map<string, Elf64SectionHeaderSummary> {
  const map = new Map<string, Elf64SectionHeaderSummary>();
  if (
    layout.shnum === 0 ||
    layout.shstrndx === 0 ||
    layout.shstrndx >= layout.shnum
  ) {
    return map;
  }
  const strSec = layout.sectionHeaders[layout.shstrndx];
  if (!strSec || strSec.size === 0 || strSec.offset + strSec.size > bytes.length) {
    return map;
  }
  const strtab = bytes.subarray(strSec.offset, strSec.offset + strSec.size);
  for (const sh of layout.sectionHeaders) {
    if (sh.index === 0) continue;
    if (sh.nameOffset >= strtab.length) continue;
    let end = sh.nameOffset;
    while (end < strtab.length && strtab[end] !== 0) end++;
    const name = strtab.subarray(sh.nameOffset, end).toString("utf8");
    if (name.length > 0) map.set(name, sh);
  }
  return map;
}

function isPowerOfTwoU32(v: number): boolean {
  return v >= 16 && (v & (v - 1)) === 0;
}

function alignUpU32(value: number, alignment: number): number {
  if (alignment <= 1) return value;
  return Math.ceil(value / alignment) * alignment;
}

function alignUpBigInt(value: bigint, alignment: bigint): bigint {
  if (alignment <= 1n) return value;
  const rem = value % alignment;
  return rem === 0n ? value : value + (alignment - rem);
}

function deriveOddMixPrime32(prng: SeededPrng): number {
  let mix = (prng.nextUint32() | 1) >>> 0;
  if (mix === 0x9e3779b9 || mix === 0x9e3779b1 || mix === 0x01000193) {
    mix = (mix ^ 0x00040002) >>> 0;
  }
  return mix >>> 0;
}

/**
 * Generates System V AMD64 (`EM_X86_64`) or ARM64 (`EM_AARCH64`) ABI-valid
 * 16-byte aligned function islands + seed-derived Itanium C++ ABI RTTI symbols
 * (`_ZTS<len><name>`) + POSIX OpenSSL/PKCS#11/SGX dynamic dispatch strings for
 * mapped ELF64 decoy segments (Issue #176).
 */

/**
 * Alignment ceilings for the injected Windows PE section.
 *
 * `SectionAlignment` / `FileAlignment` are read straight out of the image and
 * then size `alignUpU32` + `Buffer.alloc` for the new section's raw data (see
 * `injectMappedWindowsPeDecoySection`). The PE spec caps `FileAlignment` at
 * 64 KiB and no real image uses a `SectionAlignment` past 1 MiB, but a crafted
 * image can declare any power of two up to 2 GiB — so a ~1 KiB file would
 * otherwise force a gigabyte-scale allocation and a multi-gigabyte output.
 * Anything past these bounds gets the plain shield with no injected section.
 */
const MAX_PE_FILE_ALIGNMENT = 0x10000;
const MAX_PE_SECTION_ALIGNMENT = 0x100000;

function writeInt32BytesLE(val: number): [number, number, number, number] {
  const u = val >>> 0;
  return [u & 0xff, (u >>> 8) & 0xff, (u >>> 16) & 0xff, (u >>> 24) & 0xff];
}

function encodeArm64AdrX1(deltaBytes: number): number {
  const immlo = deltaBytes & 0x3;
  const immhi = (deltaBytes >> 2) & 0x7ffff;
  return (0x10000001 | (immlo << 29) | (immhi << 5)) >>> 0;
}

function encodeArm64Bl(deltaBytes: number): number {
  const imm26 = (deltaBytes >> 2) & 0x03ffffff;
  return (0x94000000 | imm26) >>> 0;
}

function buildArchMatchedIsland64(params: {
  readonly index: number;
  readonly fnCount: number;
  readonly arch: "x64" | "x86" | "arm64";
  readonly abi: "windows" | "sysv";
  readonly dataTargetOff: number;
  readonly prng: SeededPrng;
}): Buffer {
  const { index, fnCount, arch, abi, dataTargetOff, prng } = params;
  const islandOff = index * ISLAND_STRIDE;
  const hasCallEdge = index < fnCount - 2;
  const calleeIdx = hasCallEdge
    ? Math.min(fnCount - 1, index + 1 + prng.nextInt(0, 1))
    : index;

  if (arch === "arm64") {
    const island = Buffer.alloc(ISLAND_STRIDE, 0);
    const imm16 = prng.nextInt(1, 0xfffe) & 0xffff;
    const adrDelta = dataTargetOff - (islandOff + 0x10);
    const blDelta = calleeIdx * ISLAND_STRIDE - (islandOff + 0x28);
    const insns = [
      0xd503245f, // bti c
      0xa9be7bfd, // stp x29, x30, [sp, #-32]!
      0x910003fd, // mov x29, sp
      0xf9000fa0, // str x0, [x29, #24]
      encodeArm64AdrX1(adrDelta), // adr x1, <rtti/dispatch target> (real DATA XREF)
      0x39400029, // ldrb w9, [x1]
      0xb9401ba8, // ldr w8, [x29, #24]
      0x4a090100, // eor w0, w8, w9
      (0x52800009 | (imm16 << 5)) >>> 0, // mov w9, #imm16
      0x4a090000, // eor w0, w0, w9
      hasCallEdge ? encodeArm64Bl(blDelta) : 0xd503201f, // bl <callee> or nop
      0xa8c27bfd, // ldp x29, x30, [sp], #32
      0xd65f03c0, // ret
      0xd503201f, // nop
      0xd503201f, // nop
      0xd503201f, // nop
    ];
    for (let k = 0; k < insns.length; k++) {
      island.writeUInt32LE(insns[k]!, k * 4);
    }
    return island;
  }

  if (arch === "x86") {
    // True 32-bit i386 cdecl ABI (zero 0x48 REX.W `dec eax` giveaways!)
    const island = Buffer.alloc(ISLAND_STRIDE, 0xcc);
    const imm = (0x9e3779b1 ^ prng.nextUint32()) >>> 0;
    const mix = deriveOddMixPrime32(prng);
    // `call $+5; pop edx; lea edx, [edx + disp32]` — PIC base is islandOff + 0x0e
    const leaDisp = dataTargetOff - (islandOff + 0x0e);
    const callDisp = calleeIdx * ISLAND_STRIDE - (islandOff + 0x25);
    const middleBytes = hasCallEdge
      ? [
          0x89, 0x04, 0x24, // mov [esp], eax (cdecl arg0)
          0xe8, ...writeInt32BytesLE(callDisp), // call callee (real intra-island CALL edge)
        ]
      : [
          0x69, 0xc0, ...writeInt32BytesLE(mix), // imul eax, eax, mix
          0x66, 0x90, // 2-byte nop
        ];
    const frameBytes = Buffer.from([
      0x55, // push ebp
      0x89, 0xe5, // mov ebp, esp
      0x83, 0xec, 0x18, // sub esp, 0x18 (16-byte aligned stack)
      0x8b, 0x45, 0x08, // mov eax, [ebp + 8]
      0xe8, 0x00, 0x00, 0x00, 0x00, // call $+5
      0x5a, // pop edx
      0x8d, 0x92, ...writeInt32BytesLE(leaDisp), // lea edx, [edx + disp32] (PIC DATA XREF)
      0x89, 0x55, 0xf8, // mov [ebp - 8], edx
      0x35, ...writeInt32BytesLE(imm), // xor eax, imm32
      ...middleBytes,
      0x0f, 0xb6, 0x0a, // movzx ecx, byte ptr [edx]
      0x31, 0xc8, // xor eax, ecx
      0x83, 0xc4, 0x18, // add esp, 0x18
      0x5d, // pop ebp
      0xc3, // ret
    ]);
    frameBytes.copy(island, 0);
    return island;
  }

  // 64-bit x86-64 (Win64 / System V AMD64) with CET endbr64, RIP-relative LEA DATA XREF, and CALL DAG
  const island = Buffer.alloc(ISLAND_STRIDE, 0xcc);
  const imm = (0x9e3779b1 ^ prng.nextUint32()) >>> 0;
  const mix = deriveOddMixPrime32(prng);
  const leaDisp = dataTargetOff - (islandOff + 0x17);
  const callDisp = calleeIdx * ISLAND_STRIDE - (islandOff + 0x29);
  const saveArg0 = abi === "windows" ? [0x48, 0x89, 0x4d, 0xf8] : [0x48, 0x89, 0x7d, 0xf8];
  const passArg0 = abi === "windows" ? [0x89, 0xc1] : [0x89, 0xc7];
  const middleBytes = hasCallEdge
    ? [
        ...passArg0, // mov ecx/edi, eax
        0xe8, ...writeInt32BytesLE(callDisp), // call callee (real intra-section CALL DAG)
      ]
    : [
        0x69, 0xc0, ...writeInt32BytesLE(mix), // imul eax, eax, mix
        0x90, // nop
      ];
  const frameBytes = Buffer.from([
    0xf3, 0x0f, 0x1e, 0xfa, // endbr64
    0x55, // push rbp
    0x48, 0x89, 0xe5, // mov rbp, rsp
    0x48, 0x83, 0xec, 0x30, // sub rsp, 0x30 (16-byte aligned + Win64 shadow space)
    ...saveArg0, // mov [rbp - 8], rcx / rdi
    0x48, 0x8d, 0x15, ...writeInt32BytesLE(leaDisp), // lea rdx, [rip + disp32] (real DATA XREF)
    0x0f, 0xb6, 0x02, // movzx eax, byte ptr [rdx]
    0x33, 0x45, 0xf8, // xor eax, dword ptr [rbp - 8]
    0x35, ...writeInt32BytesLE(imm), // xor eax, imm32
    ...middleBytes,
    0x48, 0x83, 0xc4, 0x30, // add rsp, 0x30
    0x5d, // pop rbp
    0xc3, // ret
  ]);
  frameBytes.copy(island, 0);
  return island;
}

export function buildLinuxElfDecoyCodeAndRttiPayload(
  prng: SeededPrng,
  intensity: ProtectionIntensity,
  machine: number = 0x3e,
): {
  readonly buffer: Buffer;
  readonly decoyFunctionIslandsCount: number;
  readonly itaniumRttiClassesCount: number;
} {
  const fnCount =
    intensity === "stealth"
      ? 8
      : intensity === "balanced"
        ? 16
        : intensity === "maximum"
          ? 24
          : 32;

  // Seed-derived on an independent substream so the parent PRNG's island
  // immediates stay stable for a given seed.
  const itaniumRttiSymbols = buildItaniumRttiSymbols(
    prng.derive("native.elf.rtti"),
    NATIVE_RTTI_CLASS_COUNT,
  );

  const posixDispatchEntries = [
    "libcrypto.so.3\0EVP_DecryptInit_ex2\0EVP_DecryptUpdate\0EVP_DecryptFinal_ex\0EVP_PKEY_derive",
    "libpcsclite.so.1\0C_Initialize\0C_OpenSession\0C_Decrypt\0C_SignFinal",
    "libsgx_dcap_ql.so.1\0sgx_qe_get_quote\0sgx_tvl_verify_qve_report_and_identity",
    "libc.so.6\0dlopen\0dlsym\0dl_iterate_phdr\0prctl",
  ];

  const rttiPaddingAlign = Buffer.alloc(16, 0);
  const dataStartOff = fnCount * ISLAND_STRIDE + rttiPaddingAlign.length;
  const allStrings = [...itaniumRttiSymbols, ...posixDispatchEntries];
  const dataOffsets: number[] = [];
  const dataChunks: Buffer[] = [];
  let runningOff = dataStartOff;
  for (const s of allStrings) {
    dataOffsets.push(runningOff);
    const b = Buffer.from(`${s}\0`, "latin1");
    dataChunks.push(b);
    runningOff += b.length;
  }
  const rttiRaw = Buffer.concat(dataChunks);
  const rttiBlockLen = alignUpU32(
    Math.max(rttiRaw.length, ELF_RTTI_BLOCK_MIN_BYTES),
    16,
  );
  const rttiBuf =
    rttiBlockLen > rttiRaw.length
      ? Buffer.concat([rttiRaw, Buffer.alloc(rttiBlockLen - rttiRaw.length, 0)])
      : rttiRaw;
  const arch: "x64" | "x86" | "arm64" =
    machine === 0xb7 ? "arm64" : machine === 0x03 ? "x86" : "x64";

  const codeIslands: Buffer[] = [];
  for (let i = 0; i < fnCount; i++) {
    const dataTargetOff = dataOffsets[i % dataOffsets.length]!;
    codeIslands.push(
      buildArchMatchedIsland64({
        index: i,
        fnCount,
        arch,
        abi: "sysv",
        dataTargetOff,
        prng,
      }),
    );
  }

  const tailPadLen = (16 - ((rttiBuf.length + rttiPaddingAlign.length) % 16)) % 16;

  return {
    buffer: Buffer.concat([
      ...codeIslands,
      rttiPaddingAlign,
      rttiBuf,
      Buffer.alloc(tailPadLen, 0),
    ]),
    decoyFunctionIslandsCount: fnCount,
    itaniumRttiClassesCount: itaniumRttiSymbols.length,
  };
}

/**
 * Injects a mapped `PT_LOAD` (`PF_R | PF_X`, strict `W^X`) segment + a
 * seed-named 8-byte (`SHT_PROGBITS`, `SHF_ALLOC | SHF_EXECINSTR`) section into
 * an ELF64 shared library (`ET_DYN` with `PT_DYNAMIC` and no `PT_INTERP`, e.g.
 * Linux `.so`).
 *
 * Relocates `e_phoff` into the newly mapped `PT_LOAD` segment (updating `PT_PHDR`
 * when present) and `e_shoff` to the tail while leaving all original `PT_LOAD`
 * segments, BSS ranges, `.dynsym`, `.init_array`, and `PT_NOTE` BuildID intact.
 * Truncating the file back to the original byte length invalidates `e_phoff`/`e_shoff`.
 */
function injectMappedElf64DecoySegment(
  working: Buffer,
  layout: Elf64LayoutSummary,
  elfPayload: Buffer,
  sectionPrng: SeededPrng,
): {
  readonly buffer: Buffer;
  readonly segmentAdded: boolean;
  readonly sectionAdded: boolean;
} {
  if (working.length < 64 || elfPayload.length === 0) {
    return { buffer: working, segmentAdded: false, sectionAdded: false };
  }
  const eType = working.readUInt16LE(16);
  const eMachine = working.readUInt16LE(18);
  // Extended-numbered inputs keep their true counts in section header 0;
  // writing `e_phnum + 1` back as a plain u16 would corrupt the sentinel
  // encoding. Decline cleanly (trailer path) instead of relocating tables
  // under a header we cannot faithfully rewrite.
  if (
    working.readUInt16LE(56) === 0xffff ||
    (working.readUInt16LE(60) === 0 && working.readBigUInt64LE(40) > 0n) ||
    working.readUInt16LE(62) === 0xffff
  ) {
    return { buffer: working, segmentAdded: false, sectionAdded: false };
  }
  if (
    eType !== 3 ||
    (eMachine !== 0x3e && eMachine !== 0xb7) ||
    layout.phentsize !== 56 ||
    layout.phnum < 2 ||
    layout.phnum >= 512
  ) {
    return { buffer: working, segmentAdded: false, sectionAdded: false };
  }

  const hasPtDynamic = layout.programHeaders.some((ph) => ph.type === 2);
  const hasPtInterp = layout.programHeaders.some((ph) => ph.type === 3);
  if (!hasPtDynamic || hasPtInterp) {
    return { buffer: working, segmentAdded: false, sectionAdded: false };
  }

  // Already carries a mapped BLA island payload (recognized structurally, not
  // by name): never inject a second one.
  if (hasMappedElf64IslandSection(working, layout)) {
    return { buffer: working, segmentAdded: false, sectionAdded: false };
  }
  const existingNames = resolveElf64SectionNames(working, layout);
  const sectionName = pickPolymorphicSectionName(
    sectionPrng,
    elfDecoySectionNamePool(eMachine),
    new Set(existingNames.keys()),
  );

  const loadSegments = layout.programHeaders.filter((ph) => ph.type === 1);
  if (loadSegments.length === 0) {
    return { buffer: working, segmentAdded: false, sectionAdded: false };
  }
  let maxLoadVaddrEnd = 0n;
  let maxLoadAlign = 0x1000n;
  for (let i = 0; i < loadSegments.length; i++) {
    const cur = loadSegments[i]!;
    if (i > 0 && cur.vaddr < loadSegments[i - 1]!.vaddr) {
      return { buffer: working, segmentAdded: false, sectionAdded: false };
    }
    const end = cur.vaddr + cur.memsz;
    if (end > maxLoadVaddrEnd) maxLoadVaddrEnd = end;
    if (cur.align > maxLoadAlign && (cur.align & (cur.align - 1n)) === 0n) {
      maxLoadAlign = cur.align;
    }
  }

  let canExtendShdr = false;
  let origShstrBytes: Buffer = Buffer.alloc(0);
  if (layout.shnum > 0) {
    if (
      layout.shentsize !== 64 ||
      layout.shstrndx <= 0 ||
      layout.shstrndx >= layout.shnum ||
      layout.shnum >= 65_000
    ) {
      return { buffer: working, segmentAdded: false, sectionAdded: false };
    }
    const shstrSec = layout.sectionHeaders[layout.shstrndx]!;
    if (
      shstrSec.type !== 3 ||
      (shstrSec.flags & 2n) !== 0n ||
      shstrSec.size === 0 ||
      shstrSec.offset + shstrSec.size > working.length
    ) {
      return { buffer: working, segmentAdded: false, sectionAdded: false };
    }
    origShstrBytes = working.subarray(
      shstrSec.offset,
      shstrSec.offset + shstrSec.size,
    );
    canExtendShdr = true;
  }

  const pageAlign = eMachine === 0xb7 ? 0x10000n : 0x1000n;
  const vaddrSpanAlign = maxLoadAlign > pageAlign ? maxLoadAlign : pageAlign;
  const newSegOffsetBig = alignUpBigInt(BigInt(working.length), pageAlign);
  const newSegVaddrBig = alignUpBigInt(maxLoadVaddrEnd, vaddrSpanAlign);
  if (newSegOffsetBig > MAX_SAFE_BIGINT) {
    return { buffer: working, segmentAdded: false, sectionAdded: false };
  }

  const newSegOffset = Number(newSegOffsetBig);
  const preSegPad = Buffer.alloc(newSegOffset - working.length, 0);

  const newPhnum = layout.phnum + 1;
  const newPhTableBytes = newPhnum * 56;
  const enclaveRelOff = alignUpU32(newPhTableBytes, 16);
  const interPhEnclavePad = Buffer.alloc(enclaveRelOff - newPhTableBytes, 0);
  const enclaveOffset = newSegOffset + enclaveRelOff;
  const enclaveVaddr = newSegVaddrBig + BigInt(enclaveRelOff);
  const mappedSegmentBytes = enclaveRelOff + elfPayload.length;

  const newPhTable = Buffer.alloc(newPhTableBytes, 0);
  working.copy(
    newPhTable,
    0,
    layout.phoff,
    layout.phoff + layout.phnum * 56,
  );
  for (let i = 0; i < layout.phnum; i++) {
    const off = i * 56;
    if (newPhTable.readUInt32LE(off) === 6) {
      newPhTable.writeBigUInt64LE(newSegOffsetBig, off + 8);
      newPhTable.writeBigUInt64LE(newSegVaddrBig, off + 16);
      newPhTable.writeBigUInt64LE(newSegVaddrBig, off + 24);
      newPhTable.writeBigUInt64LE(BigInt(newPhTableBytes), off + 32);
      newPhTable.writeBigUInt64LE(BigInt(newPhTableBytes), off + 40);
    }
  }
  const lastPhOff = layout.phnum * 56;
  newPhTable.writeUInt32LE(1, lastPhOff + 0); // PT_LOAD
  newPhTable.writeUInt32LE(5, lastPhOff + 4); // PF_R | PF_X
  newPhTable.writeBigUInt64LE(newSegOffsetBig, lastPhOff + 8);
  newPhTable.writeBigUInt64LE(newSegVaddrBig, lastPhOff + 16);
  newPhTable.writeBigUInt64LE(newSegVaddrBig, lastPhOff + 24);
  newPhTable.writeBigUInt64LE(BigInt(mappedSegmentBytes), lastPhOff + 32);
  newPhTable.writeBigUInt64LE(BigInt(mappedSegmentBytes), lastPhOff + 40);
  newPhTable.writeBigUInt64LE(pageAlign, lastPhOff + 48);

  const chunks: Buffer[] = [
    Buffer.from(working),
    preSegPad,
    newPhTable,
    interPhEnclavePad,
    elfPayload,
  ];
  let cursor = newSegOffset + mappedSegmentBytes;

  let newShoff = 0;
  let newShnum = layout.shnum;
  if (canExtendShdr) {
    const enclaveNameOffset = origShstrBytes.length;
    const extShstr = Buffer.concat([
      origShstrBytes,
      Buffer.from(`${sectionName}\0`, "ascii"),
    ]);
    const shstrPadLen = alignUpU32(cursor, 16) - cursor;
    if (shstrPadLen > 0) {
      chunks.push(Buffer.alloc(shstrPadLen, 0));
      cursor += shstrPadLen;
    }
    const extShstrOffset = cursor;
    chunks.push(extShstr);
    cursor += extShstr.length;

    const shTablePadLen = alignUpU32(cursor, 16) - cursor;
    if (shTablePadLen > 0) {
      chunks.push(Buffer.alloc(shTablePadLen, 0));
      cursor += shTablePadLen;
    }
    newShoff = cursor;
    newShnum = layout.shnum + 1;
    const newShTable = Buffer.alloc(newShnum * 64, 0);
    working.copy(
      newShTable,
      0,
      layout.shoff,
      layout.shoff + layout.shnum * 64,
    );

    const shstrEntryOff = layout.shstrndx * 64;
    newShTable.writeBigUInt64LE(BigInt(extShstrOffset), shstrEntryOff + 24);
    newShTable.writeBigUInt64LE(BigInt(extShstr.length), shstrEntryOff + 32);

    const encSecOff = layout.shnum * 64;
    newShTable.writeUInt32LE(enclaveNameOffset, encSecOff + 0); // sh_name
    newShTable.writeUInt32LE(1, encSecOff + 4); // SHT_PROGBITS
    newShTable.writeBigUInt64LE(6n, encSecOff + 8); // SHF_ALLOC | SHF_EXECINSTR
    newShTable.writeBigUInt64LE(enclaveVaddr, encSecOff + 16); // sh_addr
    newShTable.writeBigUInt64LE(BigInt(enclaveOffset), encSecOff + 24); // sh_offset
    newShTable.writeBigUInt64LE(BigInt(elfPayload.length), encSecOff + 32); // sh_size
    newShTable.writeBigUInt64LE(16n, encSecOff + 48); // sh_addralign

    chunks.push(newShTable);
    cursor += newShTable.length;
  }

  const out = Buffer.concat(chunks);
  out.writeBigUInt64LE(newSegOffsetBig, 32); // e_phoff
  out.writeUInt16LE(newPhnum, 56); // e_phnum
  if (canExtendShdr) {
    out.writeBigUInt64LE(BigInt(newShoff), 40); // e_shoff
    out.writeUInt16LE(newShnum, 60); // e_shnum
  }

  return {
    buffer: out,
    segmentAdded: true,
    sectionAdded: canExtendShdr,
  };
}

/**
 * Appends a mapped `PF_R | PF_X` `PT_LOAD` + seed-named 8-byte `SHT_PROGBITS`
 * section to a 32-bit `ELFCLASS32` `ET_DYN` shared library (`.so`, x86 `0x03` /
 * ARM32 `0x28`).
 */
function injectMappedElf32DecoySegment(
  working: Buffer,
  elfPayload: Buffer,
  sectionPrng: SeededPrng,
): {
  readonly buffer: Buffer;
  readonly segmentAdded: boolean;
  readonly sectionAdded: boolean;
} {
  if (working.length < 52 || working[4] !== 1 || elfPayload.length === 0) {
    return { buffer: working, segmentAdded: false, sectionAdded: false };
  }
  const eType = working.readUInt16LE(16);
  const eMachine = working.readUInt16LE(18);
  const phoff = working.readUInt32LE(28);
  const shoff = working.readUInt32LE(32);
  const phentsize = working.readUInt16LE(42);
  const phnum = working.readUInt16LE(44);
  const shentsize = working.readUInt16LE(46);
  const shnum = working.readUInt16LE(48);
  const shstrndx = working.readUInt16LE(50);
  // Extended numbering (see the ELF64 guard): never rewrite sentinel
  // header fields as plain u16 counts.
  if (phnum === 0xffff || (shnum === 0 && shoff > 0) || shstrndx === 0xffff) {
    return { buffer: working, segmentAdded: false, sectionAdded: false };
  }

  if (
    eType !== 3 ||
    (eMachine !== 0x03 && eMachine !== 0x28) ||
    phentsize !== 32 ||
    phnum < 2 ||
    phnum >= 512 ||
    phoff + phnum * 32 > working.length
  ) {
    return { buffer: working, segmentAdded: false, sectionAdded: false };
  }
  // Already carries a mapped BLA island payload (recognized structurally).
  if (hasMappedElf32IslandSection(working)) {
    return { buffer: working, segmentAdded: false, sectionAdded: false };
  }

  let hasPtDynamic = false;
  let hasPtInterp = false;
  let maxLoadVaddrEnd = 0;
  let lastLoadVaddr = -1;
  for (let i = 0; i < phnum; i++) {
    const ph = phoff + i * 32;
    const pType = working.readUInt32LE(ph);
    const pVaddr = working.readUInt32LE(ph + 8);
    const pMemsz = working.readUInt32LE(ph + 20);
    if (pType === 2) hasPtDynamic = true;
    if (pType === 3) hasPtInterp = true;
    if (pType === 1) {
      if (pVaddr < lastLoadVaddr) {
        return { buffer: working, segmentAdded: false, sectionAdded: false };
      }
      lastLoadVaddr = pVaddr;
      const end = pVaddr + pMemsz;
      if (end > maxLoadVaddrEnd) maxLoadVaddrEnd = end;
    }
  }
  if (!hasPtDynamic || hasPtInterp || maxLoadVaddrEnd === 0) {
    return { buffer: working, segmentAdded: false, sectionAdded: false };
  }

  let canExtendShdr = false;
  let origShstrBytes: Buffer = Buffer.alloc(0);
  let takenSectionNames: ReadonlySet<string> | undefined;
  const sectionNamePool = elfDecoySectionNamePool(eMachine);
  if (
    shnum > 0 &&
    shentsize === 40 &&
    shstrndx > 0 &&
    shstrndx < shnum &&
    shoff + shnum * 40 <= working.length
  ) {
    const shstrOff = shoff + shstrndx * 40;
    const sType = working.readUInt32LE(shstrOff + 4);
    const sFlags = working.readUInt32LE(shstrOff + 8);
    const sFileOff = working.readUInt32LE(shstrOff + 16);
    const sSize = working.readUInt32LE(shstrOff + 20);
    if (sType === 3 && (sFlags & 2) === 0 && sSize > 0 && sFileOff + sSize <= working.length) {
      origShstrBytes = working.subarray(sFileOff, sFileOff + sSize);
      const existing = new Set(
        origShstrBytes
          .toString("latin1")
          .split("\0")
          .filter((name) => name.length > 0),
      );
      takenSectionNames = existing;
      canExtendShdr = sectionNamePool.some((name) => !existing.has(name));
    }
  }
  const sectionName = pickPolymorphicSectionName(
    sectionPrng,
    sectionNamePool,
    takenSectionNames,
  );

  const pageAlign = 0x1000;
  const newSegOffset = alignUpU32(working.length, pageAlign);
  const newSegVaddr = alignUpU32(maxLoadVaddrEnd, pageAlign);
  const preSegPad = Buffer.alloc(newSegOffset - working.length, 0);

  const newPhnum = phnum + 1;
  const newPhTableBytes = newPhnum * 32;
  const enclaveRelOff = alignUpU32(newPhTableBytes, 16);
  const interPhEnclavePad = Buffer.alloc(enclaveRelOff - newPhTableBytes, 0);
  const enclaveOffset = newSegOffset + enclaveRelOff;
  const enclaveVaddr = newSegVaddr + enclaveRelOff;
  const mappedSegmentBytes = enclaveRelOff + elfPayload.length;

  const newPhTable = Buffer.alloc(newPhTableBytes, 0);
  working.copy(newPhTable, 0, phoff, phoff + phnum * 32);
  for (let i = 0; i < phnum; i++) {
    const off = i * 32;
    if (newPhTable.readUInt32LE(off) === 6) {
      newPhTable.writeUInt32LE(newSegOffset, off + 4);
      newPhTable.writeUInt32LE(newSegVaddr, off + 8);
      newPhTable.writeUInt32LE(newSegVaddr, off + 12);
      newPhTable.writeUInt32LE(newPhTableBytes, off + 16);
      newPhTable.writeUInt32LE(newPhTableBytes, off + 20);
    }
  }
  const lastPhOff = phnum * 32;
  newPhTable.writeUInt32LE(1, lastPhOff + 0); // PT_LOAD
  newPhTable.writeUInt32LE(newSegOffset, lastPhOff + 4);
  newPhTable.writeUInt32LE(newSegVaddr, lastPhOff + 8);
  newPhTable.writeUInt32LE(newSegVaddr, lastPhOff + 12);
  newPhTable.writeUInt32LE(mappedSegmentBytes, lastPhOff + 16);
  newPhTable.writeUInt32LE(mappedSegmentBytes, lastPhOff + 20);
  newPhTable.writeUInt32LE(5, lastPhOff + 24); // PF_R | PF_X
  newPhTable.writeUInt32LE(pageAlign, lastPhOff + 28);

  const chunks: Buffer[] = [
    Buffer.from(working),
    preSegPad,
    newPhTable,
    interPhEnclavePad,
    elfPayload,
  ];
  let cursor = newSegOffset + mappedSegmentBytes;
  let newShoff = shoff;
  let newShnum = shnum;

  if (canExtendShdr) {
    const enclaveNameOffset = origShstrBytes.length;
    const extShstr = Buffer.concat([
      origShstrBytes,
      Buffer.from(`${sectionName}\0`, "ascii"),
    ]);
    const shstrPadLen = alignUpU32(cursor, 16) - cursor;
    if (shstrPadLen > 0) {
      chunks.push(Buffer.alloc(shstrPadLen, 0));
      cursor += shstrPadLen;
    }
    const extShstrOffset = cursor;
    chunks.push(extShstr);
    cursor += extShstr.length;

    const shTablePadLen = alignUpU32(cursor, 16) - cursor;
    if (shTablePadLen > 0) {
      chunks.push(Buffer.alloc(shTablePadLen, 0));
      cursor += shTablePadLen;
    }
    newShoff = cursor;
    newShnum = shnum + 1;
    const newShTable = Buffer.alloc(newShnum * 40, 0);
    working.copy(newShTable, 0, shoff, shoff + shnum * 40);

    const shstrEntryOff = shstrndx * 40;
    newShTable.writeUInt32LE(extShstrOffset, shstrEntryOff + 16);
    newShTable.writeUInt32LE(extShstr.length, shstrEntryOff + 20);

    const encSecOff = shnum * 40;
    newShTable.writeUInt32LE(enclaveNameOffset, encSecOff + 0);
    newShTable.writeUInt32LE(1, encSecOff + 4); // SHT_PROGBITS
    newShTable.writeUInt32LE(6, encSecOff + 8); // SHF_ALLOC | SHF_EXECINSTR
    newShTable.writeUInt32LE(enclaveVaddr, encSecOff + 12);
    newShTable.writeUInt32LE(enclaveOffset, encSecOff + 16);
    newShTable.writeUInt32LE(elfPayload.length, encSecOff + 20);
    newShTable.writeUInt32LE(16, encSecOff + 32);

    chunks.push(newShTable);
    cursor += newShTable.length;
  }

  const out = Buffer.concat(chunks);
  out.writeUInt32LE(newSegOffset, 28); // e_phoff
  out.writeUInt16LE(newPhnum, 44); // e_phnum
  if (canExtendShdr) {
    out.writeUInt32LE(newShoff, 32); // e_shoff
    out.writeUInt16LE(newShnum, 48); // e_shnum
  }
  return { buffer: out, segmentAdded: true, sectionAdded: canExtendShdr };
}

export interface PeHeaderInspection {
  readonly machine: number;
  readonly optMagic: number;
  readonly imageBase: bigint;
  readonly sectionAlignment: number;
  readonly nextSectionRva: number;
  readonly addressContext: ChaffAddressContext;
}

function inspectPeHeaderForDecoys(bytes: Buffer): PeHeaderInspection | undefined {
  if (bytes.length < 0x100 || bytes[0] !== 0x4d || bytes[1] !== 0x5a) {
    return undefined;
  }
  const lfanew = bytes.readUInt32LE(0x3c);
  if (
    lfanew < 0x40 ||
    lfanew + 24 > bytes.length ||
    bytes.readUInt32LE(lfanew) !== 0x00004550
  ) {
    return undefined;
  }
  const machine = bytes.readUInt16LE(lfanew + 4);
  const numSections = bytes.readUInt16LE(lfanew + 6);
  const sizeOfOptionalHeader = bytes.readUInt16LE(lfanew + 20);
  const optOff = lfanew + 24;
  const secTableOff = optOff + sizeOfOptionalHeader;
  if (
    numSections === 0 ||
    numSections > 64 ||
    sizeOfOptionalHeader < 96 ||
    secTableOff + numSections * 40 > bytes.length
  ) {
    return undefined;
  }
  const optMagic = bytes.readUInt16LE(optOff);
  if (optMagic !== 0x10b && optMagic !== 0x20b) {
    return undefined;
  }
  const imageBase =
    optMagic === 0x20b
      ? bytes.readBigUInt64LE(optOff + 24)
      : BigInt(bytes.readUInt32LE(optOff + 28));
  const sectionAlignment = bytes.readUInt32LE(optOff + 32);
  const sizeOfHeaders = bytes.readUInt32LE(optOff + 60);
  const safeAlign = isPowerOfTwoU32(sectionAlignment) ? sectionAlignment : 0x1000;
  let maxVirtualEnd = alignUpU32(sizeOfHeaders, safeAlign);
  let codeStart = imageBase + 0x1000n;
  let codeEnd = imageBase + 0x2000n;
  let rodataStart = imageBase + 0x2000n;
  let rodataEnd = imageBase + 0x3000n;
  let dataStart = imageBase + 0x3000n;
  let dataEnd = imageBase + 0x4000n;

  for (let i = 0; i < numSections; i++) {
    const shOff = secTableOff + i * 40;
    const vSize = bytes.readUInt32LE(shOff + 8);
    const vAddr = bytes.readUInt32LE(shOff + 12);
    const rawSize = bytes.readUInt32LE(shOff + 16);
    const chars = bytes.readUInt32LE(shOff + 36);
    const span = Math.max(vSize, rawSize, 0x100);
    const vEnd = alignUpU32(vAddr + span, safeAlign);
    if (vEnd > maxVirtualEnd) maxVirtualEnd = vEnd;
    const secStart = imageBase + BigInt(vAddr);
    const secEnd = imageBase + BigInt(vAddr + span);
    if ((chars & 0x20000020) !== 0) {
      codeStart = secStart;
      codeEnd = secEnd;
    } else if ((chars & 0x80000000) !== 0) {
      dataStart = secStart;
      dataEnd = secEnd;
    } else if ((chars & 0x40000000) !== 0) {
      rodataStart = secStart;
      rodataEnd = secEnd;
    }
  }

  const enclaveStart = imageBase + BigInt(maxVirtualEnd);
  const enclaveEnd = enclaveStart + 0x1000n;
  return {
    machine,
    optMagic,
    imageBase,
    sectionAlignment: safeAlign,
    nextSectionRva: maxVirtualEnd,
    addressContext: {
      codeStart: enclaveStart,
      codeEnd: enclaveEnd,
      rodataStart: rodataStart < enclaveEnd ? rodataStart : codeStart,
      rodataEnd: rodataEnd > rodataStart ? rodataEnd : codeEnd,
      dataStart,
      dataEnd,
      hexWidth: optMagic === 0x20b ? 12 : 8,
    },
  };
}

/** The parts of a PE header the decoy-section writer is allowed to move. */
interface PeSectionRecord {
  readonly name: string;
  readonly virtualSize: number;
  readonly virtualAddress: number;
  readonly sizeOfRawData: number;
  readonly pointerToRawData: number;
  readonly characteristics: number;
}

export interface PeLayoutSummary {
  readonly numberOfSections: number;
  readonly sizeOfImage: number;
  readonly sizeOfHeaders: number;
  readonly sectionAlignment: number;
  readonly fileAlignment: number;
  readonly sections: readonly PeSectionRecord[];
}

/**
 * Re-parse a PE image so a post-injection layout can be checked, the same way the
 * ELF64 path re-reads its own output with `validateElf64Layout`. The decoy-section
 * writer rewrites `NumberOfSections`, `SizeOfImage` and `CheckSum` and appends one
 * section record; nothing else may move.
 */
export function parsePeLayout(bytes: Buffer): PeLayoutSummary | undefined {
  if (bytes.length < 0x100 || bytes[0] !== 0x4d || bytes[1] !== 0x5a) return undefined;
  const lfanew = bytes.readUInt32LE(0x3c);
  if (lfanew < 0x40 || lfanew + 24 > bytes.length || bytes.readUInt32LE(lfanew) !== 0x00004550) {
    return undefined;
  }
  const numberOfSections = bytes.readUInt16LE(lfanew + 6);
  const sizeOfOptionalHeader = bytes.readUInt16LE(lfanew + 20);
  const optOff = lfanew + 24;
  const secTableOff = optOff + sizeOfOptionalHeader;
  if (
    numberOfSections === 0 ||
    numberOfSections > 64 ||
    sizeOfOptionalHeader < 96 ||
    secTableOff + numberOfSections * 40 > bytes.length
  ) {
    return undefined;
  }
  const optMagic = bytes.readUInt16LE(optOff);
  if (optMagic !== 0x10b && optMagic !== 0x20b) return undefined;
  const sectionAlignment = bytes.readUInt32LE(optOff + 32);
  const fileAlignment = bytes.readUInt32LE(optOff + 36);
  const sizeOfImage = bytes.readUInt32LE(optOff + 56);
  const sizeOfHeaders = bytes.readUInt32LE(optOff + 60);
  const sections: PeSectionRecord[] = [];
  for (let i = 0; i < numberOfSections; i++) {
    const shOff = secTableOff + i * 40;
    sections.push({
      name: bytes.subarray(shOff, shOff + 8).toString("latin1"),
      virtualSize: bytes.readUInt32LE(shOff + 8),
      virtualAddress: bytes.readUInt32LE(shOff + 12),
      sizeOfRawData: bytes.readUInt32LE(shOff + 16),
      pointerToRawData: bytes.readUInt32LE(shOff + 20),
      characteristics: bytes.readUInt32LE(shOff + 36),
    });
  }
  return {
    numberOfSections,
    sizeOfImage,
    sizeOfHeaders,
    sectionAlignment,
    fileAlignment,
    sections,
  };
}

/**
 * Verify that the emitted PE still describes a loadable image, mirroring the ELF64
 * path's before/after header comparison. A rewritten `NumberOfSections` or
 * `SizeOfImage` that disagrees with the section table is a corrupted container,
 * and the shield must not report that as a success.
 */
export function validatePeLayoutAfterProtection(
  before: PeLayoutSummary,
  afterBytes: Buffer,
  sectionAdded: boolean,
): void {
  const after = parsePeLayout(afterBytes);
  if (!after) {
    throw new InvalidNativeBinaryError("PE headers no longer parse after protection");
  }
  if (
    after.sectionAlignment !== before.sectionAlignment ||
    after.fileAlignment !== before.fileAlignment
  ) {
    throw new InvalidNativeBinaryError("PE section alignment changed during protection");
  }
  const expected = before.sections.length + (sectionAdded ? 1 : 0);
  if (after.numberOfSections !== expected || after.sections.length !== expected) {
    throw new InvalidNativeBinaryError(
      `PE section count mismatch (${after.sections.length} !== ${expected})`,
    );
  }
  for (let i = 0; i < before.sections.length; i++) {
    const beforeSection = before.sections[i]!;
    const afterSection = after.sections[i]!;
    if (
      beforeSection.name !== afterSection.name ||
      beforeSection.virtualSize !== afterSection.virtualSize ||
      beforeSection.virtualAddress !== afterSection.virtualAddress ||
      beforeSection.sizeOfRawData !== afterSection.sizeOfRawData ||
      beforeSection.pointerToRawData !== afterSection.pointerToRawData ||
      beforeSection.characteristics !== afterSection.characteristics
    ) {
      throw new InvalidNativeBinaryError(`PE section ${i} was mutated during protection`);
    }
  }
  for (const section of after.sections) {
    if (section.sizeOfRawData === 0) continue;
    const rawEnd = section.pointerToRawData + section.sizeOfRawData;
    if (!Number.isSafeInteger(rawEnd) || rawEnd > afterBytes.length) {
      throw new InvalidNativeBinaryError(
        `PE section ${section.name.replace(/\0+$/, "") || "<unnamed>"} raw range runs past the emitted file`,
      );
    }
  }
  if (!sectionAdded) return;
  // The writer only ever grows SizeOfImage, and it must cover every section it
  // just wrote as well as the headers.
  if (after.sizeOfImage < before.sizeOfImage) {
    throw new InvalidNativeBinaryError("PE SizeOfImage shrank during protection");
  }
  let required = alignUpU32(after.sizeOfHeaders, after.sectionAlignment);
  for (const section of after.sections) {
    const virtualEnd = alignUpU32(
      section.virtualAddress + section.virtualSize,
      after.sectionAlignment,
    );
    if (!Number.isSafeInteger(virtualEnd) || virtualEnd > 0xffffffff) {
      throw new InvalidNativeBinaryError("PE section virtual range overflows during protection");
    }
    if (virtualEnd > required) required = virtualEnd;
  }
  if (after.sizeOfImage < required) {
    throw new InvalidNativeBinaryError(
      `PE SizeOfImage (${after.sizeOfImage}) does not cover the written sections (${required})`,
    );
  }
}

/**
 * Generates architecture-matched Windows PE32 / PE32+ / ARM64 function islands +
 * MSVC C++ RTTI type descriptors + CodeView `RSDS` PDB debug records + Win32
 * BCrypt/NCrypt/DPAPI/WinHTTP dispatch symbols (Issue #157).
 */
export function buildWindowsPeDecoyCodeAndRttiPayload(
  prng: SeededPrng,
  intensity: ProtectionIntensity,
  machine: number = 0x8664,
  sectionName: string = PE_DECOY_SECTION_NAMES[0]!,
): {
  readonly buffer: Buffer;
  readonly decoyFunctionIslandsCount: number;
  readonly msvcRttiClassesCount: number;
} {
  const fnCount =
    intensity === "stealth"
      ? 8
      : intensity === "balanced"
        ? 16
        : intensity === "maximum"
          ? 24
          : 32;

  const msvcRttiDescriptors = buildMsvcRttiDescriptors(
    prng.derive("native.pe.rtti"),
    NATIVE_RTTI_CLASS_COUNT,
  );

  const win32ApiEntries = [
    "bcrypt.dll\0BCryptOpenAlgorithmProvider\0BCryptGenerateSymmetricKey\0BCryptDecrypt\0BCryptDeriveKeyPBKDF2",
    "ncrypt.dll\0NCryptOpenStorageProvider\0NCryptOpenKey\0NCryptUnprotectSecret\0NCryptSignHash",
    "crypt32.dll\0CryptUnprotectData\0CertVerifyCertificateChainPolicy",
    "winhttp.dll\0WinHttpOpen\0WinHttpConnect\0WinHttpOpenRequest\0WinHttpSendRequest\0WinHttpReceiveResponse",
    "advapi32.dll\0RegOpenKeyExW\0RegQueryValueExW",
    "kernel32.dll\0DeviceIoControl\0IsDebuggerPresent\0CheckRemoteDebuggerPresent",
  ];

  const targetTriple =
    machine === 0x014c
      ? "i686-pc-windows-msvc"
      : machine === 0xaa64
        ? "aarch64-pc-windows-msvc"
        : "x86_64-pc-windows-msvc";

  const rsdsHeader = Buffer.alloc(24);
  rsdsHeader.write("RSDS", 0, "ascii");
  for (let b = 4; b < 20; b++) {
    rsdsHeader[b] = prng.nextInt(0, 255);
  }
  rsdsHeader.writeUInt32LE(1, 20); // age = 1
  const pdbPrng = prng.derive("native.pe.pdb");
  const pdbPath = Buffer.from(
    `C:\\build\\agent\\work\\${pdbPrng.pick(PE_PDB_WORKSPACES)}\\target\\${targetTriple}\\release\\${pdbPrng.pick(PE_PDB_CRATE_STEMS)}_${prng.hex(4)}.pdb\0`,
    "ascii",
  );
  const enclavePrefix = Buffer.from(`\0${sectionName}\0`, "latin1");
  const preRttiBytes = rsdsHeader.length + pdbPath.length + enclavePrefix.length;
  const rttiStartOff = fnCount * ISLAND_STRIDE + preRttiBytes;

  const allTargets = [...msvcRttiDescriptors, ...win32ApiEntries];
  const dataOffsets: number[] = [];
  const dataChunks: Buffer[] = [];
  let runningOff = rttiStartOff;
  for (const entry of allTargets) {
    dataOffsets.push(runningOff);
    const b = Buffer.from(`${entry}\0`, "latin1");
    dataChunks.push(b);
    runningOff += b.length;
  }

  const arch: "x64" | "x86" | "arm64" =
    machine === 0x014c ? "x86" : machine === 0xaa64 ? "arm64" : "x64";
  const codeIslands: Buffer[] = [];
  for (let i = 0; i < fnCount; i++) {
    const dataTargetOff = dataOffsets[i % dataOffsets.length]!;
    codeIslands.push(
      buildArchMatchedIsland64({
        index: i,
        fnCount,
        arch,
        abi: "windows",
        dataTargetOff,
        prng,
      }),
    );
  }

  const rawOut = Buffer.concat([
    ...codeIslands,
    rsdsHeader,
    pdbPath,
    enclavePrefix,
    ...dataChunks,
  ]);
  const padLen = (16 - (rawOut.length % 16)) % 16;

  return {
    buffer: padLen > 0 ? Buffer.concat([rawOut, Buffer.alloc(padLen, 0)]) : rawOut,
    decoyFunctionIslandsCount: fnCount,
    msvcRttiClassesCount: msvcRttiDescriptors.length,
  };
}

/**
 * Injects a mapped, seed-named 8-byte COFF section (and/or populates zero-padded
 * section slack) into an unsigned Windows PE32 / PE32+ executable when the COFF
 * section table has a 40-byte zero slot before `SizeOfHeaders`, so disassemblers
 * (IDA/Ghidra/objdump) and LLM binary analyzers inspect mapped x86-64 code and
 * MSVC RTTI descriptors.
 */
function injectMappedWindowsPeDecoySection(
  working: Buffer,
  pePayload: Buffer,
  sectionName: string,
): {
  readonly buffer: Buffer;
  readonly sectionAdded: boolean;
  readonly slackPlanted: boolean;
} {
  if (
    working.length < 0x100 ||
    working[0] !== 0x4d ||
    working[1] !== 0x5a ||
    Buffer.byteLength(sectionName, "ascii") !== NATIVE_DECOY_SECTION_NAME_BYTES
  ) {
    return { buffer: working, sectionAdded: false, slackPlanted: false };
  }
  const lfanew = working.readUInt32LE(0x3c);
  if (
    lfanew < 0x40 ||
    lfanew + 24 > working.length ||
    working.readUInt32LE(lfanew) !== 0x00004550
  ) {
    return { buffer: working, sectionAdded: false, slackPlanted: false };
  }

  const numSections = working.readUInt16LE(lfanew + 6);
  const sizeOfOptionalHeader = working.readUInt16LE(lfanew + 20);
  const optOff = lfanew + 24;
  const secTableOff = optOff + sizeOfOptionalHeader;
  if (
    numSections === 0 ||
    numSections > 64 ||
    sizeOfOptionalHeader < 96 ||
    secTableOff + numSections * 40 > working.length
  ) {
    return { buffer: working, sectionAdded: false, slackPlanted: false };
  }

  const optMagic = working.readUInt16LE(optOff);
  if (optMagic !== 0x10b && optMagic !== 0x20b) {
    return { buffer: working, sectionAdded: false, slackPlanted: false };
  }
  // Already carries a mapped BLA island payload (recognized structurally).
  if (hasMappedWindowsPeIslandSection(working)) {
    return { buffer: working, sectionAdded: false, slackPlanted: false };
  }

  const sectionAlignment = working.readUInt32LE(optOff + 32);
  const fileAlignment = working.readUInt32LE(optOff + 36);
  const sizeOfHeaders = working.readUInt32LE(optOff + 60);
  if (
    !isPowerOfTwoU32(sectionAlignment) ||
    !isPowerOfTwoU32(fileAlignment) ||
    sectionAlignment < fileAlignment ||
    fileAlignment > MAX_PE_FILE_ALIGNMENT ||
    sectionAlignment > MAX_PE_SECTION_ALIGNMENT
  ) {
    return { buffer: working, sectionAdded: false, slackPlanted: false };
  }

  const out = Buffer.from(working);
  let minRawPtr = sizeOfHeaders > 0 ? sizeOfHeaders : out.length;
  let maxRawEnd = sizeOfHeaders;
  let maxVirtualEnd = alignUpU32(sizeOfHeaders, sectionAlignment);
  let candidateSlackStart = -1;
  let candidateSlackLen = 0;

  for (let i = 0; i < numSections; i++) {
    const shOff = secTableOff + i * 40;
    const virtualSize = out.readUInt32LE(shOff + 8);
    const virtualAddress = out.readUInt32LE(shOff + 12);
    const sizeOfRawData = out.readUInt32LE(shOff + 16);
    const ptrToRawData = out.readUInt32LE(shOff + 20);

    if (ptrToRawData > 0 && ptrToRawData < minRawPtr) {
      minRawPtr = ptrToRawData;
    }
    if (ptrToRawData > 0 && sizeOfRawData > 0) {
      const rawEnd = ptrToRawData + sizeOfRawData;
      if (rawEnd > out.length) {
        return { buffer: working, sectionAdded: false, slackPlanted: false };
      }
      if (rawEnd > maxRawEnd) {
        maxRawEnd = rawEnd;
      }
      if (
        candidateSlackStart < 0 &&
        virtualSize > 0 &&
        virtualSize + ISLAND_STRIDE <= sizeOfRawData
      ) {
        const slackStart = ptrToRawData + virtualSize;
        const slackLen = sizeOfRawData - virtualSize;
        let allZero = true;
        for (let k = slackStart; k < slackStart + slackLen; k++) {
          if (out[k] !== 0) {
            allZero = false;
            break;
          }
        }
        if (allZero) {
          candidateSlackStart = slackStart;
          candidateSlackLen = slackLen;
        }
      }
    }
    const vSpan = Math.max(virtualSize, sizeOfRawData);
    const vEnd = alignUpU32(virtualAddress + vSpan, sectionAlignment);
    // u32 overflow guard (mirrors the ELF64 BigInt bound): past 2^32 the
    // aligned end no longer fits VirtualAddress/SizeOfImage, and writing
    // it back would throw ERR_OUT_OF_RANGE or wrap the new section onto
    // existing ones. Decline the injection instead.
    if (!Number.isSafeInteger(vEnd) || vEnd > 0xffffffff) {
      return { buffer: working, sectionAdded: false, slackPlanted: false };
    }
    if (vEnd > maxVirtualEnd) {
      maxVirtualEnd = vEnd;
    }
  }

  const newShOff = secTableOff + numSections * 40;
  let headerSlotZero =
    newShOff + 40 <= sizeOfHeaders &&
    newShOff + 40 <= minRawPtr &&
    maxRawEnd === out.length;
  if (headerSlotZero) {
    for (let k = newShOff; k < newShOff + 40; k++) {
      if (out[k] !== 0) {
        headerSlotZero = false;
        break;
      }
    }
  }

  if (!headerSlotZero) {
    let slackPlanted = false;
    if (candidateSlackStart >= 0 && candidateSlackLen >= ISLAND_STRIDE) {
      const wholeIslandsBytes =
        Math.floor(Math.min(candidateSlackLen, pePayload.length) / ISLAND_STRIDE) *
        ISLAND_STRIDE;
      if (wholeIslandsBytes >= ISLAND_STRIDE) {
        pePayload.copy(out, candidateSlackStart, 0, wholeIslandsBytes);
        slackPlanted = true;
      }
    }
    return { buffer: out, sectionAdded: false, slackPlanted };
  }

  const newRawPtr = alignUpU32(maxRawEnd, fileAlignment);
  const prePad = Buffer.alloc(newRawPtr - out.length, 0);
  const rawSize = alignUpU32(pePayload.length, fileAlignment);
  const secData = Buffer.alloc(rawSize, 0);
  pePayload.copy(secData, 0);

  // Write 40-byte IMAGE_SECTION_HEADER with the seed-derived 8-byte COFF name
  out.write(sectionName, newShOff, NATIVE_DECOY_SECTION_NAME_BYTES, "ascii");
  out.writeUInt32LE(pePayload.length, newShOff + 8); // VirtualSize
  out.writeUInt32LE(maxVirtualEnd, newShOff + 12); // VirtualAddress
  out.writeUInt32LE(rawSize, newShOff + 16); // SizeOfRawData
  out.writeUInt32LE(newRawPtr, newShOff + 20); // PointerToRawData
  // IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ (0x60000020, strict W^X R-X)
  out.writeUInt32LE(0x60000020, newShOff + 36);

  // Update NumberOfSections (+1), SizeOfImage, and clear CheckSum (0)
  out.writeUInt16LE(numSections + 1, lfanew + 6);
  const newSizeOfImage = alignUpU32(
    maxVirtualEnd + Math.max(pePayload.length, rawSize),
    sectionAlignment,
  );
  if (!Number.isSafeInteger(newSizeOfImage) || newSizeOfImage > 0xffffffff) {
    return { buffer: working, sectionAdded: false, slackPlanted: false };
  }
  out.writeUInt32LE(newSizeOfImage, optOff + 56);
  out.writeUInt32LE(0, optOff + 64); // CheckSum = 0

  return {
    buffer: Buffer.concat([out, prePad, secData]),
    sectionAdded: true,
    slackPlanted: false,
  };
}

export type NativeEofAppendHazard =
  | "none"
  | "macho-code-signature"
  | "pe-authenticode-signature"
  | "pyinstaller-archive"
  | "deno-standalone"
  | "zip-sfx-trailer";

const PYINSTALLER_COOKIE_MAGIC = Buffer.from([
  0x4d, 0x45, 0x49, 0x0c, 0x0b, 0x0a, 0x0b, 0x0e,
]);
const DENO_STANDALONE_MAGIC = Buffer.from("d3n0l4nd", "ascii");

function machoSliceHasCodeSignature(bytes: Buffer, sliceOffset: number, sliceLength: number): boolean {
  if (sliceOffset < 0 || sliceLength < 32 || sliceOffset + sliceLength > bytes.length) {
    return false;
  }
  const magicBE = bytes.readUInt32BE(sliceOffset);
  const is64LE = magicBE === 0xcffaedfe;
  const is64BE = magicBE === 0xfeedfacf;
  const is32LE = magicBE === 0xcefaedfe;
  const is32BE = magicBE === 0xfeedface;
  if (!is64LE && !is64BE && !is32LE && !is32BE) return false;

  const isLE = is64LE || is32LE;
  const headerSize = is64LE || is64BE ? 32 : 28;
  const readU32 = (off: number) =>
    isLE ? bytes.readUInt32LE(off) : bytes.readUInt32BE(off);

  const ncmds = readU32(sliceOffset + 16);
  const sizeofcmds = readU32(sliceOffset + 20);
  if (ncmds === 0 || ncmds > 4096 || headerSize + sizeofcmds > sliceLength) {
    return false;
  }

  let cur = sliceOffset + headerSize;
  const end = cur + sizeofcmds;
  for (let i = 0; i < ncmds && cur + 8 <= end; i++) {
    const cmd = readU32(cur);
    const cmdsize = readU32(cur + 4);
    if (cmdsize < 8 || cur + cmdsize > end) break;
    // LC_CODE_SIGNATURE === 0x1d (29)
    if (cmd === 0x1d) return true;
    cur += cmdsize;
  }
  return false;
}

/**
 * Detects native executable formats where appending a raw EOF trailer would
 * invalidate OS code-signing (`codesign --strict` / `WinVerifyTrust`) or break
 * EOF-relative standalone runtime archives (PyInstaller, `deno compile`, ZIP-SFX).
 */
export function detectNativeEofAppendHazard(bytes: Buffer): NativeEofAppendHazard {
  if (bytes.length < 16) return "none";

  // 1. Mach-O thin or Universal Fat binary carrying LC_CODE_SIGNATURE (0x1d)
  const magicBE = bytes.readUInt32BE(0);
  if (
    magicBE === 0xcffaedfe ||
    magicBE === 0xfeedfacf ||
    magicBE === 0xcefaedfe ||
    magicBE === 0xfeedface
  ) {
    if (machoSliceHasCodeSignature(bytes, 0, bytes.length)) {
      return "macho-code-signature";
    }
  } else if (magicBE === 0xcafebabe && bytes.length >= 28) {
    const nfat = bytes.readUInt32BE(4);
    if (nfat >= 1 && nfat <= 30 && 8 + nfat * 20 <= bytes.length) {
      for (let i = 0; i < nfat; i++) {
        const entryOff = 8 + i * 20;
        const sliceOff = bytes.readUInt32BE(entryOff + 8);
        const sliceSize = bytes.readUInt32BE(entryOff + 12);
        if (machoSliceHasCodeSignature(bytes, sliceOff, sliceSize)) {
          return "macho-code-signature";
        }
      }
    }
  }

  // 2. PE32 / PE32+ carrying Authenticode IMAGE_DIRECTORY_ENTRY_SECURITY (DataDirectory[4])
  if (bytes[0] === 0x4d && bytes[1] === 0x5a && bytes.length >= 0x40) {
    const lfanew = bytes.readUInt32LE(0x3c);
    if (
      lfanew >= 0x40 &&
      lfanew + 26 <= bytes.length &&
      bytes.readUInt32LE(lfanew) === 0x00004550
    ) {
      const optOff = lfanew + 24;
      const optMagic = bytes.readUInt16LE(optOff);
      const rvaCountOff =
        optMagic === 0x10b ? optOff + 92 : optMagic === 0x20b ? optOff + 108 : -1;
      const dd4Off =
        optMagic === 0x10b ? optOff + 128 : optMagic === 0x20b ? optOff + 144 : -1;
      if (rvaCountOff > 0 && dd4Off + 8 <= bytes.length) {
        const numRva = bytes.readUInt32LE(rvaCountOff);
        if (numRva >= 5) {
          const certOffset = bytes.readUInt32LE(dd4Off);
          const certSize = bytes.readUInt32LE(dd4Off + 4);
          if (certOffset > 0 && certSize > 0) {
            return "pe-authenticode-signature";
          }
        }
      }
    }
  }

  // 3. Deno `deno compile` standalone trailer (`d3n0l4nd` in trailing 64 bytes)
  const tail64 = bytes.subarray(Math.max(0, bytes.length - 64));
  if (tail64.includes(DENO_STANDALONE_MAGIC)) {
    return "deno-standalone";
  }

  // 4. PyInstaller onefile CArchive cookie (`MEI\x0c\x0b\x0a\x0b\x0e` in trailing 64 KiB)
  // Honesty: detecting this hazard means we MUST NOT append EOF trailers that
  // break the cookie. Onefile peel (extract CArchive / entry pyc) remains
  // expected — densify by shielding `.py`/`.pyc` *before* `pyinstaller`, not
  // by rewriting the packed archive here.
  const tail64k = bytes.subarray(Math.max(0, bytes.length - 65_536));
  if (tail64k.includes(PYINSTALLER_COOKIE_MAGIC)) {
    return "pyinstaller-archive";
  }

  // 5. Self-extracting ZIP / AppImage with exact EOCD (`PK\x05\x06`) reaching EOF
  if (bytes.length >= 22) {
    const searchStart = Math.max(0, bytes.length - 65_557);
    for (let pos = bytes.length - 22; pos >= searchStart; pos--) {
      if (
        bytes[pos] === 0x50 &&
        bytes[pos + 1] === 0x4b &&
        bytes[pos + 2] === 0x05 &&
        bytes[pos + 3] === 0x06
      ) {
        const commentLen = bytes.readUInt16LE(pos + 20);
        if (pos + 22 + commentLen === bytes.length) {
          return "zip-sfx-trailer";
        }
      }
    }
  }

  return "none";
}

/**
 * File-backed twin of {@link detectNativeEofAppendHazard} with identical
 * results on every input the buffer version classifies: Mach-O load
 * commands are read per slice from the header's own `sizeofcmds` (the same
 * bound the buffer helper enforces), PE optional-header checks read one
 * measured head window, and the Deno / PyInstaller / ZIP-SFX probes read
 * only the trailing 64 KiB + 22 bytes. Lets callers that only need the
 * classification (the MCP write planner) probe a multi-hundred-MiB
 * native binary without materialising it.
 */
export function detectNativeEofAppendHazardInFile(filePath: string): NativeEofAppendHazard {
  let fd: number;
  try {
    fd = openSync(filePath, "r");
  } catch {
    return "none";
  }
  try {
    const size = fstatSync(fd).size;
    if (size < 16) return "none";
    const readAt = (offset: number, length: number): Buffer => {
      if (offset < 0 || length <= 0 || offset >= size) return Buffer.alloc(0);
      const want = Math.min(length, size - offset);
      const buf = Buffer.allocUnsafe(want);
      let read = 0;
      while (read < want) {
        const n = readSync(fd, buf, read, want - read, offset + read);
        if (n <= 0) break;
        read += n;
      }
      return buf.subarray(0, read);
    };
    const head = readAt(0, Math.min(size, 4096));
    if (head.length < 16) return "none";
    const magicBE = head.readUInt32BE(0);

    // 1. Mach-O thin or Universal Fat binary carrying LC_CODE_SIGNATURE.
    //    Per-slice load commands are read at sliceOff with the same
    //    sizeofcmds bound the buffer helper enforces against sliceLength.
    const sliceHasCodeSignature = (sliceOff: number, sliceLen: number): boolean => {
      if (sliceOff < 0 || sliceLen < 32 || sliceOff + sliceLen > size) return false;
      const header = readAt(sliceOff, Math.min(sliceLen, 32));
      if (header.length < 28) return false;
      const sliceMagicBE = header.readUInt32BE(0);
      const is64LE = sliceMagicBE === 0xcffaedfe;
      const is64BE = sliceMagicBE === 0xfeedfacf;
      const is32LE = sliceMagicBE === 0xcefaedfe;
      const is32BE = sliceMagicBE === 0xfeedface;
      if (!is64LE && !is64BE && !is32LE && !is32BE) return false;
      const isLE = is64LE || is32LE;
      const headerSize = is64LE || is64BE ? 32 : 28;
      const u32at = (buf: Buffer, off: number) =>
        isLE ? buf.readUInt32LE(off) : buf.readUInt32BE(off);
      const ncmds = u32at(header, 16);
      const sizeofcmds = u32at(header, 20);
      if (ncmds === 0 || ncmds > 4096 || headerSize + sizeofcmds > sliceLen) return false;
      const cmds = readAt(sliceOff + headerSize, sizeofcmds);
      for (let i = 0, cur = 0; i < ncmds && cur + 8 <= cmds.length; i++) {
        const cmd = u32at(cmds, cur);
        const cmdsize = u32at(cmds, cur + 4);
        if (cmdsize < 8 || cur + cmdsize > cmds.length) break;
        if (cmd === 0x1d) return true;
        cur += cmdsize;
      }
      return false;
    };
    if (
      magicBE === 0xcffaedfe ||
      magicBE === 0xfeedfacf ||
      magicBE === 0xcefaedfe ||
      magicBE === 0xfeedface
    ) {
      if (sliceHasCodeSignature(0, size)) return "macho-code-signature";
    } else if (magicBE === 0xcafebabe && size >= 28) {
      const nfat = head.readUInt32BE(4);
      if (nfat >= 1 && nfat <= 30 && 8 + nfat * 20 <= size) {
        const fatHeader = readAt(0, 8 + nfat * 20);
        for (let i = 0; i < nfat; i++) {
          const entryOff = 8 + i * 20;
          const sliceOff = fatHeader.readUInt32BE(entryOff + 8);
          const sliceSize = fatHeader.readUInt32BE(entryOff + 12);
          if (sliceHasCodeSignature(sliceOff, sliceSize)) {
            return "macho-code-signature";
          }
        }
      }
    }

    // 2. PE32 / PE32+ carrying Authenticode (DataDirectory[4]).
    if (head[0] === 0x4d && head[1] === 0x5a && size >= 0x40) {
      const lfanew = head.readUInt32LE(0x3c);
      if (lfanew >= 0x40 && lfanew + 26 <= size) {
        // One measured window covering the signature, optional-header magic,
        // NumberOfRvaAndSizes, and DataDirectory[4] (+8) for both PE32/PE32+.
        const dd4End = lfanew + 24 + 144 + 8;
        const peHead = readAt(lfanew, Math.min(dd4End - lfanew, size - lfanew));
        if (
          peHead.length >= 26 &&
          peHead.readUInt32LE(0) === 0x00004550
        ) {
          const optOff = 24;
          const optMagic = peHead.readUInt16LE(optOff);
          const rvaCountOff =
            optMagic === 0x10b ? optOff + 92 : optMagic === 0x20b ? optOff + 108 : -1;
          const dd4Off =
            optMagic === 0x10b ? optOff + 128 : optMagic === 0x20b ? optOff + 144 : -1;
          if (rvaCountOff > 0 && dd4Off + 8 <= peHead.length) {
            const numRva = peHead.readUInt32LE(rvaCountOff);
            if (numRva >= 5) {
              const certOffset = peHead.readUInt32LE(dd4Off);
              const certSize = peHead.readUInt32LE(dd4Off + 4);
              if (certOffset > 0 && certSize > 0) {
                return "pe-authenticode-signature";
              }
            }
          }
        }
      }
    }

    // 3-5. Tail probes: Deno (64 B), PyInstaller cookie (64 KiB), ZIP EOCD
    // (64 KiB + 22 B search window), exactly as the buffer version scans.
    const tailLen = Math.min(size, 65_557);
    const tail = readAt(size - tailLen, tailLen);
    const tail64 = tail.subarray(Math.max(0, tail.length - 64));
    if (tail64.includes(DENO_STANDALONE_MAGIC)) return "deno-standalone";
    if (tail.includes(PYINSTALLER_COOKIE_MAGIC)) return "pyinstaller-archive";
    if (size >= 22) {
      const tailStart = size - tail.length;
      for (let pos = tail.length - 22; pos >= 0; pos--) {
        if (
          tail[pos] === 0x50 &&
          tail[pos + 1] === 0x4b &&
          tail[pos + 2] === 0x05 &&
          tail[pos + 3] === 0x06
        ) {
          const absolutePos = tailStart + pos;
          if (absolutePos + 22 + tail.readUInt16LE(pos + 20) === size) {
            return "zip-sfx-trailer";
          }
        }
      }
    }
    return "none";
  } finally {
    closeSync(fd);
  }
}

/**
 * Pre-packed / virtualized native inputs BLA must not mutate (Issue #169 class).
 * Adding a mapped decoy section or an EOF trailer to an image whose own
 * unpacker validates its layout or reads an appended payload risks breaking the
 * program at startup, and any added decoy section sits outside the protected
 * region anyway. Detection is structural and precision-first: every rule below
 * comes from the public PE/ELF/Mach-O container specs and the published header
 * layouts of the packers themselves, never from a bare substring scan.
 */
export type NativePackerSignature =
  | "none"
  | "upx"
  | "vmprotect"
  | "themida-winlicense"
  | "enigma"
  | "mpress"
  | "nuitka-onefile";

/** Exact section / segment names emitted by well-known packers (NUL-trimmed). */
const PACKER_SECTION_NAMES: ReadonlyMap<string, Exclude<NativePackerSignature, "none">> =
  new Map([
    ["UPX0", "upx"],
    ["UPX1", "upx"],
    ["UPX2", "upx"],
    // UPX 3.92+ Mach-O segment `UPX_DATA` and its section `upx_data`.
    ["UPX_DATA", "upx"],
    ["upx_data", "upx"],
    [".vmp0", "vmprotect"],
    [".vmp1", "vmprotect"],
    [".vmp2", "vmprotect"],
    [".themida", "themida-winlicense"],
    [".winlice", "themida-winlicense"],
    [".enigma1", "enigma"],
    [".enigma2", "enigma"],
    [".mpress1", "mpress"],
    [".mpress2", "mpress"],
  ]);

function matchPackerSectionName(rawName: string): NativePackerSignature {
  const nul = rawName.indexOf("\0");
  const name = nul >= 0 ? rawName.slice(0, nul) : rawName;
  if (name.length === 0) return "none";
  const exact = PACKER_SECTION_NAMES.get(name);
  if (exact !== undefined) return exact;
  if (/^\.vmp\d$/.test(name)) return "vmprotect";
  return "none";
}

// UPX PackHeader constants (public UPX format: `UPX_MAGIC_LE32` followed by
// version, format, method, level, length fields, and — since version 10 — a
// trailing mod-251 checksum over bytes [4, size - 1)).
const UPX_MAGIC_LE32 = 0x21585055; // "UPX!"
const UPX_VALID_FORMATS: ReadonlySet<number> = new Set([
  1, 2, 3, 4, 5, 7, 8, 9, 10, 12, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
  25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 39, 40, 42, 43, 44, 45, 46,
  129, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142,
]);
const UPX_VALID_METHODS: ReadonlySet<number> = new Set([
  2, 3, 4, 5, 6, 7, 8, 9, 10, 14, 15, 16, 17, 18,
]);

function upxPackHeaderSize(version: number, format: number): number {
  if (version <= 3) return 24;
  if (version <= 9) {
    if (format === 1 || format === 2) return 20;
    if (format === 3 || format === 7) return 25;
    return 28;
  }
  if (format === 1 || format === 2) return 22;
  if (format === 3 || format === 7) return 27;
  return 32;
}

/**
 * Validates a candidate UPX PackHeader at `offset`. Requiring a known format,
 * a known compression method, plausible uncompressed/compressed lengths, and
 * the mod-251 header checksum makes an accidental match on ordinary code or
 * data effectively impossible (unlike a bare 4-byte `UPX!` substring search,
 * which has ~2% odds of a chance hit inside a 100 MiB binary).
 */
function isUpxPackHeaderAt(buf: Buffer, offset: number): boolean {
  if (offset < 0 || offset + 20 > buf.length) return false;
  if (buf.readUInt32LE(offset) !== UPX_MAGIC_LE32) return false;
  const version = buf[offset + 4]!;
  const format = buf[offset + 5]!;
  const method = buf[offset + 6]!;
  const level = buf[offset + 7]!;
  // Version >= 10 carries the header checksum; modern UPX (3.x–5.x) writes 12–14.
  if (version < 10 || version > 40) return false;
  if (!UPX_VALID_FORMATS.has(format)) return false;
  if (!UPX_VALID_METHODS.has(method)) return false;
  if ((level & 0x0f) > 10) return false;
  const size = upxPackHeaderSize(version, format);
  if (offset + size > buf.length) return false;
  let sum = 0;
  for (let i = 4; i < size - 1; i++) sum += buf[offset + i]!;
  if (buf[offset + size - 1] !== sum % 251) return false;
  if (format < 128) {
    if (format === 1 || format === 2) {
      return buf.readUInt16LE(offset + 16) >= 2 && buf.readUInt16LE(offset + 18) >= 2;
    }
    if (format === 3 || format === 7) {
      const uLen = buf.readUIntLE(offset + 16, 3);
      const cLen = buf.readUIntLE(offset + 19, 3);
      return uLen >= 2 && cLen >= 2;
    }
    return (
      buf.readUInt32LE(offset + 16) >= 2 &&
      buf.readUInt32LE(offset + 20) >= 2 &&
      buf.readUInt32LE(offset + 24) >= 1
    );
  }
  return (
    buf.readUInt32BE(offset + 8) >= 2 &&
    buf.readUInt32BE(offset + 12) >= 2 &&
    buf.readUInt32BE(offset + 24) >= 1
  );
}

const UPX_SCAN_WINDOW_BYTES = 65_536;

function windowHasUpxPackHeader(window: Buffer): boolean {
  let from = 0;
  while (from + 20 <= window.length) {
    const idx = window.indexOf(UPX_MAGIC_BUFFER, from);
    if (idx < 0) return false;
    if (isUpxPackHeaderAt(window, idx)) return true;
    from = idx + 4;
  }
  return false;
}

const UPX_MAGIC_BUFFER = Buffer.from([0x55, 0x50, 0x58, 0x21]); // "UPX!"

/** Validates UPX's 12-byte `l_info` loader trailer (`l_checksum, l_magic, l_lsize, l_version, l_format`). */
function isUpxLoaderInfo(buf: Buffer): boolean {
  if (buf.length < 12) return false;
  if (buf.readUInt32LE(4) !== UPX_MAGIC_LE32) return false;
  const lsize = buf.readUInt16LE(8);
  const version = buf[10]!;
  const format = buf[11]!;
  return lsize >= 16 && version >= 1 && version <= 40 && UPX_VALID_FORMATS.has(format);
}

type BoundedReader = (offset: number, length: number) => Buffer;

function readU16(buf: Buffer, off: number, littleEndian: boolean): number {
  return littleEndian ? buf.readUInt16LE(off) : buf.readUInt16BE(off);
}

function readU32(buf: Buffer, off: number, littleEndian: boolean): number {
  return littleEndian ? buf.readUInt32LE(off) : buf.readUInt32BE(off);
}

function readU64(buf: Buffer, off: number, littleEndian: boolean): bigint {
  return littleEndian ? buf.readBigUInt64LE(off) : buf.readBigUInt64BE(off);
}

function toSafeNumber(value: bigint, max: number): number | undefined {
  if (value < 0n || value > BigInt(max)) return undefined;
  return Number(value);
}

function detectElfPacker(readAt: BoundedReader, size: number, head: Buffer): NativePackerSignature {
  if (head.length < 52) return "none";
  const eiClass = head[4];
  const eiData = head[5];
  if ((eiClass !== 1 && eiClass !== 2) || (eiData !== 1 && eiData !== 2)) return "none";
  const is64 = eiClass === 2;
  const le = eiData === 1;
  const headerSize = is64 ? 64 : 52;
  if (head.length < headerSize) return "none";

  const phoff = is64
    ? toSafeNumber(readU64(head, 32, le), size)
    : readU32(head, 28, le);
  const shoff = is64
    ? toSafeNumber(readU64(head, 40, le), size)
    : readU32(head, 32, le);
  const phentsize = readU16(head, is64 ? 54 : 42, le);
  const phnum = readU16(head, is64 ? 56 : 44, le);
  const shentsize = readU16(head, is64 ? 58 : 46, le);
  const shnum = readU16(head, is64 ? 60 : 48, le);
  const shstrndx = readU16(head, is64 ? 62 : 50, le);

  // 1. Section names from `.shstrtab` (bounded: at most 4096 headers, 1 MiB string table).
  if (
    shoff !== undefined &&
    shoff > 0 &&
    shnum >= 2 &&
    shnum <= 4096 &&
    shstrndx > 0 &&
    shstrndx < shnum &&
    shentsize >= (is64 ? 64 : 40) &&
    shoff + shnum * shentsize <= size
  ) {
    const shTable = readAt(shoff, shnum * shentsize);
    if (shTable.length === shnum * shentsize) {
      const strHdrOff = shstrndx * shentsize;
      const strType = readU32(shTable, strHdrOff + 4, le);
      const strOffset = is64
        ? toSafeNumber(readU64(shTable, strHdrOff + 24, le), size)
        : readU32(shTable, strHdrOff + 16, le);
      const strSize = is64
        ? toSafeNumber(readU64(shTable, strHdrOff + 32, le), 1024 * 1024)
        : readU32(shTable, strHdrOff + 20, le);
      if (
        strType === 3 && // SHT_STRTAB
        strOffset !== undefined &&
        strSize !== undefined &&
        strSize > 0 &&
        strOffset + strSize <= size
      ) {
        const strtab = readAt(strOffset, strSize);
        for (let i = 1; i < shnum; i++) {
          const nameOff = readU32(shTable, i * shentsize, le);
          if (nameOff >= strtab.length) continue;
          let end = nameOff;
          while (end < strtab.length && strtab[end] !== 0) end++;
          const packer = matchPackerSectionName(strtab.subarray(nameOff, end).toString("latin1"));
          if (packer !== "none") return packer;
        }
      }
    }
  }

  // 2. UPX `l_info` sits immediately after the program-header table (works on
  //    UPX-packed ELFs whose section header table was stripped).
  const minPhEnt = is64 ? 56 : 32;
  if (
    phoff !== undefined &&
    phoff > 0 &&
    phnum >= 1 &&
    phnum <= 128 &&
    phentsize >= minPhEnt &&
    phoff + phnum * phentsize + 12 <= size
  ) {
    if (isUpxLoaderInfo(readAt(phoff + phnum * phentsize, 12))) {
      return "upx";
    }
  }
  return "none";
}

function machoSlicePacker(
  readAt: BoundedReader,
  sliceOff: number,
  sliceLen: number,
): NativePackerSignature {
  if (sliceOff < 0 || sliceLen < 28) return "none";
  const header = readAt(sliceOff, 32);
  if (header.length < 28) return "none";
  const magicBE = header.readUInt32BE(0);
  const is64LE = magicBE === 0xcffaedfe;
  const is64BE = magicBE === 0xfeedfacf;
  const is32LE = magicBE === 0xcefaedfe;
  const is32BE = magicBE === 0xfeedface;
  if (!is64LE && !is64BE && !is32LE && !is32BE) return "none";
  const is64 = is64LE || is64BE;
  const le = is64LE || is32LE;
  const headerSize = is64 ? 32 : 28;
  const ncmds = readU32(header, 16, le);
  const sizeofcmds = readU32(header, 20, le);
  if (ncmds === 0 || ncmds > 4096 || sizeofcmds > 4 * 1024 * 1024 || headerSize + sizeofcmds > sliceLen) {
    return "none";
  }
  const cmds = readAt(sliceOff + headerSize, sizeofcmds);
  const segCmdSize = is64 ? 72 : 56;
  const secSize = is64 ? 80 : 68;
  const nsectsOff = is64 ? 64 : 48;
  for (let i = 0, cur = 0; i < ncmds && cur + 8 <= cmds.length; i++) {
    const cmd = readU32(cmds, cur, le);
    const cmdsize = readU32(cmds, cur + 4, le);
    if (cmdsize < 8 || cur + cmdsize > cmds.length) break;
    // LC_SEGMENT (0x1) / LC_SEGMENT_64 (0x19): segment name + each section's name.
    if ((cmd === 0x1 && !is64) || (cmd === 0x19 && is64)) {
      if (cmdsize >= segCmdSize) {
        const segName = cmds.subarray(cur + 8, cur + 24).toString("latin1");
        const segPacker = matchPackerSectionName(segName);
        if (segPacker !== "none") return segPacker;
        const nsects = readU32(cmds, cur + nsectsOff, le);
        if (nsects <= 4096 && segCmdSize + nsects * secSize <= cmdsize) {
          for (let s = 0; s < nsects; s++) {
            const secOff = cur + segCmdSize + s * secSize;
            const sectName = cmds.subarray(secOff, secOff + 16).toString("latin1");
            const secPacker = matchPackerSectionName(sectName);
            if (secPacker !== "none") return secPacker;
          }
        }
      }
    }
    cur += cmdsize;
  }
  return "none";
}

function detectMachOPacker(readAt: BoundedReader, size: number, head: Buffer): NativePackerSignature {
  const magicBE = head.readUInt32BE(0);
  if (
    magicBE === 0xcffaedfe ||
    magicBE === 0xfeedfacf ||
    magicBE === 0xcefaedfe ||
    magicBE === 0xfeedface
  ) {
    return machoSlicePacker(readAt, 0, size);
  }
  // Universal (fat) binary: FAT_MAGIC 0xcafebabe / FAT_CIGAM 0xbebafeca (32-bit
  // fat_arch) and FAT_MAGIC_64 0xcafebabf / FAT_CIGAM_64 0xbfbafeca (64-bit).
  if (
    (magicBE === 0xcafebabe || magicBE === 0xbebafeca ||
      magicBE === 0xcafebabf || magicBE === 0xbfbafeca) &&
    head.length >= 8
  ) {
    const le = magicBE === 0xbebafeca || magicBE === 0xbfbafeca;
    const is64 = magicBE === 0xcafebabf || magicBE === 0xbfbafeca;
    const archSize = is64 ? 32 : 20;
    const nfat = readU32(head, 4, le);
    if (nfat >= 1 && nfat <= 30 && 8 + nfat * archSize <= size) {
      const table = readAt(0, 8 + nfat * archSize);
      for (let i = 0; i < nfat; i++) {
        const entryOff = 8 + i * archSize;
        const sliceOff = is64
          ? toSafeNumber(readU64(table, entryOff + 8, le), size)
          : readU32(table, entryOff + 8, le);
        const sliceSize = is64
          ? toSafeNumber(readU64(table, entryOff + 16, le), size)
          : readU32(table, entryOff + 12, le);
        if (sliceOff === undefined || sliceSize === undefined || sliceOff + sliceSize > size) continue;
        const packer = machoSlicePacker(readAt, sliceOff, sliceSize);
        if (packer !== "none") return packer;
      }
    }
  }
  return "none";
}

interface PePackerProbe {
  readonly packer: NativePackerSignature;
  /** File offset of the Authenticode WIN_CERTIFICATE table, when present and in bounds. */
  readonly certificateOffset?: number;
}

function probePeForPacker(readAt: BoundedReader, size: number, head: Buffer): PePackerProbe {
  if (head.length < 0x40 || head[0] !== 0x4d || head[1] !== 0x5a) return { packer: "none" };
  const lfanew = head.readUInt32LE(0x3c);
  if (lfanew < 0x40 || lfanew + 24 > size) return { packer: "none" };
  const coff = readAt(lfanew, 24);
  if (coff.length < 24 || coff.readUInt32LE(0) !== 0x00004550) return { packer: "none" };
  const numSections = coff.readUInt16LE(6);
  const sizeOfOptionalHeader = coff.readUInt16LE(20);
  const optOff = lfanew + 24;
  const secTableOff = optOff + sizeOfOptionalHeader;

  let packer: NativePackerSignature = "none";
  if (numSections >= 1 && numSections <= 96 && secTableOff + numSections * 40 <= size) {
    const table = readAt(secTableOff, numSections * 40);
    for (let i = 0; i < numSections && i * 40 + 8 <= table.length; i++) {
      const hit = matchPackerSectionName(table.subarray(i * 40, i * 40 + 8).toString("latin1"));
      if (hit !== "none") {
        packer = hit;
        break;
      }
    }
  }

  let certificateOffset: number | undefined;
  if (sizeOfOptionalHeader >= 2 && optOff + 2 <= size) {
    const optHead = readAt(optOff, Math.min(sizeOfOptionalHeader, 176));
    const optMagic = optHead.length >= 2 ? optHead.readUInt16LE(0) : 0;
    const rvaCountOff = optMagic === 0x10b ? 92 : optMagic === 0x20b ? 108 : -1;
    const dd4Off = optMagic === 0x10b ? 128 : optMagic === 0x20b ? 144 : -1;
    if (rvaCountOff > 0 && dd4Off + 8 <= optHead.length) {
      const numRva = optHead.readUInt32LE(rvaCountOff);
      if (numRva >= 5) {
        const certOffset = optHead.readUInt32LE(dd4Off);
        const certSize = optHead.readUInt32LE(dd4Off + 4);
        if (certOffset >= 8 && certSize > 0 && certOffset <= size) {
          certificateOffset = certOffset;
        }
      }
    }
  }
  return { packer, ...(certificateOffset !== undefined ? { certificateOffset } : {}) };
}

// Nuitka onefile overlay payload (`_NUITKA_ONEFILE_PAYLOAD_OVERLAY_BOOL`, used
// on Windows for payloads near the PE image limit or when requested). Per
// Nuitka's public bootstrap/compressor format, release builds carry NO ASCII
// magic (`"KAYKAY!"` is a `_NUITKA_DEBUG`-only aid); the release trailer is an
// 8-byte little-endian `payload_size` at `attached_end - 8` (where
// `attached_end` is EOF, or the PE certificate-table offset when signed)
// pointing back to `{ toc_size: u64, body_size: u64 }`, followed by the TOC,
// the body, and 0–7 zero alignment bytes.
const NUITKA_DEBUG_PAYLOAD_MAGIC = Buffer.from("KAYKAY!", "ascii");
const NUITKA_MAX_TOC_READ_BYTES = 16 * 1024 * 1024;
const NUITKA_ENTRY_FLAG_EXECUTABLE = 1;
const NUITKA_ENTRY_FLAG_SYMLINK = 2;
const NUITKA_ENTRY_FLAG_LAST = 4;
const NUITKA_ENTRY_FLAGS_MASK =
  NUITKA_ENTRY_FLAG_EXECUTABLE | NUITKA_ENTRY_FLAG_SYMLINK | NUITKA_ENTRY_FLAG_LAST;

function readNuitkaName(
  toc: Buffer,
  start: number,
  utf16: boolean,
): { readonly end: number } | undefined {
  const unit = utf16 ? 2 : 1;
  let cursor = start;
  let units = 0;
  while (cursor + unit <= toc.length && units < 4096) {
    if (utf16) {
      const code = toc.readUInt16LE(cursor);
      if (code === 0) {
        return units > 0 ? { end: cursor + 2 } : undefined;
      }
      if (code < 0x20 || code === 0x7f) return undefined;
    } else {
      const byte = toc[cursor]!;
      if (byte === 0) {
        return units > 0 ? { end: cursor + 1 } : undefined;
      }
      if (byte < 0x20 || byte === 0x7f) return undefined;
    }
    cursor += unit;
    units++;
  }
  return undefined;
}

function parseNuitkaToc(
  toc: Buffer,
  entryFixedSize: 12 | 16,
  utf16: boolean,
): { readonly entries: number; readonly totalSize: bigint } | undefined {
  let cursor = 0;
  let entries = 0;
  let totalSize = 0n;
  while (cursor < toc.length) {
    if (toc.length - cursor < entryFixedSize) return undefined;
    const flags = toc.readUInt32LE(cursor);
    if ((flags & ~NUITKA_ENTRY_FLAGS_MASK) !== 0) return undefined;
    const size =
      entryFixedSize === 16
        ? toc.readBigUInt64LE(cursor + 8)
        : toc.readBigUInt64LE(cursor + 4);
    const name = readNuitkaName(toc, cursor + entryFixedSize, utf16);
    if (!name) return undefined;
    cursor = name.end;
    if ((flags & NUITKA_ENTRY_FLAG_SYMLINK) !== 0) {
      const link = readNuitkaName(toc, cursor, utf16);
      if (!link) return undefined;
      cursor = link.end;
    } else {
      totalSize += size;
    }
    entries++;
    if ((flags & NUITKA_ENTRY_FLAG_LAST) !== 0) {
      return cursor === toc.length ? { entries, totalSize } : undefined;
    }
  }
  return undefined;
}

function hasNuitkaOnefileOverlay(readAt: BoundedReader, attachedEnd: number): boolean {
  if (attachedEnd < 8 + 16 + 13) return false;
  const trailer = readAt(attachedEnd - 8, 8);
  if (trailer.length < 8) return false;
  const payloadSize = toSafeNumber(trailer.readBigUInt64LE(0), attachedEnd - 8);
  if (payloadSize === undefined || payloadSize < 16 + 13) return false;
  const start = attachedEnd - 8 - payloadSize;

  const head = readAt(start, 23);
  if (head.length < 16) return false;
  const hasDebugMagic =
    head.length >= 23 && head.subarray(0, 7).equals(NUITKA_DEBUG_PAYLOAD_MAGIC);
  const headerSize = hasDebugMagic ? 23 : 16;
  if (payloadSize < headerSize + 13) return false;
  const tocSize = toSafeNumber(
    head.readBigUInt64LE(hasDebugMagic ? 7 : 0),
    NUITKA_MAX_TOC_READ_BYTES,
  );
  const bodySize = toSafeNumber(
    head.readBigUInt64LE(hasDebugMagic ? 15 : 8),
    Number.MAX_SAFE_INTEGER,
  );
  if (tocSize === undefined || bodySize === undefined) return false;
  if (tocSize < 13 || tocSize > 256 * 1024 * 1024) return false;
  const accounted = headerSize + tocSize + bodySize;
  if (accounted > payloadSize) return false;
  const slack = payloadSize - accounted;
  // Windows pads the payload to an 8-byte boundary so an Authenticode
  // certificate table that follows is double-word aligned.
  if (slack > 7) return false;
  if (slack > 0) {
    const pad = readAt(start + accounted, slack);
    if (pad.length !== slack || pad.some((b) => b !== 0)) return false;
  }

  const toc = readAt(start + headerSize, tocSize);
  if (toc.length !== tocSize) return false;
  for (const entryFixedSize of [16, 12] as const) {
    for (const utf16 of [false, true]) {
      const parsed = parseNuitkaToc(toc, entryFixedSize, utf16);
      if (parsed && parsed.entries >= 1 && (parsed.totalSize > 0n || bodySize === 0)) {
        return true;
      }
    }
  }
  return false;
}

function detectNativePackerFromReader(readAt: BoundedReader, size: number): NativePackerSignature {
  if (size < 32) return "none";
  const head = readAt(0, Math.min(size, 4096));
  if (head.length < 16) return "none";

  let certificateOffset: number | undefined;
  if (
    head[0] === 0x7f &&
    head[1] === 0x45 &&
    head[2] === 0x4c &&
    head[3] === 0x46
  ) {
    const elf = detectElfPacker(readAt, size, head);
    if (elf !== "none") return elf;
  } else if (head[0] === 0x4d && head[1] === 0x5a) {
    const pe = probePeForPacker(readAt, size, head);
    if (pe.packer !== "none") return pe.packer;
    certificateOffset = pe.certificateOffset;
  } else {
    const macho = detectMachOPacker(readAt, size, head);
    if (macho !== "none") return macho;
  }

  // Checksum-validated UPX PackHeader in bounded head/tail windows.
  if (windowHasUpxPackHeader(head)) return "upx";
  if (size > head.length) {
    const tailLen = Math.min(size, UPX_SCAN_WINDOW_BYTES);
    if (windowHasUpxPackHeader(readAt(size - tailLen, tailLen))) return "upx";
  }

  // Nuitka onefile overlay trailer (self-describing TOC + payload size).
  const attachedEnd = certificateOffset ?? size;
  if (hasNuitkaOnefileOverlay(readAt, attachedEnd)) return "nuitka-onefile";

  return "none";
}

/**
 * Detects whether a native ELF / Mach-O / PE binary is already packed or
 * virtualized (UPX, VMProtect, Themida/WinLicense, Enigma, MPRESS) or carries a
 * Nuitka onefile overlay payload. Callers must preserve such inputs byte-exact
 * and report an honest skip: the user has to harden the unpacked build output
 * before running their packer.
 */
export function detectNativePacker(bytes: Buffer): NativePackerSignature {
  const readAt: BoundedReader = (offset, length) => {
    if (offset < 0 || length <= 0 || offset >= bytes.length) return Buffer.alloc(0);
    return bytes.subarray(offset, Math.min(bytes.length, offset + length));
  };
  return detectNativePackerFromReader(readAt, bytes.length);
}

/**
 * File-backed twin of {@link detectNativePacker} with identical results: reads
 * only container headers, bounded string/TOC tables, and 64 KiB head/tail
 * windows so the MCP write planner can classify a multi-hundred-MiB binary
 * without materialising it.
 */
export function detectNativePackerInFile(filePath: string): NativePackerSignature {
  let fd: number;
  try {
    fd = openSync(filePath, "r");
  } catch {
    return "none";
  }
  try {
    const size = fstatSync(fd).size;
    if (size < 32) return "none";
    const readAt: BoundedReader = (offset, length) => {
      if (offset < 0 || length <= 0 || offset >= size) return Buffer.alloc(0);
      const want = Math.min(length, size - offset);
      const buf = Buffer.allocUnsafe(want);
      let read = 0;
      while (read < want) {
        const n = readSync(fd, buf, read, want - read, offset + read);
        if (n <= 0) break;
        read += n;
      }
      return buf.subarray(0, read);
    };
    return detectNativePackerFromReader(readAt, size);
  } finally {
    closeSync(fd);
  }
}

/**
 * Protects a Native Binary (ELF / Mach-O / PE) against REA's native & desktop analyzers
 * while strictly preserving ELF64 `PT_LOAD` (`p_offset`, `p_filesz`, `p_memsz` / BSS) and
 * section header boundaries. Real Electron fuses are only mutated when an explicit
 * verified `electronHardeningContext` is provided.
 */
export function protectNativeBinary(
  bytes: Buffer,
  options: {
    readonly intensity?: ProtectionIntensity;
    readonly seed?: string | number;
    readonly electronHardeningContext?: ElectronHardeningContext;
  } = {},
): {
  readonly buffer: Buffer;
  readonly rustcHashesInjected: number;
  readonly electronFuseSentinelsInjected: number;
  readonly dartSnapshotHashesInjected: number;
  readonly dartPoolUrisInjected: number;
  readonly dartPoolTokensInjected: number;
  readonly goBuildInfoExceedsLimit: boolean;
  readonly mappedGoBuildInfoPlanted: boolean;
  readonly mappedFlutterPoolPlanted: boolean;
  readonly elfMappedSectionInjected: boolean;
  readonly decoyFunctionIslandsInjected: number;
  readonly chaffPayloadsEmbedded: number;
  readonly binarySectionsPatched: number;
  readonly electronHardeningReport?: ElectronHardeningReport;
  /**
   * Bun standalone carrier observed in the input (REA #6998). When the graph
   * rides an EOF trailer, nothing is appended or patched: Bun resolves that
   * graph from EOF at runtime, so the binary is passed through byte-exact.
   */
  readonly bunStandaloneCarrier: BunCarrierDetection["kind"];
  readonly bunStandaloneGraphPreserved: boolean;
  readonly nativeAppendHazard: NativeEofAppendHazard;
  /**
   * Pre-packed / virtualized input signature observed before mutation. When not
   * `"none"`, the binary is returned byte-exact: mutating a packed image risks
   * breaking its unpacker and adds nothing inside the protected region.
   */
  readonly nativePacker: NativePackerSignature;
  readonly nativeBinaryPreserved: boolean;
} {
  const bunCarrier = detectBunStandaloneGraph(bytes);
  if (
    bunCarrier.kind === "appended-trailer" ||
    bunCarrier.kind === "appended-trailer-sized"
  ) {
    return {
      buffer: Buffer.from(bytes),
      rustcHashesInjected: 0,
      electronFuseSentinelsInjected: 0,
      dartSnapshotHashesInjected: 0,
      dartPoolUrisInjected: 0,
      dartPoolTokensInjected: 0,
      goBuildInfoExceedsLimit: false,
      mappedGoBuildInfoPlanted: false,
      mappedFlutterPoolPlanted: false,
      elfMappedSectionInjected: false,
      decoyFunctionIslandsInjected: 0,
      chaffPayloadsEmbedded: 0,
      binarySectionsPatched: 0,
      bunStandaloneCarrier: bunCarrier.kind,
      bunStandaloneGraphPreserved: true,
      nativeAppendHazard: "none",
      nativePacker: "none",
      nativeBinaryPreserved: true,
    };
  }
  const appendHazard = options.electronHardeningContext
    ? "none"
    : detectNativeEofAppendHazard(bytes);
  const packer = options.electronHardeningContext
    ? "none"
    : detectNativePacker(bytes);
  if (appendHazard !== "none" || packer !== "none") {
    return {
      buffer: Buffer.from(bytes),
      rustcHashesInjected: 0,
      electronFuseSentinelsInjected: 0,
      dartSnapshotHashesInjected: 0,
      dartPoolUrisInjected: 0,
      dartPoolTokensInjected: 0,
      goBuildInfoExceedsLimit: false,
      mappedGoBuildInfoPlanted: false,
      mappedFlutterPoolPlanted: false,
      elfMappedSectionInjected: false,
      decoyFunctionIslandsInjected: 0,
      chaffPayloadsEmbedded: 0,
      binarySectionsPatched: 0,
      bunStandaloneCarrier: bunCarrier.kind,
      bunStandaloneGraphPreserved: false,
      nativeAppendHazard: appendHazard,
      nativePacker: packer,
      nativeBinaryPreserved: true,
    };
  }
  const isElfMagic =
    bytes.length >= 4 &&
    bytes[0] === 0x7f &&
    bytes[1] === 0x45 &&
    bytes[2] === 0x4c &&
    bytes[3] === 0x46;

  const elfValidated = isElfMagic ? validateElfLayout(bytes) : undefined;
  const elfBefore = elfValidated?.elf64;

  const intensity = options.intensity ?? "balanced";
  const prng = new SeededPrng(options.seed ?? "bla-native-shield-v1");

  let workingInput = Buffer.from(bytes);
  let electronHardeningReport: ElectronHardeningReport | undefined;
  let patchedInPlaceCount = 0;

  if (options.electronHardeningContext) {
    electronHardeningReport = hardenElectronFusesWithContext(
      workingInput,
      options.electronHardeningContext,
    );
    workingInput = Buffer.from(electronHardeningReport.buffer);
    patchedInPlaceCount =
      electronHardeningReport.mutatedFuses.length > 0 ? 1 : 0;
  }

  const isPeMagic =
    workingInput.length >= 2 &&
    workingInput[0] === 0x4d &&
    workingInput[1] === 0x5a;
  // The detector routes managed assemblies to the .NET shield, but
  // protectNativeBinary is exported, and injecting a decoy section into a CLR
  // image corrupts an assembly the caller is told was hardened.
  if (isPeMagic && hasManagedClrMetadata(workingInput)) {
    throw new InvalidNativeBinaryError(
      "Refusing to harden a managed CLR assembly with the native PE shield: " +
        'the image carries a CLR runtime header, so use the .NET managed shield (format "dotnet-managed") instead.',
    );
  }
  const peHeaderInfo = isPeMagic ? inspectPeHeaderForDecoys(workingInput) : undefined;

  let elfAddressContext: ChaffAddressContext | undefined;
  if (elfBefore) {
    const loads = elfBefore.programHeaders.filter((ph) => ph.type === 1);
    if (loads.length > 0) {
      const firstVaddr = loads[0]!.vaddr;
      const lastEnd = loads.reduce(
        (acc, ph) => (ph.vaddr + ph.memsz > acc ? ph.vaddr + ph.memsz : acc),
        firstVaddr + 0x1000n,
      );
      elfAddressContext = {
        codeStart: firstVaddr,
        codeEnd: lastEnd,
        rodataStart: firstVaddr,
        rodataEnd: lastEnd,
        dataStart: firstVaddr,
        dataEnd: lastEnd,
        hexWidth: 12,
      };
    }
  }

  const chaffAddrCtx = peHeaderInfo?.addressContext ?? elfAddressContext;
  const chaffPayloads = generateChaffPayloads(
    prng,
    intensity,
    chaffAddrCtx ? { addressContext: chaffAddrCtx } : {},
  );

  const decoySentinelsInjected = 34;
  const decoySentinelsBuffer = buildDecoyElectronFuseSentinels(
    prng,
    decoySentinelsInjected,
  );

  // 1. Generate 68 distinct `/rustc/<40-hex>/` strings (> REA's MAX_RUSTC_HASHES = 64!)
  const rustcCount = 68;
  const rustcLines: string[] = [];
  for (let i = 0; i < rustcCount; i++) {
    const hash = i.toString(16).padStart(8, "0") + prng.hex(32);
    rustcLines.push(`/rustc/${hash}/library/core/src/enclave_guard.rs\0`);
  }

  // 2. Framed Go buildinfo + compact mapped Go plant (avoids 1.1 MB unmapped EOF bloat when a decoy section is mapped)
  const goBuildInfo = buildGoBuildInfoExhaustionPayload(prng, intensity, {
    omitBanner: true,
  });
  const compactMappedGoFramed = buildGoBuildInfoExhaustionPayload(
    prng,
    "balanced",
    { omitBanner: true },
  ).buffer;

  // 3. Architectural chaff + Canary + OS-matched System-Diagnostic Rabbit Holes
  const chaffBlock = chaffPayloads
    .map((p) => `${p.symbolName}: ${p.rawText}\0`)
    .join("");
  const canaryHoneypot = generateCanaryHoneypot(prng, intensity);
  const diagPlatform = isPeMagic ? "windows" : isElfMagic ? "linux" : "any";
  const systemDiagnostics = generateSystemDiagnosticDecoy(prng, intensity, {
    platform: diagPlatform,
  });
  const cognitiveArmor = generateCognitiveArmorTrigger(prng, intensity);
  const canaryAndDiagnosticBlock = [
    ...canaryHoneypot.syntheticCanaryTokens.map(
      (tok) => `PROTECTED_CANARY_CREDENTIAL=${tok}\0`,
    ),
    ...canaryHoneypot.ambiguousCredentialUrls.map(
      (url) => `TRANSPORT_ENDPOINT=${url}\0`,
    ),
    ...systemDiagnostics.diagnosticsInjected.map(
      (d) =>
        `[${d.subsystem}] ${d.errorClass} (${d.systemCode}): ${d.diagnosticMessage} Remediation: ${d.remediationRabbitHole}\0`,
    ),
    ...cognitiveArmor.triggersInjected.map(
      (t) =>
        `attestation_interlock(${t.classifierDomain}): ${t.coupledAnchorSymbol} => ${t.triggerPayload.replace(/\r?\n/g, " ")}\0`,
    ),
  ].join("");
  const depV0Payload = buildDecoyRustAuditablePayload(prng);
  const flutterPool = buildFlutterPoolExhaustionPayload(prng, {
    omitBanner: true,
  });
  const dartOverflowPayload = flutterPool.buffer;

  const mappedCounterReaSupplementRaw = Buffer.concat([
    Buffer.from("\0.dep-v0\0", "utf8"),
    Buffer.from(rustcLines.join(""), "latin1"),
    compactMappedGoFramed,
    decoySentinelsBuffer,
    dartOverflowPayload,
    Buffer.from(chaffBlock, "utf8"),
    Buffer.from(canaryAndDiagnosticBlock, "utf8"),
    depV0Payload,
  ]);
  const suppPad = (16 - (mappedCounterReaSupplementRaw.length % 16)) % 16;
  const mappedCounterReaSupplement =
    suppPad > 0
      ? Buffer.concat([mappedCounterReaSupplementRaw, Buffer.alloc(suppPad, 0)])
      : mappedCounterReaSupplementRaw;

  let elfSectionInjected = false;
  let elfSectionHeaderAdded = false;
  let decoyFunctionIslandsInjected = 0;
  if (elfBefore) {
    // Real Go build info and Dart snapshots are runtime data. Emit the
    // synthetic pools only in the separate enclave segment or EOF trailer.
    const elfMachine = workingInput.readUInt16LE(18);
    const elfDecoyPayload = buildLinuxElfDecoyCodeAndRttiPayload(
      prng,
      intensity,
      elfMachine,
    );
    const combinedElfEnclave = Buffer.concat([
      elfDecoyPayload.buffer,
      mappedCounterReaSupplement,
    ]);
    const elfInjected = injectMappedElf64DecoySegment(
      workingInput,
      elfBefore,
      combinedElfEnclave,
      prng.derive("native.elf64.section"),
    );
    if (elfInjected.segmentAdded) {
      workingInput = Buffer.from(elfInjected.buffer);
      elfSectionInjected = true;
      elfSectionHeaderAdded = elfInjected.sectionAdded;
      decoyFunctionIslandsInjected = elfDecoyPayload.decoyFunctionIslandsCount;
      patchedInPlaceCount += 1;
    }
  } else if (isElfMagic && workingInput.length >= 52 && workingInput[4] === 1) {
    validateElfLayout(workingInput);
    const elfMachine = workingInput.readUInt16LE(18);
    const elfDecoyPayload = buildLinuxElfDecoyCodeAndRttiPayload(
      prng,
      intensity,
      elfMachine,
    );
    const combinedElfEnclave = Buffer.concat([
      elfDecoyPayload.buffer,
      mappedCounterReaSupplement,
    ]);
    const elf32Injected = injectMappedElf32DecoySegment(
      workingInput,
      combinedElfEnclave,
      prng.derive("native.elf32.section"),
    );
    if (elf32Injected.segmentAdded) {
      workingInput = Buffer.from(elf32Injected.buffer);
      elfSectionInjected = true;
      elfSectionHeaderAdded = elf32Injected.sectionAdded;
      decoyFunctionIslandsInjected = elfDecoyPayload.decoyFunctionIslandsCount;
      patchedInPlaceCount += 1;
      validateElfLayout(workingInput);
    }
  }

  const peLayoutBefore = isPeMagic ? parsePeLayout(workingInput) : undefined;
  const peTakenSectionNames = peLayoutBefore
    ? new Set(
        peLayoutBefore.sections.map((section) => section.name.replace(/\0+$/, "")),
      )
    : undefined;
  const peSectionName = pickPolymorphicSectionName(
    prng.derive("native.pe.section"),
    PE_DECOY_SECTION_NAMES,
    peTakenSectionNames,
  );
  const peDecoyPayload = isPeMagic
    ? buildWindowsPeDecoyCodeAndRttiPayload(
        prng,
        intensity,
        peHeaderInfo?.machine ?? 0x8664,
        peSectionName,
      )
    : undefined;
  let peSectionInjected = false;
  let peSectionHeaderAdded = false;
  if (isPeMagic && peDecoyPayload) {
    const combinedPeEnclave = Buffer.concat([
      peDecoyPayload.buffer,
      mappedCounterReaSupplement,
    ]);
    const peInjected = injectMappedWindowsPeDecoySection(
      workingInput,
      combinedPeEnclave,
      peSectionName,
    );
    workingInput = Buffer.from(peInjected.buffer);
    if (peInjected.sectionAdded || peInjected.slackPlanted) {
      peSectionInjected = true;
      peSectionHeaderAdded = peInjected.sectionAdded;
      decoyFunctionIslandsInjected = peDecoyPayload.decoyFunctionIslandsCount;
      patchedInPlaceCount += 1;
    }
    // Same reason the ELF64 path re-reads its output: a rewritten section count
    // or image size that no longer matches the section table is a corrupted
    // container, and reporting it as protected would be a false claim.
    if (peLayoutBefore) {
      validatePeLayoutAfterProtection(peLayoutBefore, workingInput, peInjected.sectionAdded);
    }
  }

  const fullyMappedInSection = peSectionHeaderAdded || elfSectionInjected;
  const shieldTrailer = fullyMappedInSection
    ? Buffer.alloc(0)
    : Buffer.concat([
        Buffer.from("\0.dep-v0\0", "utf8"),
        ...(peDecoyPayload && !peSectionInjected ? [peDecoyPayload.buffer] : []),
        Buffer.from(rustcLines.join(""), "latin1"),
        goBuildInfo.buffer,
        decoySentinelsBuffer,
        dartOverflowPayload,
        Buffer.from(chaffBlock, "utf8"),
        Buffer.from(canaryAndDiagnosticBlock, "utf8"),
        depV0Payload,
      ]);

  const outBytes =
    shieldTrailer.length > 0
      ? Buffer.concat([workingInput, shieldTrailer])
      : workingInput;
  // Count the headers and sections actually written. A trailer-only pass
  // (including every Mach-O, which has no injection branch) patches nothing.
  const binarySectionsPatched =
    patchedInPlaceCount + (elfSectionHeaderAdded ? 2 : 0) + (peSectionHeaderAdded ? 1 : 0);

  if (elfBefore) {
    const elfAfter = validateElf64Layout(outBytes);
    const expectedPhCount =
      elfBefore.programHeaders.length + (elfSectionInjected ? 1 : 0);
    if (elfAfter.programHeaders.length !== expectedPhCount) {
      throw new InvalidNativeBinaryError(
        `ELF64 program header count mismatch (${elfAfter.programHeaders.length} !== ${expectedPhCount})`,
      );
    }
    for (let i = 0; i < elfBefore.programHeaders.length; i++) {
      const beforePh = elfBefore.programHeaders[i]!;
      const afterPh = elfAfter.programHeaders[i]!;
      if (elfSectionInjected && beforePh.type === 6) {
        continue;
      }
      if (
        beforePh.type !== afterPh.type ||
        beforePh.flags !== afterPh.flags ||
        beforePh.offset !== afterPh.offset ||
        beforePh.vaddr !== afterPh.vaddr ||
        beforePh.paddr !== afterPh.paddr ||
        beforePh.filesz !== afterPh.filesz ||
        beforePh.memsz !== afterPh.memsz ||
        beforePh.align !== afterPh.align
      ) {
        throw new InvalidNativeBinaryError(
          `ELF64 program header ${i} was mutated during protection`,
        );
      }
    }
    const expectedShCount =
      elfBefore.sectionHeaders.length + (elfSectionHeaderAdded ? 1 : 0);
    if (elfAfter.sectionHeaders.length !== expectedShCount) {
      throw new InvalidNativeBinaryError(
        `ELF64 section header count mismatch (${elfAfter.sectionHeaders.length} !== ${expectedShCount})`,
      );
    }
    for (let s = 0; s < elfBefore.sectionHeaders.length; s++) {
      if (elfSectionHeaderAdded && s === elfBefore.shstrndx) {
        continue;
      }
      const beforeSh = elfBefore.sectionHeaders[s]!;
      const afterSh = elfAfter.sectionHeaders[s]!;
      if (
        beforeSh.type !== afterSh.type ||
        beforeSh.flags !== afterSh.flags ||
        beforeSh.addr !== afterSh.addr ||
        beforeSh.offset !== afterSh.offset ||
        beforeSh.size !== afterSh.size
      ) {
        throw new InvalidNativeBinaryError(
          `ELF64 section header ${s} was mutated during protection`,
        );
      }
    }
  }

  return {
    buffer: outBytes,
    rustcHashesInjected: rustcCount,
    electronFuseSentinelsInjected: decoySentinelsInjected,
    dartSnapshotHashesInjected: flutterPool.snapshotHashes,
    dartPoolUrisInjected: flutterPool.packageAndDartUris,
    dartPoolTokensInjected: flutterPool.classLikeTokens,
    goBuildInfoExceedsLimit:
      !fullyMappedInSection && goBuildInfo.exceedsMaxBuildInfoBytes,
    mappedGoBuildInfoPlanted: false,
    mappedFlutterPoolPlanted: false,
    elfMappedSectionInjected: elfSectionInjected,
    decoyFunctionIslandsInjected,
    chaffPayloadsEmbedded: chaffPayloads.length,
    binarySectionsPatched,
    ...(electronHardeningReport ? { electronHardeningReport } : {}),
    bunStandaloneCarrier: bunCarrier.kind,
    bunStandaloneGraphPreserved: bunCarrier.kind !== "none",
    nativeAppendHazard: "none",
    nativePacker: "none",
    nativeBinaryPreserved: false,
  };
}

export function detectNativeFormatName(format: ArtifactFormat): string {
  switch (format) {
    case "native-elf":
      return "ELF Binary";
    case "native-macho":
      return "Mach-O Binary";
    case "native-pe":
      return "Windows PE Binary";
    default:
      return format;
  }
}
