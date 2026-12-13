import { SeededPrng } from "../../core/prng.js";
import { realisticIdentifier } from "../../core/identifiers.js";

/**
 * Shared seed-derived decoy vocabulary + structural recognizers for BLA's
 * append-trailer format shields (GPU PTX, UF2 firmware, Erlang BEAM, libpcap
 * capture).
 *
 * These shields used to embed a byte-stable `[BLA-<FORMAT>-SHIELD]` marker plus
 * fixed decoy-symbol stems (`bla_tarpit_kernel_`, `bla_tarpit_atom_`, the
 * `X-BLA-Nested-` HTTP header, the `Bla0`/`Bla1` BEAM chunk names). LASIK-class
 * static de-blinding strippers locate and excise the shield by exactly those
 * literals. Every recognizable literal is now seed-derived from a plausible
 * pool, so no fixed matcher fires.
 *
 * BLA's own auditor / `inspect*` functions must still classify the result as a
 * decoy without knowing the build seed, so recognition moved to STRUCTURE:
 * the injected decoys are structurally distinctive in a way that is intrinsic
 * to the exhaustion they create and that real artifacts of the format never
 * exhibit (≥8 boilerplate single-`u64`-param PTX kernels whose body references
 * `<name>_param_0`; ≥3 UF2 not-main-flash comment blocks carrying a
 * `key=<long-hex>` nonce line; many non-standard BEAM IFF chunks past the
 * default chunk budget; HTTP requests carrying a dense run of long-hex custom
 * headers and DNS queries with an abnormally deep QNAME). Generators and the
 * structural predicates they must satisfy live together here so they cannot
 * drift apart.
 */

/* ------------------------------------------------------------------ *
 * Decorative banners & decoy symbol stems (no fixed BLA literal)
 * ------------------------------------------------------------------ */

const BANNER_TOPICS = [
  "profile-guided stub",
  "toolchain cache map",
  "relocation provenance",
  "coverage probe table",
  "link-time budget",
  "symbol residency map",
  "build attestation note",
  "instrumentation anchor",
  "pgo dispatch trampoline",
  "sanitizer shadow note",
] as const;

/**
 * A plausible, per-build build/diagnostic banner line (no `BLA` token). The
 * caller wraps it in the target format's own comment / record syntax. Varies
 * per seed so no single banner literal survives across builds.
 */
export function deriveShieldBannerComment(prng: SeededPrng): string {
  return `${prng.pick(BANNER_TOPICS)} rev ${prng.hex(8)}`;
}

/**
 * A realistic snake_case stem for a decoy symbol family (decoy PTX kernels,
 * BEAM atoms, …). Statistically indistinguishable from ordinary application
 * identifiers — never a `bla_`/`tarpit` prefix.
 */
export function deriveDecoyStem(prng: SeededPrng, hint?: string): string {
  return realisticIdentifier(prng, { style: "snake", entropy: 3, ...(hint ? { hint } : {}) });
}

/* ------------------------------------------------------------------ *
 * UF2: key=<long-hex> nonce line
 * ------------------------------------------------------------------ */

const NONCE_KEYS = ["nonce", "seqid", "token", "tag", "cookie", "salt", "epoch"] as const;

/** Seed-derive the key used for the decoy block's high-entropy nonce line. */
export function deriveNonceKey(prng: SeededPrng): string {
  return prng.pick(NONCE_KEYS);
}

/**
 * Matches a `key=<>=12 hex chars>` line as emitted into a UF2 decoy block. The
 * key is any short lowercase token so recognition does not depend on the
 * seed-chosen key; the long hex run is the seed-independent structural tell.
 */
export const DECOY_NONCE_LINE_RE = /(?:^|\n)[a-z]{2,8}=[0-9a-f]{12,}(?:\n|$)/;

/* ------------------------------------------------------------------ *
 * BEAM: non-standard IFF chunk names
 * ------------------------------------------------------------------ */

/**
 * The four-character chunk names a real OTP BEAM module uses. BLA pushes the
 * chunk count far past REA's default `max_chunks` (64) with extra chunks; the
 * structural tell is a BEAM container carrying many chunks whose names are not
 * in this set, which a genuine module never does.
 */
export const STANDARD_BEAM_CHUNK_NAMES: ReadonlySet<string> = new Set([
  "AtU8", "Atom", "Code", "StrT", "ImpT", "ExpT", "FunT", "LitT", "LocT",
  "Attr", "CInf", "Dbgi", "Docs", "Line", "Type", "Meta", "ExCk", "ExDc",
  "Abst", "Trac",
]);

export function isNonStandardBeamChunkName(name: string): boolean {
  return !STANDARD_BEAM_CHUNK_NAMES.has(name);
}

const BEAM_DECOY_CHUNK_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ";

/**
 * A plausible-looking custom four-character IFF chunk name that is NOT a
 * standard BEAM chunk (so the structural recognizer still counts it) and
 * carries no `Bla` tell. Uniqueness across a build is the caller's concern via
 * `used`.
 */
export function deriveBeamDecoyChunkName(prng: SeededPrng, used: ReadonlySet<string>): string {
  for (let attempt = 0; attempt < 64; attempt++) {
    let name = "";
    for (let i = 0; i < 4; i++) name += BEAM_DECOY_CHUNK_ALPHABET[prng.nextInt(0, BEAM_DECOY_CHUNK_ALPHABET.length - 1)]!;
    if (!STANDARD_BEAM_CHUNK_NAMES.has(name) && !used.has(name)) return name;
  }
  // Deterministic fallback keyed off the prng so a build never loops forever.
  return `Z${prng.hex(3).toUpperCase().slice(0, 3)}`;
}

/* ------------------------------------------------------------------ *
 * PCAP: HTTP decoy requests + deep DNS QNAME
 * ------------------------------------------------------------------ */

const HTTP_METHODS = ["GET", "POST", "PUT", "HEAD"] as const;
const HTTP_PATH_SEGMENTS = [
  "api", "v1", "v2", "internal", "sync", "telemetry", "assets", "session",
  "metrics", "ingest", "queue", "cache", "edge", "region",
] as const;
const HTTP_HOST_LABELS = [
  "svc", "edge", "api", "internal", "gateway", "mesh", "cache", "region",
] as const;
const HTTP_HOST_TLDS = ["internal", "local", "svc", "corp", "lan"] as const;
const HTTP_PRODUCTS = [
  "Mozilla/5.0", "okhttp/4.12.0", "curl/8.7.1", "Go-http-client/2.0",
  "python-requests/2.32.3", "node-fetch/3.3.2",
] as const;
const HTTP_HEADER_WORDS = [
  "Trace", "Span", "Correlation", "Session", "Shard", "Nonce", "Checksum",
  "Segment", "Chunk", "Region", "Lease", "Token",
] as const;

export interface HttpDecoyVocab {
  readonly method: string;
  readonly path: string;
  readonly host: string;
  readonly product: string;
  /** Prefix for the dense run of custom long-hex headers (`X-<Word>-<n>`). */
  readonly headerName: (index: number) => string;
}

/** Seed-derive a plausible HTTP request shape for a decoy packet. */
export function deriveHttpDecoyVocab(prng: SeededPrng): HttpDecoyVocab {
  const method = prng.pick(HTTP_METHODS);
  const depth = prng.nextInt(2, 4);
  const segs: string[] = [];
  for (let i = 0; i < depth; i++) segs.push(prng.pick(HTTP_PATH_SEGMENTS));
  segs.push(prng.hex(6));
  const path = `/${segs.join("/")}`;
  const host = `${prng.pick(HTTP_HOST_LABELS)}-${prng.hex(4)}.${prng.pick(HTTP_HOST_TLDS)}`;
  const product = prng.pick(HTTP_PRODUCTS);
  const word1 = prng.pick(HTTP_HEADER_WORDS);
  const word2 = prng.pick(HTTP_HEADER_WORDS);
  return {
    method,
    path,
    host,
    product,
    headerName: (index: number) => `X-${word1}-${word2}-${index}`,
  };
}

/** A custom header line carrying a long hex value (`Some-Header: <>=40 hex>`). */
const HTTP_HEX_HEADER_RE = /^[A-Za-z][A-Za-z0-9-]*:[ \t]*[0-9a-f]{40,}\r?$/gm;

/**
 * Structurally recognize a decoy HTTP request payload: an HTTP request line
 * followed by a dense run (>=8) of custom headers whose values are long hex
 * blobs. Real HTTP traffic essentially never carries 8+ such headers, and this
 * check depends on no seed-chosen literal.
 */
export function looksLikeDecoyHttpRequest(payloadText: string): boolean {
  if (!/^[A-Z]+ \S+ HTTP\/1\.[01]\r?\n/.test(payloadText)) return false;
  const matches = payloadText.match(HTTP_HEX_HEADER_RE);
  return (matches?.length ?? 0) >= 8;
}
