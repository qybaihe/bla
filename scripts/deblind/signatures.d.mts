/** Type declarations for the de-blinding signature catalogue (see signatures.mjs). */

export interface CorpusFile {
  readonly path: string;
  readonly content: string;
}

export interface HardenedBuild {
  readonly sample: string;
  readonly seed: string;
  readonly files: readonly CorpusFile[];
}

export interface SignatureHit {
  readonly path: string;
  readonly seed: string;
  readonly offenders: readonly string[];
}

export interface ForbiddenSignature {
  readonly id: string;
  readonly tool: string;
  readonly source: string;
  readonly scope: "code" | "sourcemap";
  readonly describe: string;
  readonly fixture: string;
  match(text: string): string[];
}

export interface InvariancePool {
  readonly id: string;
  readonly tool: string;
  readonly source: string;
  readonly describe: string;
  readonly literals: readonly string[];
}

export interface RetainedTripwire {
  readonly id: string;
  readonly describe: string;
  match(text: string): string[];
}

export interface TripwireHit {
  readonly path: string;
  readonly seed: string;
  readonly found: readonly string[];
}

export interface ScanResult {
  readonly forbidden: { signature: ForbiddenSignature; hits: SignatureHit[] }[];
  readonly bySignature: Record<string, SignatureHit[]>;
  readonly invariance: { pool: InvariancePool; invariantLiterals: string[] }[];
  readonly tripwires: Record<string, TripwireHit[]>;
}

export declare const CANARY_GUID: string;
export declare const DECOY_STEMS: string[];
export declare const FORBIDDEN_SIGNATURES: ForbiddenSignature[];
export declare const INVARIANCE_POOLS: InvariancePool[];
export declare const RETAINED_TRIPWIRES: RetainedTripwire[];

export declare function topLevelBindingNames(code: string): string[];
export declare function extractSourceMaps(path: string, content: string): string[];
export declare function scanBuilds(builds: readonly HardenedBuild[]): ScanResult;
export declare function deadMatchers(): string[];
