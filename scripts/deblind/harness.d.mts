/** Type declarations for the de-blinding corpus harness (see harness.mjs). */
import type { HardenedBuild } from "./signatures.d.mts";

export interface DeblindSample {
  readonly name: string;
  readonly source: string;
}

export declare const SAMPLES: DeblindSample[];
export declare const SEEDS: string[];
export declare const DIST_INDEX: string;
export declare const BLA_ROOT: string;

export declare function buildHardenedCorpus(): Promise<HardenedBuild[]>;
