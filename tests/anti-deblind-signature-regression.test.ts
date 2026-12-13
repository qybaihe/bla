import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import {
  FORBIDDEN_SIGNATURES,
  INVARIANCE_POOLS,
  deadMatchers,
  scanBuilds,
} from "../scripts/deblind/signatures.mjs";
import { SAMPLES, SEEDS } from "../scripts/deblind/harness.mjs";

/**
 * Consolidated anti static de-blinding regression.
 *
 * The per-layer anti-deblind suites (decoy-scrub, runtime-decoy, digest-mix,
 * honey-sourcemap, comment-scramble) each pin ONE shield against ONE adversary
 * matcher. This suite is the holistic gate: it hardens representative samples
 * end-to-end across seeds and runs the ENTIRE competitor-matcher catalogue
 * (`scripts/deblind/signatures.mjs`, shared with the periodic
 * `npm run verify:deblind` report) over the full output. If any known
 * LASIK / ReClarity / anti-bla fixed signature creeps back in — or a seed-
 * derived bait pool collapses back to a build-fixed literal — this fails in one
 * place, with the offending artifact named.
 *
 * It evaluates the adversary's detection RULES statically; it never downloads
 * or runs the adversary tools.
 */

type Build = { sample: string; seed: string; files: { path: string; content: string }[] };

function hardenCorpus(): Build[] {
  const builds: Build[] = [];
  for (const sample of SAMPLES) {
    for (const seed of SEEDS) {
      const dir = mkdtempSync(join(tmpdir(), "bla-deblind-reg-"));
      const input = join(dir, sample.name);
      const output = join(dir, `shielded-${sample.name}`);
      writeFileSync(input, sample.source, "utf8");
      const emitted: string[] = [];
      protectTarget(
        {
          inputPath: input,
          outputPath: output,
          intensity: "bankrupt",
          seed,
          honeySourceMaps: true,
          runtimeDeception: true,
        },
        (p) => emitted.push(p),
      );
      const files: { path: string; content: string }[] = [];
      for (const p of emitted.length > 0 ? emitted : [output]) {
        try {
          files.push({ path: p, content: readFileSync(p, "utf8") });
        } catch {
          /* binary artifact — the de-blind scan is text-only */
        }
      }
      builds.push({ sample: sample.name, seed, files });
      rmSync(dir, { recursive: true, force: true });
    }
  }
  return builds;
}

describe("anti static de-blinding: full competitor-signature catalogue is evaded", () => {
  const corpus = hardenCorpus();

  it("hardens a non-trivial multi-seed corpus to scan", () => {
    expect(corpus.length).toBeGreaterThan(SEEDS.length); // more than one sample × seeds
    expect(corpus.some((b) => b.files.some((f) => f.content.length > 200))).toBe(true);
  });

  it("has no dead (no-op) matcher — every signature still fires on its own fixture", () => {
    // Guards against a matcher silently rotting into a no-op, which would make
    // the whole gate pass vacuously.
    expect(deadMatchers()).toEqual([]);
  });

  it("fires zero known competitor static de-blinding signatures on hardened output", () => {
    const { forbidden, invariance } = scanBuilds(corpus);
    const forbiddenSummary = forbidden.map(
      (f) =>
        `${f.signature.id}: ${f.hits
          .map((h) => `${h.path.split("/").pop()} [${h.offenders.slice(0, 3).join(", ")}]`)
          .join("; ")}`,
    );
    const invarianceSummary = invariance.map(
      (i) => `${i.pool.id}: build-fixed ${i.invariantLiterals.join(", ")}`,
    );
    const summary = [...forbiddenSummary, ...invarianceSummary];
    expect(summary, `de-blinding signatures fired:\n${summary.join("\n")}`).toEqual([]);
  });

  // One explicit assertion per forbidden signature, so a failure names the layer.
  for (const sig of FORBIDDEN_SIGNATURES) {
    it(`evades: ${sig.id} (${sig.tool})`, () => {
      const hits = scanBuilds(corpus).bySignature[sig.id] ?? [];
      const detail = hits
        .map((h) => `${h.path.split("/").pop()}: ${h.offenders.slice(0, 4).join(", ")}`)
        .join("\n");
      expect(hits, `${sig.describe}\n${detail}`).toEqual([]);
    });
  }

  // One explicit assertion per invariance pool.
  for (const pool of INVARIANCE_POOLS) {
    it(`varies across builds: ${pool.id} (${pool.tool})`, () => {
      const bad =
        scanBuilds(corpus).invariance.find((i) => i.pool.id === pool.id)?.invariantLiterals ?? [];
      expect(bad, `${pool.describe}\nbuild-fixed literals: ${bad.join(", ")}`).toEqual([]);
    });
  }
});
