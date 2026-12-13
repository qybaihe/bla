/**
 * Produces a BLA-hardened corpus for the static de-blinding regression.
 *
 * Hardens representative samples end-to-end through the real pipeline
 * (`protectTarget`, bankrupt intensity, honey source maps + runtime deception
 * on) across several seeds, and returns every emitted file so the signature
 * catalogue can scan the whole output — not just one layer in isolation.
 *
 * Imports BLA from `dist/`, so `npm run build` must have run first. The
 * standalone verifier (`verify.mjs`) builds automatically when `dist` is stale;
 * the vitest regression imports source directly and does not use this module.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const BLA_ROOT = resolve(__dirname, "..", "..");
const DIST_INDEX = join(BLA_ROOT, "dist", "index.js");

/** Realistic samples that exercise string encryption, the deception/exhaustion
 * suites, the runtime shield, cognitive armor and honey source maps. */
const SAMPLES = [
  {
    name: "billing.cjs",
    source: [
      '"use strict";',
      'const LICENSE_SECRET = "FLAG{sovereign_vault_master_key_42}";',
      'const API_TOKEN = "7f3a9c2e1b8d4f6a0e5c9b7d3a1f8e6c";',
      "function computeEntitlement(accountId, seats) {",
      "  const base = (accountId * 31 + seats * 17) >>> 0;",
      "  return (base ^ 0x5a5a1234) >>> 0;",
      "}",
      'function unlock(key) { return key === "DemoKey!" ? LICENSE_SECRET : API_TOKEN; }',
      "module.exports = { computeEntitlement, unlock };",
      "",
    ].join("\n"),
  },
  {
    name: "entitlements.mjs",
    source: [
      'const VAULT_KEY = "sk-live-9d2f7a1c0b6e4583aa21cc77be40d915";',
      "export function tier(seats) {",
      "  if (seats > 100) return 'enterprise';",
      "  if (seats > 10) return 'team';",
      "  return 'solo';",
      "}",
      "export function sign(payload) {",
      "  let h = 0; for (const c of (payload + VAULT_KEY)) h = (h * 33 + c.charCodeAt(0)) >>> 0;",
      "  return h.toString(16);",
      "}",
      "",
    ].join("\n"),
  },
];

const SEEDS = ["deblind-regress-0", "deblind-regress-1", "deblind-regress-2", "deblind-regress-3"];

/** Build the hardened corpus. Returns [{ label, seed, sample, files: [{path, content}] }]. */
export async function buildHardenedCorpus() {
  const mod = await import(DIST_INDEX);
  const protectTarget = mod.protectTarget;
  if (typeof protectTarget !== "function") {
    throw new Error("dist/index.js does not export protectTarget — run `npm run build`.");
  }

  const stateDir = mkdtempSync(join(tmpdir(), "bla-deblind-state-"));
  const prevStateDir = process.env.BLA_STATE_DIR;
  process.env.BLA_STATE_DIR = stateDir;
  const corpus = [];
  try {
    for (const sample of SAMPLES) {
      for (const seed of SEEDS) {
        const dir = mkdtempSync(join(tmpdir(), "bla-deblind-"));
        const input = join(dir, sample.name);
        const output = join(dir, sample.name.replace(/\.(c|m)?js$/, ".shielded.$1js").replace("..", "."));
        writeFileSync(input, sample.source, "utf8");

        const emitted = [];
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

        const files = [];
        for (const p of emitted.length > 0 ? emitted : [output]) {
          try {
            files.push({ path: p, content: readFileSync(p, "utf8") });
          } catch {
            /* non-text / binary artifact — skip; de-blind scan is text-only */
          }
        }
        corpus.push({ label: `${sample.name}@${seed}`, seed, sample: sample.name, files });
        rmSync(dir, { recursive: true, force: true });
      }
    }
  } finally {
    if (prevStateDir === undefined) delete process.env.BLA_STATE_DIR;
    else process.env.BLA_STATE_DIR = prevStateDir;
    rmSync(stateDir, { recursive: true, force: true });
  }
  return corpus;
}

export { SAMPLES, SEEDS, DIST_INDEX, BLA_ROOT };
