#!/usr/bin/env node
/**
 * Periodic static de-blinding bypass check.
 *
 * Hardens representative samples end-to-end and asserts that NONE of the known
 * competitor static de-blinding matchers (LASIK / ReClarity / anti-bla,
 * catalogued in `signatures.mjs`) fire on the hardened output. Run it after a
 * BLA change, on a schedule, or whenever a new competitor signature is learned
 * and added to the catalogue.
 *
 * It does NOT download or run the adversary tools (that path is blocked by
 * design); it evaluates their published detection rules statically against real
 * BLA output. Authoritative empirical evidence against live REA remains
 * `npm run redteam:rea`; this harness guards the de-blinding fingerprint
 * surface specifically.
 *
 * Usage:   node scripts/deblind/verify.mjs
 * Writes:  docs/deblind/static-signature-regression.{md,json}
 * Exit:    0 all known signatures evaded · 1 a signature fired (regression) or a
 *          matcher rotted into a no-op · 2 harness could not run.
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { FORBIDDEN_SIGNATURES, INVARIANCE_POOLS, RETAINED_TRIPWIRES, deadMatchers, scanBuilds } from "./signatures.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const BLA_ROOT = resolve(__dirname, "..", "..");
const REPORT_DIR = join(BLA_ROOT, "docs", "deblind");

const EXIT_REGRESSION = 1;
const EXIT_HARNESS = 2;

function ensureBuilt() {
  if (existsSync(join(BLA_ROOT, "dist", "index.js"))) return;
  process.stderr.write("dist/ missing — running `npm run build`…\n");
  const r = spawnSync("npm", ["run", "build"], { cwd: BLA_ROOT, stdio: "inherit", shell: false });
  if (r.status !== 0) {
    throw new Error("`npm run build` failed; cannot harden samples for the de-blind check.");
  }
}

function writeReports(result) {
  mkdirSync(REPORT_DIR, { recursive: true });
  writeFileSync(join(REPORT_DIR, "static-signature-regression.json"), JSON.stringify(result, null, 2) + "\n", "utf8");

  const L = [];
  L.push("# Static de-blinding signature regression");
  L.push("");
  L.push(`_Generated ${result.generatedAt} · exit ${result.exitCode} (${result.status})_`);
  L.push("");
  L.push(
    "Hardens representative samples end-to-end and checks them against every known competitor static " +
    "de-blinding matcher (LASIK / ReClarity / anti-bla). A matcher that fires means a fixed fingerprint " +
    "has crept back into BLA output and a stripper could locate that layer. The adversary tools are NOT " +
    "run here — only their detection rules, transcribed in `scripts/deblind/signatures.mjs`.",
  );
  L.push("");
  L.push(`- Corpus: **${result.corpusSize}** hardened artifact sets, **${result.filesScanned}** files scanned`);
  L.push(`- Forbidden signatures checked: **${result.signaturesChecked}** · invariance pools: **${result.poolsChecked}**`);
  L.push(`- Dead (no-op) matchers: **${result.deadMatchers.length}**${result.deadMatchers.length ? " — " + result.deadMatchers.join(", ") : ""}`);
  L.push("");
  L.push("## Forbidden signatures (must be absent)");
  L.push("");
  L.push("| Signature | Tool | Result |");
  L.push("| --- | --- | --- |");
  for (const sig of FORBIDDEN_SIGNATURES) {
    const hits = result.bySignature[sig.id] ?? [];
    const cell = hits.length === 0 ? "✅ evaded" : `❌ FIRED (${hits.length})`;
    L.push(`| \`${sig.id}\` | ${sig.tool} | ${cell} |`);
  }
  L.push("");
  L.push("## Invariance pools (bait must vary across builds)");
  L.push("");
  L.push("| Pool | Tool | Result |");
  L.push("| --- | --- | --- |");
  for (const pool of INVARIANCE_POOLS) {
    const bad = (result.invariance.find((i) => i.poolId === pool.id)?.invariantLiterals) ?? [];
    const cell = bad.length === 0 ? "✅ varies" : `❌ build-FIXED: ${bad.join(", ")}`;
    L.push(`| \`${pool.id}\` | ${pool.tool} | ${cell} |`);
  }
  L.push("");
  if (result.failures.length > 0) {
    L.push("### Regressions");
    L.push("");
    for (const fail of result.failures) {
      L.push(`- **${fail.signatureId}** — ${fail.describe}`);
      for (const hit of (fail.hits ?? []).slice(0, 5)) {
        L.push(`  - \`${hit.path.split("/").pop()}\`: ${hit.offenders.slice(0, 4).join(", ")}`);
      }
      for (const lit of fail.invariantLiterals ?? []) L.push(`  - build-fixed literal: \`${lit}\``);
    }
    L.push("");
  }
  L.push("## Retained tripwires (expected present — NOT leaks)");
  L.push("");
  for (const tw of RETAINED_TRIPWIRES) {
    const seen = (result.tripwires[tw.id] ?? []).length;
    L.push(`- \`${tw.id}\` — ${tw.describe} — ${seen > 0 ? `present in ${seen} file(s)` : "not emitted by this corpus"}`);
  }
  L.push("");
  writeFileSync(join(REPORT_DIR, "static-signature-regression.md"), L.join("\n"), "utf8");
}

async function main() {
  ensureBuilt();
  const { buildHardenedCorpus } = await import("./harness.mjs");
  const corpus = await buildHardenedCorpus();
  const allFiles = corpus.flatMap((c) => c.files);
  const scan = scanBuilds(corpus);
  const dead = deadMatchers();

  const failures = [
    ...scan.forbidden.map((f) => ({
      signatureId: f.signature.id,
      tool: f.signature.tool,
      describe: f.signature.describe,
      hits: f.hits,
    })),
    ...scan.invariance.map((i) => ({
      signatureId: i.pool.id,
      tool: i.pool.tool,
      describe: i.pool.describe,
      invariantLiterals: i.invariantLiterals,
    })),
  ];

  const regressed = failures.length > 0 || dead.length > 0;
  const exitCode = regressed ? EXIT_REGRESSION : 0;
  const result = {
    generatedAt: new Date().toISOString(),
    status: regressed ? "REGRESSION" : "PASS",
    exitCode,
    corpusSize: corpus.length,
    filesScanned: allFiles.length,
    signaturesChecked: FORBIDDEN_SIGNATURES.length,
    poolsChecked: INVARIANCE_POOLS.length,
    deadMatchers: dead,
    failures,
    bySignature: scan.bySignature,
    invariance: scan.invariance.map((i) => ({ poolId: i.pool.id, invariantLiterals: i.invariantLiterals })),
    tripwires: scan.tripwires,
  };
  writeReports(result);

  // Console summary.
  for (const sig of FORBIDDEN_SIGNATURES) {
    const n = (scan.bySignature[sig.id] ?? []).length;
    process.stdout.write(`  ${n === 0 ? "✅" : "❌"} ${sig.id}${n ? ` — FIRED on ${n} artifact(s)` : ""}\n`);
  }
  for (const pool of INVARIANCE_POOLS) {
    const bad = (scan.invariance.find((i) => i.pool.id === pool.id)?.invariantLiterals) ?? [];
    process.stdout.write(`  ${bad.length === 0 ? "✅" : "❌"} ${pool.id}${bad.length ? ` — build-FIXED: ${bad.join(", ")}` : ""}\n`);
  }
  if (dead.length > 0) {
    process.stdout.write(`\n  ⚠️  dead matcher(s), cannot trust PASS: ${dead.join(", ")}\n`);
  }
  process.stdout.write(
    `\n${regressed ? "REGRESSION" : "PASS"}: ${FORBIDDEN_SIGNATURES.length} signatures + ${INVARIANCE_POOLS.length} pool(s) over ` +
    `${allFiles.length} files from ${corpus.length} hardened sets. ` +
    `Report: docs/deblind/static-signature-regression.md\n`,
  );
  process.exit(exitCode);
}

main().catch((err) => {
  process.stderr.write(`de-blind verify harness error: ${err?.stack ?? err}\n`);
  process.exit(EXIT_HARNESS);
});
