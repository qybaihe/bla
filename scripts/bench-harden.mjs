import { createHash } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { hardenProject } from "../dist/engine/harden.js";
import { verifyTarget } from "../dist/engine/verifier.js";

const intensity = process.argv.find((a) => a.startsWith("--intensity="))?.split("=")[1] ?? "bankrupt";
const runsArg = Number(process.argv.find((a) => a.startsWith("--runs="))?.split("=")[1] ?? 5);
const runs = Number.isSafeInteger(runsArg) && runsArg >= 3 ? runsArg : 5;
const expectedSha = process.env.BLA_BENCH_EXPECT_SHA256;

function buildFixture(root) {
  mkdirSync(join(root, "dist"), { recursive: true });
  writeFileSync(
    join(root, "package.json"),
    JSON.stringify({ name: "bench-app", version: "1.0.0", main: "dist/index.js" }),
  );
  for (let m = 0; m < 20; m++) {
    let body = `import { createHash } from "node:crypto";\nexport class Service${m} {\n  constructor(cfg) { this.cfg = cfg; this.state = { epoch: 1, total: 0 }; }\n`;
    for (let f = 0; f < 8; f++) {
      body += `  async compute${f}(input) {\n    const rows = Array.isArray(input) ? input : [input];\n    let acc = 0;\n    for (const r of rows) { if (r && typeof r.v === "number") { acc += r.v * ${f + 1}; } else { acc ^= String(r).length; } }\n    this.state.total = (this.state.total + acc) | 0;\n    return createHash("sha256").update(String(acc)).digest("hex").slice(0, 16);\n  }\n`;
    }
    body += `}\nexport function helper${m}(x) { return x ? x * 2 + ${m} : -1; }\n`;
    writeFileSync(join(root, "dist", `mod${m}.js`), body);
  }
  writeFileSync(
    join(root, "dist", "index.js"),
    `import { Service0 } from "./mod0.js";\nconst s = new Service0({});\nconsole.log(await s.compute0([{ v: 1 }, { v: 2 }]));\n`,
  );
}

function digestTree(report) {
  const hash = createHash("sha256");
  for (const artifact of [...report.artifacts].sort((a, b) => a.relativePath.localeCompare(b.relativePath))) {
    hash.update(artifact.relativePath);
    hash.update("\0");
    hash.update(readFileSync(artifact.outputPath));
    hash.update("\0");
  }
  return hash.digest("hex");
}

const scratch = mkdtempSync(join(tmpdir(), "bla-bench-harden-"));
let errors = 0;
let work = 0;
const times = [];
let observedSha;

try {
  const template = join(scratch, "template");
  buildFixture(template);
  for (let i = -1; i < runs; i++) {
    const project = join(scratch, `run-${i}`);
    cpSync(template, project, { recursive: true });
    const t0 = performance.now();
    const report = hardenProject({
      directory: project,
      intensity,
      seed: "bench-harden-v1",
      applyStateRoot: join(scratch, `state-${i}`),
    });
    const elapsed = performance.now() - t0;
    if (!report.overallSuccess || report.hardenedCount !== 21 || report.failedCount !== 0) errors++;
    const sha = digestTree(report);
    if (observedSha === undefined) observedSha = sha;
    else if (sha !== observedSha) errors++;
    const verify = verifyTarget(
      join(report.outputDirectory, "dist", "index.js"),
      join(project, "dist", "index.js"),
      { autoDetectBindings: true },
    );
    if (!verify.overallPassed) errors++;
    if (i >= 0) {
      times.push(elapsed);
      work += report.hardenedCount;
    }
    rmSync(project, { recursive: true, force: true });
  }
  if (expectedSha && observedSha !== expectedSha) errors++;
} catch (error) {
  errors++;
  process.stderr.write(`${error instanceof Error ? error.stack : String(error)}\n`);
} finally {
  rmSync(scratch, { recursive: true, force: true });
}

const sorted = [...times].sort((a, b) => a - b);
const p50 = sorted[Math.floor(sorted.length / 2)] ?? 0;
process.stdout.write(
  `${JSON.stringify({
    value: Number(p50.toFixed(2)),
    errors,
    work,
    intensity,
    minMs: Number((sorted[0] ?? 0).toFixed(2)),
    maxMs: Number((sorted[sorted.length - 1] ?? 0).toFixed(2)),
    runsMs: times.map((t) => Number(t.toFixed(2))),
    outputSha256: observedSha,
  })}\n`,
);
// The JSON above is the machine-readable result; the exit code is the contract
// a CI gate reads. Without it a run that recorded a failure — a hardened count
// mismatch, hash drift, failed verification, or a thrown error — still exits 0.
process.exitCode = errors > 0 ? 1 : 0;
