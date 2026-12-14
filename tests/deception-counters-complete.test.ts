import { describe, expect, it } from "vitest";
import { SeededPrng } from "../src/core/prng.js";
import { protectTarget } from "../src/engine/protector.js";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";
import { generateCounterReaDeceptionSuite } from "../src/shields/deception/index.js";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach } from "vitest";

/**
 * The deception suite computes an exact `totalDeceptionNodesInjected`
 * across all twelve families, but the JS shield's returned counters only
 * mapped tarpit + labyrinth + shadow + semantic-bait (+ a magic `+2`) into
 * `decoyFunctionsInjected`, and `chafffPayloadsEmbedded` took only chaff +
 * evidence lures. Prompt-poison, diff-noise, crash, canary, diagnostics,
 * cognitive-armor, and hypothesis-revision payloads ship in the output
 * while appearing in no counter — the report understates what was done,
 * against the repo's own honesty contract. The suite total must surface.
 */

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("deception counters surface the suite total", () => {
  it("shield result carries totalDeceptionNodesInjected equal to the suite total", () => {
    const prng = new SeededPrng("counter-check");
    const suite = generateCounterReaDeceptionSuite(prng, "bankrupt");
    const out = transformJavaScriptWithBlaShield(
      "export function greet(x) { return x + 1; }\n",
      { intensity: "bankrupt", seed: "counter-check" },
    );
    expect(out.deceptionNodesInjected).toBe(suite.totalDeceptionNodesInjected);
    expect(out.deceptionNodesInjected).toBeGreaterThan(0);
  });

  it("protector report carries it through unchanged", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-deception-count-"));
    dirs.push(dir);
    const input = join(dir, "app.js");
    writeFileSync(input, "export function greet(x) { return x + 1; }\n", "utf8");
    const result = protectTarget({
      inputPath: input,
      outputPath: join(dir, "app.shielded.js"),
      intensity: "bankrupt",
      seed: "counter-check-e2e",
    });
    expect(result.metrics.deceptionNodesInjected).toBeGreaterThan(0);
  });
});
