import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { hardenProject } from "../src/engine/harden.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("plaintext survivor preview redaction", () => {
  it("reports a digest prefix and length instead of the surviving secret", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-survivor-redact-"));
    dirs.push(dir);
    mkdirSync(join(dir, "dist"), { recursive: true });
    const digest = "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8";
    writeFileSync(
      join(dir, "dist", "license.cjs"),
      [
        "const crypto = require('node:crypto');",
        `const EXPECTED = '${digest}';`,
        "function check(key) {",
        "  const h = crypto.createHash('sha256').update(String(key)).digest('hex');",
        "  return h === EXPECTED;",
        "}",
        "module.exports = { check };",
        "",
      ].join("\n"),
      "utf8",
    );

    const report = hardenProject({
      directory: dir,
      intensity: "balanced",
      seed: "survivor-redact-seed",
      applyStateRoot: mkdtempSync(join(tmpdir(), "bla-survivor-state-")),
    });
    expect(report.overallSuccess).toBe(true);
    const survivor = report.artifacts[0]!.plaintextSurvivors!;
    expect(survivor.count).toBe(1);
    const sample = survivor.samples[0]!;
    const expectedSha = createHash("sha256").update(digest, "utf8").digest("hex");
    expect(sample.chars).toBe(digest.length);
    expect(sample.sha256).toBe(expectedSha);
    expect(sample.preview).toBe(`${expectedSha.slice(0, 12)}…`);
    expect(sample.preview).not.toContain(digest.slice(0, 12));
    expect(JSON.stringify(report)).not.toContain(digest.slice(0, 16));
  }, 240000);
});
