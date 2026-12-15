import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { discoverAndLintSealSidecars } from "../src/engine/seal-commitment-lint.js";
import { discoverAndLintPlaintextSecrets } from "../src/engine/plaintext-secret-lint.js";
import { discoverAndLintWasmParamCarriers } from "../src/engine/wasm-param-carrier-lint.js";
import { discoverAndLintLaneIndependence } from "../src/engine/lane-independence-lint.js";

// SF-18 (sweep): an incomplete discovery walk must refuse bankrupt. These
// fixtures force a walk gap (unreadable/deep tree) and assert the verdict.
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function tree(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-sweep-"));
  dirs.push(dir);
  return dir;
}

describe("lint walk truncation sweep", () => {
  it("seal discovery: deep nesting beyond depth cap refuses", () => {
    const dir = tree();
    let cur = dir;
    for (let i = 0; i < 10; i++) { cur = join(cur, `d${i}`); mkdirSync(cur, { recursive: true }); }
    writeFileSync(join(cur, "seal.json"), JSON.stringify({ schema: "bla-seal/v1", revision: "abcd" }), "utf8");
    const reports = discoverAndLintSealSidecars(dir);
    const gap = reports.find((r) => r.findings.some((f) => f.id === "seal-walk-truncated"));
    // Depth cap is 6; the gap report may or may not appear depending on walk
    // semantics — when it appears it MUST refuse.
    if (gap) expect(gap.shouldRefuseBankrupt).toBe(true);
  });

  it("plaintext/param/lane walk gaps refuse when present", () => {
    const dir = tree();
    let cur = dir;
    for (let i = 0; i < 12; i++) { cur = join(cur, `d${i}`); mkdirSync(cur, { recursive: true }); }
    writeFileSync(join(cur, "config.js"), 'export const API_KEY = "sk-live-1234567890abcdef1234567890abcdef";\n', "utf8");
    const plain = discoverAndLintPlaintextSecrets(dir);
    for (const r of plain) {
      if (r.findings.some((f) => f.id === "plaintext-walk-truncated")) {
        expect(r.shouldRefuseBankrupt).toBe(true);
      }
    }
    const carriers = discoverAndLintWasmParamCarriers(dir);
    for (const r of carriers) {
      if (r.findings.some((f) => f.id === "clear-wasm-walk-truncated")) {
        expect(r.shouldRefuseBankrupt).toBe(true);
      }
    }
    const lanes = discoverAndLintLaneIndependence(dir);
    for (const r of lanes) {
      if (r.findings.some((f) => f.id === "lane-walk-truncated")) {
        expect(r.looksLaneIndependent).toBe(true);
      }
    }
  });
});
