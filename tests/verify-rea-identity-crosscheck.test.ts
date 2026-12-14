import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { REA_INTERNAL_LIMITS } from "../src/identity.js";

/**
 * The drift harness duplicated its expectation tables instead of reading
 * `src/identity.ts` — the numbers the shields actually size payloads from.
 * Editing only identity.ts left `verify:rea` green while shipped limits
 * silently desynced. It also took the first regex hit in walk order
 * (a stale comment like `// MAX_X = 64` could satisfy a check after the
 * real constant changed). The harness must cross-check its overlapping
 * expectations against REA_INTERNAL_LIMITS and prefer production hits.
 */

const REPO_ROOT = join(import.meta.dirname, "..");
const HARNESS = join(REPO_ROOT, "scripts", "verify-rea-constants.mjs");

const tempDirs: string[] = [];
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function fakeRea(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), "bla-fake-rea-"));
  tempDirs.push(root);
  mkdirSync(join(root, "src"), { recursive: true });
  for (const [rel, text] of Object.entries(files)) {
    const full = join(root, rel);
    mkdirSync(join(full, ".."), { recursive: true });
    writeFileSync(full, text, "utf8");
  }
  return root;
}

function runHarness(reaRoot: string): { status: number; output: string } {
  try {
    const out = execFileSync(process.execPath, [HARNESS], {
      encoding: "utf8",
      env: { ...process.env, REA_ROOT: reaRoot },
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { status: 0, output: out };
  } catch (err) {
    const e = err as { status?: number; stdout?: string; stderr?: string };
    return { status: e.status ?? 1, output: `${e.stdout ?? ""}${e.stderr ?? ""}` };
  }
}

const GOOD_REA = {
  "src/limits.ts": [
    "export const WASM_INTERFACE_REPRESENTATION_BYTES = 32 * 1024 * 1024;",
    "export const MODEL_JSON_NESTING = 32;",
    "export const MODEL_METADATA_NESTING = 32;",
    "export const DEFAULT_ASAR_MAX_HEADER_BYTES = 16 * 1024 * 1024;",
    "export const DEFAULT_REGEX_MATCHING_DEADLINE_MS = 5_000;",
    "export const MAX_INSPECT_ERLANG_BEAM_CHUNKS = 256;",
    "export const MAX_INSPECT_ERLANG_BEAM_ATOMS = 65_536;",
    "export const TSHARK_JSON_MAX_BYTES = 8 * 1024 * 1024;",
    "export const GPU_REPORT_BYTES = 16 * 1024 * 1024;",
    "export const GPU_OBJECT_BYTES = 128 * 1024 * 1024;",
    "export const MAX_FIRMWARE_STAGING_BYTES = 512 * 1024 * 1024;",
    "export const MAX_FIRMWARE_EXTRACTION_DEPTH = 10;",
    "export const ANDROID_JNI_REPORT_BYTES = 16 * 1024 * 1024;",
    "export const MAX_NATIVE_EXPORT_ROWS = 262_144;",
    "export const MAX_XREF_TEXT_BYTES = 8 * 1024 * 1024 - 1024;",
    "export const BUN_RECORD_BYTES_1_3_3 = 36;",
    "export const BUN_RECORD_BYTES_1_3_9 = 52;",
    "export const MAX_LOGICAL_PATH_PARTS = 256;",
    "export const MAX_LOGICAL_PATH_NODES = 250_000;",
    "export const UF2_BLOCK_BYTES = 512;",
    "export const UF2_MAX_REGIONS = 65_536;",
    "export const MAX_RUSTC_HASHES = 64;",
    "export const MAX_SNAPSHOT_HASH_CANDIDATES = 64;",
    "export const PYTHON_PYC_CONST_PREVIEW_LIMIT = 80;",
    "export const STEP_DIFFERENCE_LIMIT = 20;",
    "export const MAX_COMMAND_OUTPUT_RECORDS = 16_384;",
    "export const MAX_COMMAND_FRAMES = 4096;",
  ].join("\n"),
};

describe("verify-rea harness cross-checks identity.ts", () => {
  it("reads src/identity.ts instead of only naming it in prose", () => {
    const src = readFileSync(HARNESS, "utf8");
    // Must actually load/parse the shipped limits (a readFileSync or import
    // of the identity path), not merely mention it in the failure footer.
    expect(src).toMatch(/readFileSync\([^)]*identity\.ts|from\s+["'][^"']*identity\.ts["']/);
  });

  it("a stale comment does not satisfy (or break) a changed constant", () => {
    const rea = fakeRea({
      // A clean stale comment walked first: today it either false-PASSes the
      // changed constant below or false-FAILs parsing its tail. Either way
      // the row must judge the production declaration (64), not the comment.
      "src/aaa-comment.ts": "// MODEL_JSON_NESTING = 32\n",
      "src/limits.ts": GOOD_REA["src/limits.ts"]!.replace(
        "MODEL_JSON_NESTING = 32",
        "MODEL_JSON_NESTING = 64",
      ),
    });
    const run = runHarness(rea);
    expect(run.status).toBe(1);
    expect(run.output).toContain("expected 32, found 64");
  });

  it("shipped identity values still match the harness expectations table", () => {
    // Spot-check the overlap the cross-check enforces.
    expect(REA_INTERNAL_LIMITS.WASM_INTERFACE_REPRESENTATION_BYTES).toBe(32 * 1024 * 1024);
    expect(REA_INTERNAL_LIMITS.MODEL_MAX_JSON_NESTING).toBe(32);
    expect(REA_INTERNAL_LIMITS.ASAR_DEFAULT_MAX_HEADER_BYTES).toBe(16 * 1024 * 1024);
  });
});
