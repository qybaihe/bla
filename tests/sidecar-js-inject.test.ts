import { describe, expect, it } from "vitest";
import {
  mkdtempSync,
  writeFileSync,
  rmSync,
  realpathSync,
} from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createRequire } from "node:module";
import { spawnSync } from "node:child_process";
import {
  bindSidecarEntanglement,
  computeSidecarBindingDigest,
  generateSidecarJsPreamble,
  SIDECAR_ENTANGLE_SCHEMA,
} from "../src/shields/runtime/sidecar-entangle.js";

/** macOS tmpdir is often /var → /private/var; require.cache keys use realpath. */
function bustRequireCache(req: NodeRequire, target: string): string {
  let abs: string;
  try {
    abs = realpathSync(target);
  } catch {
    abs = target;
  }
  for (const k of Object.keys(req.cache)) {
    let rk = k;
    try {
      rk = realpathSync(k);
    } catch {
      /* keep raw key */
    }
    if (rk === abs || k === target || k === abs) delete req.cache[k];
  }
  return abs;
}

function runFresh(entryAbs: string): {
  status: number | null;
  out: string;
} {
  const r = spawnSync(process.execPath, [entryAbs], { encoding: "utf8" });
  return {
    status: r.status,
    out: `${r.stderr || ""}${r.stdout || ""}`,
  };
}

describe("sidecar JS inject strip⇒fail (vertical slice)", () => {
  it("generateSidecarJsPreamble rejects non-hex expected digests", () => {
    expect(() =>
      generateSidecarJsPreamble({
        entryPath: "main.js",
        sidecarPaths: ["sib.js"],
        expectedHex: "deadbeef",
      }),
    ).toThrow(/64-char/);
  });

  it("generateSidecarJsPreamble rejects a bindingName that is not a JS identifier", () => {
    const hex = "a".repeat(64);
    expect(() =>
      generateSidecarJsPreamble({
        entryPath: "main.js",
        sidecarPaths: ["sib.js"],
        expectedHex: hex,
        bindingName: "x; alert(1);//",
      }),
    ).toThrow(/identifier/);
    // Valid identifiers stay accepted.
    expect(() =>
      generateSidecarJsPreamble({
        entryPath: "main.js",
        sidecarPaths: ["sib.js"],
        expectedHex: hex,
        bindingName: "_verifySiblingDigest_ok1",
      }),
    ).not.toThrow();
  });

  it("bindSidecarEntanglement returns status bound with inject + digest", () => {
    const entryBytes = new TextEncoder().encode("module.exports = { ok: true };\n");
    const sibBytes = new TextEncoder().encode("sidecar-payload\n");
    const bound = bindSidecarEntanglement({
      entryPath: "main.js",
      sidecarPaths: ["sib.js"],
      seedTag: "inject-test-v1",
      entryBytes,
      sidecarBytes: [sibBytes],
    });
    expect(bound.plan.schema).toBe(SIDECAR_ENTANGLE_SCHEMA);
    expect(bound.plan.status).toBe("bound");
    expect(bound.inject.preamble).toContain("node:crypto");
    expect(bound.inject.expectedHex).toBe(bound.digest.hex);
    expect(bound.inject.softFold).toBe(false);
    expect(bound.code.startsWith(bound.inject.preamble)).toBe(true);
  });

  it("bind plans coverage from the bytes actually bound (ready, no missing hashes)", () => {
    const entryBytes = new TextEncoder().encode("module.exports = { ok: true };\n");
    const sibBytes = new TextEncoder().encode("sidecar-payload\n");
    const bound = bindSidecarEntanglement({
      entryPath: "main.js",
      sidecarPaths: ["sib.js"],
      seedTag: "inject-test-v1",
      entryBytes,
      sidecarBytes: [sibBytes],
    });
    expect(bound.plan.coverageEvaluation.ok).toBe(true);
    expect(bound.plan.coverageEvaluation.missingHashNodes).toEqual([]);
    expect(bound.plan.coverageEvaluation.shouldRefuseBankrupt).toBe(false);
    expect(bound.plan.coverageMatrix.expectedSha256["main.js"]).toMatch(
      /^[0-9a-f]{64}$/i,
    );
    expect(bound.plan.coverageMatrix.expectedSha256["sib.js"]).toMatch(
      /^[0-9a-f]{64}$/i,
    );
  });

  it("emits an ESM-safe createRequire(import.meta.url) preamble for an ES module carrier", () => {
    const bound = bindSidecarEntanglement({
      entryPath: "main.mjs",
      sidecarPaths: ["sib.js"],
      seedTag: "esm-test",
      entryBytes: new TextEncoder().encode("export const v = 1;\n"),
      sidecarBytes: [new TextEncoder().encode("sidecar-payload\n")],
      carrier: "module",
    });
    expect(bound.code).toContain('from "node:module"');
    expect(bound.code).toContain("import.meta.url");
    expect(bound.code).not.toContain('require("node:crypto")');
  });

  it("runtime: intact sidecars pass; stripped sidecar fails closed", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-sidecar-inject-"));
    try {
      const entryPath = "main.js";
      const sibName = "sib.js";
      const entrySrc = "module.exports = { value: 42 };\n";
      const sibSrc = "module.exports = 'sidecar';\n";
      writeFileSync(join(dir, sibName), sibSrc, "utf8");

      const digest = computeSidecarBindingDigest(
        { pathLabel: entryPath, bytes: new TextEncoder().encode(entrySrc) },
        [{ pathLabel: sibName, bytes: new TextEncoder().encode(sibSrc) }],
        "rt-v1",
      );
      const inject = generateSidecarJsPreamble({
        entryPath,
        sidecarPaths: [sibName],
        seedTag: "rt-v1",
        expectedHex: digest.hex,
        softFold: false,
      });

      const protectedEntry = `${inject.preamble}\n${entrySrc}`;
      writeFileSync(join(dir, entryPath), protectedEntry, "utf8");

      const req = createRequire(join(dir, "pkg.json"));
      const entryAbs = bustRequireCache(req, join(dir, entryPath));
      const loaded = req(entryAbs) as { value: number };
      expect(loaded.value).toBe(42);

      // Strip sidecar → fresh process must hard-fail (avoid require.cache realpath traps).
      rmSync(join(dir, sibName));
      const stripped = runFresh(entryAbs);
      expect(stripped.status, stripped.out).not.toBe(0);
      expect(stripped.out).toMatch(/integrity binding mismatch/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("runtime: altered sidecar fails closed", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-sidecar-alter-"));
    try {
      const entryPath = "main.js";
      const sibName = "sib.js";
      const entrySrc = "module.exports = { value: 7 };\n";
      const sibSrc = "original-sidecar\n";
      writeFileSync(join(dir, sibName), sibSrc, "utf8");

      const digest = computeSidecarBindingDigest(
        { pathLabel: entryPath, bytes: new TextEncoder().encode(entrySrc) },
        [{ pathLabel: sibName, bytes: new TextEncoder().encode(sibSrc) }],
        "alter-v1",
      );
      const inject = generateSidecarJsPreamble({
        entryPath,
        sidecarPaths: [sibName],
        seedTag: "alter-v1",
        expectedHex: digest.hex,
      });
      writeFileSync(join(dir, entryPath), `${inject.preamble}\n${entrySrc}`, "utf8");

      const req = createRequire(join(dir, "pkg.json"));
      const entryAbs = bustRequireCache(req, join(dir, entryPath));
      expect((req(entryAbs) as { value: number }).value).toBe(7);

      writeFileSync(join(dir, sibName), "TAMPERED\n", "utf8");
      const altered = runFresh(entryAbs);
      expect(altered.status, altered.out).not.toBe(0);
      expect(altered.out).toMatch(/integrity binding mismatch/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("softFold flips digest u32 instead of throwing when sidecar missing", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-sidecar-soft-"));
    try {
      const entryPath = "main.js";
      const sibName = "sib.js";
      const digest = computeSidecarBindingDigest(
        { pathLabel: entryPath, bytes: new TextEncoder().encode("x") },
        [{ pathLabel: sibName, bytes: new TextEncoder().encode("y") }],
        "soft-v1",
      );
      const inject = generateSidecarJsPreamble({
        entryPath,
        sidecarPaths: [sibName],
        seedTag: "soft-v1",
        expectedHex: digest.hex,
        softFold: true,
        bindingName: "__blaSidecarDigest",
      });
      const preambleAssign = `${inject.preamble}\n`;
      writeFileSync(
        join(dir, entryPath),
        `${preambleAssign}module.exports = { d: __blaSidecarDigest };\n`,
        "utf8",
      );
      const req = createRequire(join(dir, "pkg.json"));
      const entryAbs = bustRequireCache(req, join(dir, entryPath));
      const out = req(entryAbs) as { d: number };
      expect(typeof out.d).toBe("number");
      expect(out.d).not.toBe(digest.u32);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("softFold preamble declares the binding at top level so the seed can fold it", () => {
    // A bare `(function(){ ... return digest; })();` discards its return value:
    // no top-level binding exists for the opaque seed to read, so strip/alter
    // would be a silent no-op. The soft-fold preamble must assign the binding
    // itself (the test above had to wrap it manually to observe anything).
    const digest = computeSidecarBindingDigest(
      { pathLabel: "main.js", bytes: new TextEncoder().encode("x") },
      [{ pathLabel: "sib.js", bytes: new TextEncoder().encode("y") }],
      "soft-v2",
    );
    const inject = generateSidecarJsPreamble({
      entryPath: "main.js",
      sidecarPaths: ["sib.js"],
      seedTag: "soft-v2",
      expectedHex: digest.hex,
      softFold: true,
      bindingName: "__blaSidecarDigest",
    });
    expect(inject.preamble.startsWith("var __blaSidecarDigest = (function(){")).toBe(true);

    const dir = mkdtempSync(join(tmpdir(), "bla-sidecar-soft-bind-"));
    try {
      writeFileSync(join(dir, "sib.js"), "sidecar-ok\n", "utf8");
      const entryPath = "main.js";
      const entrySrc =
        "module.exports = { d: __blaSidecarDigest };\nif (require.main === module) console.log(__blaSidecarDigest);\n";
      const intactDigest = computeSidecarBindingDigest(
        { pathLabel: entryPath, bytes: new TextEncoder().encode(entrySrc) },
        [{ pathLabel: "sib.js", bytes: new TextEncoder().encode("sidecar-ok\n") }],
        "soft-v2-b",
      );
      const intactInject = generateSidecarJsPreamble({
        entryPath,
        sidecarPaths: ["sib.js"],
        seedTag: "soft-v2-b",
        expectedHex: intactDigest.hex,
        softFold: true,
        bindingName: "__blaSidecarDigest",
      });
      writeFileSync(join(dir, entryPath), `${intactInject.preamble}\n${entrySrc}`, "utf8");
      const req = createRequire(join(dir, "pkg.json"));
      const intactAbs = bustRequireCache(req, join(dir, entryPath));
      const intact = (req(intactAbs) as { d: number }).d;
      expect(intact).toBe(intactDigest.u32);

      // Strip the sidecar in a fresh process: the observable top-level binding
      // must change (soft fold), not stay equal as it does with a dead IIFE.
      rmSync(join(dir, "sib.js"));
      const fresh = runFresh(intactAbs);
      expect(fresh.status, fresh.out).toBe(0);
      expect(fresh.out.trim()).not.toBe("");
      expect(Number(fresh.out.trim())).not.toBe(intactDigest.u32);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
