import { createHash, webcrypto } from "node:crypto";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import * as vm from "node:vm";
import { afterEach, describe, expect, it, vi } from "vitest";
import { parseCliArgs } from "../src/cli.js";
import { DEFAULT_BLA_CONFIG, loadBlaConfig } from "../src/core/config.js";
import { applyDefenseScoreHonesty } from "../src/engine/defense-score-honesty.js";
import { hardenProject } from "../src/engine/harden.js";
import { protectTarget } from "../src/engine/protector.js";
import { verifyTarget } from "../src/engine/verifier.js";
import { handleMcpRequest, type McpEngineHandlers } from "../src/mcp/server.js";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";
import {
  BROWSER_SELF_SEAL_PLACEHOLDERS,
  finalizeBrowserSelfSealDigest,
  verifyBrowserSelfSealSyncDigest,
} from "../src/shields/runtime/browser-self-seal.js";
import {
  finalizeSelfSealSelfDigest,
  verifySelfSealSelfDigest,
} from "../src/shields/runtime/self-seal.js";

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function put(root: string, rel: string, content: string): string {
  const full = join(root, rel);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, content, "utf8");
  return full;
}

/** Minimal browser-ish `vm` context for classic scripts and CJS-in-browser. */
function runInBrowserVm(
  code: string,
  extra: Record<string, unknown> = {},
  filename = "app.js",
): { completion: unknown; globals: Record<string, unknown> } {
  const sandbox: Record<string, unknown> = {
    console,
    crypto: webcrypto,
    document: { currentScript: { src: "https://example.test/app.js", text: "" } },
    window: {},
    navigator: { userAgent: "bla-test" },
    ...extra,
  };
  sandbox.globalThis = sandbox;
  const ctx = vm.createContext(sandbox);
  const completion = new vm.Script(code, { filename }).runInContext(ctx, { timeout: 10_000 });
  return { completion, globals: sandbox };
}

/** Serve fixed bytes for any `fetch()` while importing a real ES module. */
async function importEsmWithFetch<T, R = unknown>(
  specifier: string,
  serve: (url: string) => Buffer | undefined,
  fn: (mod: T) => R | Promise<R>,
  options: { withSubtle?: boolean; withFetch?: boolean } = {},
): Promise<R> {
  const origFetch = globalThis.fetch;
  const origCrypto = Object.getOwnPropertyDescriptor(globalThis, "crypto");
  if (options.withFetch === false) {
    (globalThis as { fetch?: unknown }).fetch = undefined;
  } else {
    globalThis.fetch = (async (input: unknown) => {
      const bytes = serve(String(input));
      if (bytes === undefined) return { ok: false, status: 404 } as Response;
      return {
        ok: true,
        status: 200,
        arrayBuffer: async () =>
          bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
      } as unknown as Response;
    }) as typeof fetch;
  }
  if (options.withSubtle === false) {
    Object.defineProperty(globalThis, "crypto", { value: {}, configurable: true, writable: true });
  }
  try {
    const mod = (await import(specifier)) as T;
    return await fn(mod);
  } finally {
    globalThis.fetch = origFetch;
    if (origCrypto) Object.defineProperty(globalThis, "crypto", origCrypto);
  }
}

function dataUrl(code: string): string {
  return `data:text/javascript;base64,${Buffer.from(code, "utf8").toString("base64")}`;
}

function extractSyncSha(code: string): (input: string) => string {
  const m = /function\s+(digestHex[A-Za-z0-9_$]*)\s*\(s\)\s*\{/.exec(code);
  expect(m, "expected the emitted synchronous SHA-256 helper").not.toBeNull();
  const start = m!.index;
  // The emitted helper ends right before the first measurement site.
  const end = code.indexOf("\nfunction ", start + 10);
  const src = `${code.slice(start, end)}\nglobalThis.__sha = ${m![1]!};`;
  const { globals } = runInBrowserVm(src);
  return globals.__sha as (input: string) => string;
}

const SECRET = "sk_live_wave4b_browser_seal_7721";
const CLASSIC_SRC = `
var API_TOKEN = "${SECRET}";
function computeQuote(qty) { var tag = API_TOKEN + ":" + qty; return tag.length + "|" + tag; }
function summarize(n) { return computeQuote(n) + "!"; }
summarize(3);
`;
const EXPECTED_CLASSIC = `${SECRET.length + 2}|${SECRET}:3!`;

const ESM_SRC = `
const API_TOKEN = "${SECRET}";
export function computeQuote(qty) { const tag = API_TOKEN + ":" + qty; return tag.length + "|" + tag; }
export function summarize(n) { return computeQuote(n) + "!"; }
export const tag = "v1";
`;

describe("browser self-seal — emitted synchronous SHA-256", () => {
  it("matches node:crypto SHA-256 across ASCII, UTF-8, surrogate pairs and lone surrogates", () => {
    const out = transformJavaScriptWithBlaShield(CLASSIC_SRC, {
      intensity: "balanced",
      seed: "w4b-sha",
      sourceType: "script",
      browserSelfSeal: true,
    });
    const sha = extractSyncSha(out.code);
    for (const sample of [
      "",
      "abc",
      "function f() { return 1; }",
      "café naïve — 日本語",
      "emoji 😀🚀 pair",
      "lone \ud800 surrogate and \udfff",
      "x".repeat(1000),
    ]) {
      expect(sha(sample)).toBe(createHash("sha256").update(sample, "utf8").digest("hex"));
    }
  });
});

describe("browser self-seal — runtime equivalence", () => {
  it.each(["stealth", "balanced", "maximum", "bankrupt"] as const)(
    "sync-tostring classic script keeps return value and completion value (%s)",
    (intensity) => {
      const out = transformJavaScriptWithBlaShield(CLASSIC_SRC, {
        intensity,
        seed: `w4b-classic-${intensity}`,
        sourceType: "script",
        browserSelfSeal: true,
      });
      expect(out.browserSelfSealEnabled).toBe(true);
      expect(out.browserSelfSealMode).toBe("sync-tostring");
      expect(out.browserSelfSealSealedFunctions).toEqual(
        expect.arrayContaining(["computeQuote", "summarize"]),
      );
      const fin = finalizeBrowserSelfSealDigest(out.code);
      expect(fin.applied).toBe(true);
      expect(fin.occurrences).toBe(2);
      expect(fin.content).not.toContain(BROWSER_SELF_SEAL_PLACEHOLDERS[0]);
      expect(verifyBrowserSelfSealSyncDigest(fin.content).verified).toBe(true);
      const run = runInBrowserVm(fin.content);
      expect(run.completion).toBe(EXPECTED_CLASSIC);
    },
  );

  it("sync-tostring works for CJS-in-browser and IIFE bundles with identical exports", () => {
    const cjs = `
var KEY = "${SECRET}";
function sign(payload) { return KEY.slice(0, 7) + ":" + payload; }
function verify(sig, payload) { return sig === sign(payload); }
module.exports = { sign: sign, verify: verify };
`;
    const cjsOut = finalizeBrowserSelfSealDigest(
      transformJavaScriptWithBlaShield(cjs, {
        intensity: "maximum",
        seed: "w4b-cjs",
        sourceType: "commonjs",
        browserSelfSeal: true,
      }).code,
    ).content;
    const mod = { exports: {} as { sign: (p: string) => string; verify: (s: string, p: string) => boolean } };
    runInBrowserVm(cjsOut, { module: mod, exports: mod.exports }, "bundle.cjs");
    expect(Object.keys(mod.exports).sort()).toEqual(["sign", "verify"]);
    expect(mod.exports.sign("abc")).toBe("sk_live:abc");
    expect(mod.exports.verify(mod.exports.sign("abc"), "abc")).toBe(true);

    const iife = `
(function (root) {
  var KEY = "${SECRET}";
  function derive(n) { return KEY.length * n; }
  root.Widget = { derive: derive };
})(globalThis);
`;
    const iifeOut = finalizeBrowserSelfSealDigest(
      transformJavaScriptWithBlaShield(iife, {
        intensity: "bankrupt",
        seed: "w4b-iife",
        sourceType: "script",
        browserSelfSeal: true,
      }).code,
    ).content;
    const { globals } = runInBrowserVm(iifeOut);
    expect((globals.Widget as { derive: (n: number) => number }).derive(2)).toBe(SECRET.length * 2);
  });

  it("sync-tostring works for ESM with identical exports", async () => {
    const out = transformJavaScriptWithBlaShield(ESM_SRC, {
      intensity: "bankrupt",
      seed: "w4b-esm-sync",
      sourceType: "module",
      browserSelfSeal: true,
    });
    expect(out.browserSelfSealEnabled).toBe(true);
    const fin = finalizeBrowserSelfSealDigest(out.code).content;
    const res = await importEsmWithFetch<
      {
        computeQuote: (n: number) => string;
        summarize: (n: number) => string;
        tag: string;
      },
      { keys: string[]; q: string; s: string; tag: string }
    >(dataUrl(fin), () => Buffer.from(fin, "utf8"), (m) => ({
      keys: Object.keys(m).sort(),
      q: m.computeQuote(4),
      s: m.summarize(4),
      tag: m.tag,
    }));
    expect(res.keys).toEqual(["computeQuote", "summarize", "tag"]);
    expect(res.q).toBe(`${SECRET.length + 2}|${SECRET}:4`);
    expect(res.s).toBe(`${res.q}!`);
    expect(res.tag).toBe("v1");
  });

  it("async-module works for TLA-capable ESM with identical exports", async () => {
    const out = transformJavaScriptWithBlaShield(ESM_SRC, {
      intensity: "bankrupt",
      seed: "w4b-esm-async",
      sourceType: "module",
      browserSelfSeal: { mode: "async-module", isBrowserTarget: true },
    });
    expect(out.browserSelfSealEnabled).toBe(true);
    expect(out.browserSelfSealMode).toBe("async-module");
    const fin = finalizeSelfSealSelfDigest(out.code);
    expect(fin.applied).toBe(true);
    expect(verifySelfSealSelfDigest(Buffer.from(fin.content, "utf8")).verified).toBe(true);
    const res = await importEsmWithFetch<
      {
        summarize: (n: number) => string;
        tag: string;
      },
      { s: string; tag: string }
    >(dataUrl(fin.content), () => Buffer.from(fin.content, "utf8"), (m) => ({
      s: m.summarize(5),
      tag: m.tag,
    }));
    expect(res.s).toBe(`${SECRET.length + 2}|${SECRET}:5!`);
    expect(res.tag).toBe("v1");
  });

  it("unfinalized placeholders soft-skip without throwing in both modes", async () => {
    const syncOut = transformJavaScriptWithBlaShield(CLASSIC_SRC, {
      intensity: "bankrupt",
      seed: "w4b-unfin-sync",
      sourceType: "script",
      browserSelfSeal: true,
    });
    expect(syncOut.code).toContain(BROWSER_SELF_SEAL_PLACEHOLDERS[0]);
    expect(runInBrowserVm(syncOut.code).completion).toBe(EXPECTED_CLASSIC);

    const asyncOut = transformJavaScriptWithBlaShield(ESM_SRC, {
      intensity: "bankrupt",
      seed: "w4b-unfin-async",
      sourceType: "module",
      browserSelfSeal: { mode: "async-module", isBrowserTarget: true },
    });
    expect(asyncOut.code).toContain("pending-finalize");
    const res = await importEsmWithFetch<{ summarize: (n: number) => string }>(
      dataUrl(asyncOut.code),
      () => Buffer.from(asyncOut.code, "utf8"),
      (m) => m.summarize(3),
    );
    expect(res).toBe(EXPECTED_CLASSIC);
  });

  it("async-module soft-skips when fetch or crypto.subtle is unavailable", async () => {
    const out = transformJavaScriptWithBlaShield(ESM_SRC, {
      intensity: "balanced",
      seed: "w4b-no-primitives",
      sourceType: "module",
      browserSelfSeal: { mode: "async-module", isBrowserTarget: true },
    });
    const fin = finalizeSelfSealSelfDigest(out.code).content;
    const noFetch = await importEsmWithFetch<{ summarize: (n: number) => string }>(
      dataUrl(fin),
      () => Buffer.from(fin, "utf8"),
      (m) => m.summarize(3),
      { withFetch: false },
    );
    expect(noFetch).toBe(EXPECTED_CLASSIC);
    const noSubtle = await importEsmWithFetch<{ summarize: (n: number) => string }>(
      dataUrl(fin),
      () => Buffer.from(fin, "utf8"),
      (m) => m.summarize(3),
      { withSubtle: false },
    );
    expect(noSubtle).toBe(EXPECTED_CLASSIC);
  });
});

describe("browser self-seal — tamper efficacy (seed entanglement, no single throw)", () => {
  function assertTamperBreaks(run: () => unknown | Promise<unknown>, expected: string) {
    return async () => {
      let value: unknown;
      let threw = false;
      try {
        value = await run();
      } catch {
        threw = true;
      }
      // Either an opaque guard flipped into a throwing path or the masked string
      // decoded to garbage — never the intact secret.
      expect(threw || value !== expected).toBe(true);
      if (!threw) expect(String(value)).not.toContain(SECRET);
    };
  }

  it("sync-tostring: re-indent (prettify) and single-token edit corrupt masked strings", async () => {
    const out = transformJavaScriptWithBlaShield(CLASSIC_SRC, {
      intensity: "bankrupt",
      seed: "w4b-tamper-sync",
      sourceType: "script",
      browserSelfSeal: true,
    });
    const fin = finalizeBrowserSelfSealDigest(out.code).content;
    expect(runInBrowserVm(fin).completion).toBe(EXPECTED_CLASSIC);
    // No single greppable tamper throw to delete.
    expect(fin).not.toMatch(/throw new Error\(["'](?:tampered|integrity)/i);

    const prettified = fin.replace(/^ {2}/gm, "    ");
    expect(prettified).not.toBe(fin);
    expect(verifyBrowserSelfSealSyncDigest(prettified).verified).toBe(false);
    await assertTamperBreaks(() => runInBrowserVm(prettified).completion, EXPECTED_CLASSIC)();

    const fnStart = fin.indexOf("function computeQuote(");
    const fnEnd = fin.indexOf("\nfunction summarize(", fnStart);
    expect(fnStart).toBeGreaterThan(0);
    expect(fnEnd).toBeGreaterThan(fnStart);
    const editedBody = fin.slice(fnStart, fnEnd).replace(" + ", " - ");
    const edited = fin.slice(0, fnStart) + editedBody + fin.slice(fnEnd);
    expect(edited).not.toBe(fin);
    expect(verifyBrowserSelfSealSyncDigest(edited).verified).toBe(false);
    await assertTamperBreaks(() => runInBrowserVm(edited).completion, EXPECTED_CLASSIC)();
  });

  it("sync-tostring: a non-hex expected literal trips tamper instead of soft-skipping", async () => {
    const out = transformJavaScriptWithBlaShield(CLASSIC_SRC, {
      intensity: "bankrupt",
      seed: "w4b-nonhex-sync",
      sourceType: "script",
      browserSelfSeal: true,
    });
    const fin = finalizeBrowserSelfSealDigest(out.code).content;
    const mutated = fin.replace(
      /(var\s+expectedSeal[A-Za-z0-9_$]*\s*=\s*")[0-9a-f]{64}(";)/,
      "$1nope$2",
    );
    expect(mutated).not.toBe(fin);
    await assertTamperBreaks(() => runInBrowserVm(mutated).completion, EXPECTED_CLASSIC)();
  });

  it("sync-tostring: mutually-checking sites catch stubbing one helper, and a zeroed binding corrupts strings", async () => {
    const out = transformJavaScriptWithBlaShield(CLASSIC_SRC, {
      intensity: "bankrupt",
      seed: "w4b-mutual",
      sourceType: "script",
      browserSelfSeal: true,
    });
    const fin = finalizeBrowserSelfSealDigest(out.code).content;
    const h0 = /function\s+(measureIntegrity[A-Za-z0-9_$]*)\s*\(\)\s*\{/.exec(fin);
    expect(h0).not.toBeNull();
    // Replace site 0 with a stub returning the soft-skip sentinel: site 1 hashes
    // site 0's new source and trips the shared tamper flag.
    const start = h0!.index;
    const end = fin.indexOf("\nfunction ", start + 10);
    const stubbed = `${fin.slice(0, start)}function ${h0![1]!}() { return 1073742080; }${fin.slice(end)}`;
    await assertTamperBreaks(() => runInBrowserVm(stubbed).completion, EXPECTED_CLASSIC)();

    // Zeroing the folded binding (stripping the measurement) also corrupts strings.
    const bindMatch = /var\s+(integrityDigest[A-Za-z0-9_$]*)\s*=\s*\(?function\s*\(_v\)/.exec(fin);
    expect(bindMatch).not.toBeNull();
    const declEnd = fin.indexOf(">>> 0);", bindMatch!.index) + ">>> 0);".length;
    const forcedZero = `${fin.slice(0, declEnd)}\n${bindMatch![1]!} = 0;${fin.slice(declEnd)}`;
    // Re-finalize so the helpers themselves stay intact and only the zeroed binding is tested.
    const refinalized = finalizeBrowserSelfSealDigest(forcedZero).content;
    await assertTamperBreaks(() => runInBrowserVm(refinalized).completion, EXPECTED_CLASSIC)();
  });

  it("async-module: re-indent and single-token edit corrupt masked strings", async () => {
    const out = transformJavaScriptWithBlaShield(ESM_SRC, {
      intensity: "bankrupt",
      seed: "w4b-tamper-async",
      sourceType: "module",
      browserSelfSeal: { mode: "async-module", isBrowserTarget: true },
    });
    const fin = finalizeSelfSealSelfDigest(out.code).content;
    const expected = `${SECRET.length + 2}|${SECRET}:3!`;
    const intact = await importEsmWithFetch<{ summarize: (n: number) => string }>(
      dataUrl(fin),
      () => Buffer.from(fin, "utf8"),
      (m) => m.summarize(3),
    );
    expect(intact).toBe(expected);

    const prettified = fin.replace(/^ {2}/gm, "    ");
    expect(verifySelfSealSelfDigest(Buffer.from(prettified, "utf8")).verified).toBe(false);
    await assertTamperBreaks(
      () =>
        importEsmWithFetch<{ summarize: (n: number) => string }>(
          dataUrl(prettified),
          () => Buffer.from(prettified, "utf8"),
          (m) => m.summarize(3),
        ),
      expected,
    )();

    const edited = fin.replace("function computeQuote(", "function computeQuote /*x*/(");
    expect(edited).not.toBe(fin);
    await assertTamperBreaks(
      () =>
        importEsmWithFetch<{ summarize: (n: number) => string }>(
          dataUrl(edited),
          () => Buffer.from(edited, "utf8"),
          (m) => m.summarize(3),
        ),
      expected,
    )();
  });

  it("async-module: a non-hex expected literal trips tamper instead of soft-skipping", async () => {
    const out = transformJavaScriptWithBlaShield(ESM_SRC, {
      intensity: "bankrupt",
      seed: "w4b-nonhex-async",
      sourceType: "module",
      browserSelfSeal: { mode: "async-module", isBrowserTarget: true },
    });
    const fin = finalizeSelfSealSelfDigest(out.code).content;
    const expected = `${SECRET.length + 2}|${SECRET}:3!`;
    const mutated = fin.replace(
      /var selfExpected = "[0-9a-f]{64}";/,
      'var selfExpected = "nope";',
    );
    expect(mutated).not.toBe(fin);
    await assertTamperBreaks(
      () =>
        importEsmWithFetch<{ summarize: (n: number) => string }>(
          dataUrl(mutated),
          () => Buffer.from(mutated, "utf8"),
          (m) => m.summarize(3),
        ),
      expected,
    )();
  });
});

describe("browser self-seal — precision corpus (zero false tamper verdicts, no node:* imports)", () => {
  const NODE_IMPORT_RE =
    /(?:\bimport\b[^;\n]*?from\s*["']node:(?:fs|module|crypto)["']|\bimport\s*["']node:(?:fs|module|crypto)["']|\brequire\s*\(\s*["']node:(?:fs|module|crypto)["']\s*\))/;

  function countNodeImports(code: string): number {
    return [...code.matchAll(new RegExp(NODE_IMPORT_RE.source, "g"))].length;
  }

  const corpus: readonly { name: string; file: string; html: string; source: string; probe: (out: string) => unknown | Promise<unknown>; expected: unknown }[] = [
    {
      name: "Vite-style ESM entry (modulepreload + dynamic import)",
      file: "assets/index-B1a2C3.js",
      html: '<!doctype html><html><head><link rel="modulepreload" href="/assets/chunk-D4e5F6.js"></head><body><script type="module" src="/assets/index-B1a2C3.js"></script></body></html>',
      source: `const TOKEN = "${SECRET}";\nexport function formatPrice(cents) { return "$" + (cents / 100).toFixed(2) + ":" + TOKEN.slice(0, 4); }\nglobalThis.__out = formatPrice(1299);\n`,
      probe: async (out) =>
        importEsmWithFetch<{ formatPrice: (c: number) => string }>(
          dataUrl(out),
          () => Buffer.from(out, "utf8"),
          (m) => m.formatPrice(1299),
        ),
      expected: `$12.99:sk_l`,
    },
    {
      name: "esbuild-style minified IIFE bundle",
      file: "bundle.min.js",
      html: '<!doctype html><html><body><script src="bundle.min.js"></script></body></html>',
      source: `(()=>{var t="${SECRET}";function e(n){return t.slice(0,6)+"-"+n}globalThis.__out=e(42);})();\n`,
      probe: (out) => runInBrowserVm(out).globals.__out,
      expected: "sk_liv-42",
    },
    {
      name: "Rollup-style CJS bundle",
      file: "lib.cjs.js",
      html: '<!doctype html><html><body><script src="lib.cjs.js"></script></body></html>',
      source: `'use strict';\nObject.defineProperty(exports, '__esModule', { value: true });\nvar K = "${SECRET}";\nfunction greet(name) { return "hi " + name + " " + K.slice(0, 3); }\nexports.greet = greet;\n`,
      probe: (out) => {
        const mod = { exports: {} as { greet: (n: string) => string } };
        runInBrowserVm(out, { module: mod, exports: mod.exports });
        return mod.exports.greet("ada");
      },
      expected: "hi ada sk_",
    },
    {
      name: "UMD bundle with non-ASCII + emoji strings",
      file: "umd.js",
      html: '<!doctype html><html><body><script src="umd.js"></script></body></html>',
      source: `(function (root, factory) { root.Lib = factory(); })(globalThis, function () {\n  var S = "café 😀 ${SECRET}";\n  function label(x) { return S + "|" + x; }\n  return { label: label };\n});\n`,
      probe: (out) => (runInBrowserVm(out).globals.Lib as { label: (x: string) => string }).label("日本語"),
      expected: `café 😀 ${SECRET}|日本語`,
    },
    {
      name: "ESM chunk with no top-level functions (bootstrap still sealed)",
      file: "chunk-D4e5F6.js",
      html: '<!doctype html><html><body><script type="module" src="chunk-D4e5F6.js"></script></body></html>',
      source: `const A = "${SECRET}";\nconst B = A.length + 1;\nexport { B };\n`,
      probe: async (out) =>
        importEsmWithFetch<{ B: number }>(dataUrl(out), () => Buffer.from(out, "utf8"), (m) => m.B),
      expected: SECRET.length + 1,
    },
  ];

  it.each(corpus.map((c) => [c.name, c] as const))(
    "%s hardens, finalizes, verifies offline and runs identically",
    async (_name, entry) => {
      const dir = tempDir("bla-w4b-corpus-");
      // Single-file `protectTarget` scans the artifact's own directory for HTML.
      put(dir, join(dirname(entry.file), "index.html"), entry.html);
      const input = put(dir, entry.file, entry.source);
      const output = join(dir, `${entry.file}.out.js`);
      const res = protectTarget({
        inputPath: input,
        outputPath: output,
        intensity: "maximum",
        seed: `w4b-corpus-${entry.file}`,
        browserSelfSeal: true,
        honeySourceMaps: false,
      });
      expect(res.browserSelfSealEnabled, JSON.stringify(res.browserSelfSealSkipped)).toBe(true);
      expect(res.browserSelfSealSkipped).toBeUndefined();
      const code = readFileSync(output, "utf8");
      expect(verifyBrowserSelfSealSyncDigest(code).verified).toBe(true);
      expect(countNodeImports(code)).toBe(0);
      expect(await entry.probe(code)).toEqual(entry.expected);
    },
  );

  it("adds no node:* imports compared to the same build without browserSelfSeal", () => {
    const dir = tempDir("bla-w4b-noimp-");
    put(dir, "index.html", '<!doctype html><html><body><script src="app.js"></script></body></html>');
    const input = put(dir, "app.js", CLASSIC_SRC);
    const withSeal = readFileSync(
      protectTarget({
        inputPath: input,
        outputPath: join(dir, "sealed.js"),
        intensity: "bankrupt",
        seed: "w4b-noimp",
        browserSelfSeal: true,
      }).outputPath,
      "utf8",
    );
    const without = readFileSync(
      protectTarget({
        inputPath: input,
        outputPath: join(dir, "plain.js"),
        intensity: "bankrupt",
        seed: "w4b-noimp",
      }).outputPath,
      "utf8",
    );
    expect(countNodeImports(withSeal)).toBe(countNodeImports(without));
    expect(countNodeImports(withSeal)).toBe(0);
  });

  it("hardens a code-split ESM tree (entry + chunk) and runs it via file:// in both modes", async () => {
    for (const mode of ["sync-tostring", "async-module"] as const) {
      const dir = tempDir(`bla-w4b-split-${mode}-`);
      put(dir, "package.json", JSON.stringify({ name: "split", type: "module" }));
      put(
        dir,
        "dist/index.html",
        '<!doctype html><html><body><script type="module" src="./entry.js"></script></body></html>',
      );
      put(dir, "dist/chunk.js", `export const SECRET_PART = "${SECRET}";\nexport function part() { return SECRET_PART; }\n`);
      put(
        dir,
        "dist/entry.js",
        `import { part } from "./chunk.js";\nexport function run() { return "got:" + part(); }\n`,
      );
      const report = hardenProject({
        directory: join(dir, "dist"),
        intensity: "balanced",
        seed: `w4b-split-${mode}`,
        browserSelfSeal: true,
        browserSelfSealMode: mode,
        applyStateRoot: tempDir("bla-w4b-state-"),
      });
      expect(report.overallSuccess).toBe(true);
      expect(report.browserSelfSealEnabled).toBe(true);
      if (mode === "sync-tostring") {
        expect(report.browserSelfSealSkipped).toBeUndefined();
      } else {
        // `index.html` has only `<script type="module" src>` (no inline module),
        // so its classic bootstrap honestly refuses `async-module`; both JS
        // chunks are sealed.
        expect(report.browserSelfSealSkipped?.map((s) => s.relativePath)).toEqual(["index.html"]);
        expect(report.browserSelfSealSkipped?.[0]?.reason).toMatch(/top-level await/);
      }
      const jsArtifacts = report.artifacts.filter((a) => a.format === "javascript");
      expect(jsArtifacts.map((a) => a.browserSelfSealEnabled)).toEqual([true, true]);
      const outDir = join(dir, "dist", ".bla-hardened");
      const entryUrl = pathToFileURL(join(outDir, "entry.js")).href;
      const serve = (url: string): Buffer | undefined => {
        try {
          return readFileSync(fileURLToPath(url));
        } catch {
          return undefined;
        }
      };
      const value = await importEsmWithFetch<{ run: () => string }>(entryUrl, serve, (m) => m.run());
      expect(value).toBe(`got:${SECRET}`);
    }
  });
});

describe("browser self-seal — honesty and defense-score credit", () => {
  it("default OFF leaves protect output byte-identical and omits browserSelfSeal fields", () => {
    const dir = tempDir("bla-w4b-off-");
    put(dir, "index.html", '<!doctype html><html><body><script src="app.js"></script></body></html>');
    const input = put(dir, "app.js", CLASSIC_SRC);
    // Same output basename so the honey source-map's file field matches.
    const a = protectTarget({ inputPath: input, outputPath: join(dir, "a", "out.js"), intensity: "bankrupt", seed: "w4b-off" });
    const b = protectTarget({
      inputPath: input,
      outputPath: join(dir, "b", "out.js"),
      intensity: "bankrupt",
      seed: "w4b-off",
      browserSelfSeal: false,
    });
    expect(a.protectedSha256).toBe(b.protectedSha256);
    expect(a.browserSelfSealEnabled).toBeUndefined();
    expect(a.browserSelfSealMode).toBeUndefined();
    expect(a.browserSelfSealSkipped).toBeUndefined();
  });

  it("skips cleanly on a non-browser Node target with no defense-score credit", () => {
    const dir = tempDir("bla-w4b-node-");
    const input = put(dir, "cli.cjs", `const fs = require("node:fs");\nmodule.exports = () => fs.existsSync(".");\n`);
    const res = protectTarget({
      inputPath: input,
      outputPath: join(dir, "cli.out.cjs"),
      intensity: "balanced",
      seed: "w4b-node",
      browserSelfSeal: true,
    });
    expect(res.browserSelfSealEnabled).toBeUndefined();
    expect(res.browserSelfSealSkipped).toMatch(/not a browser bundle/);
    expect(res.protectionWarnings?.some((w) => /browserSelfSeal/.test(w))).toBe(true);
    const honesty = applyDefenseScoreHonesty(100, {
      detectedFormat: "javascript",
      browserSelfSealEnabled: false,
    });
    expect(honesty.gaps.map((g) => g.id)).toContain("self-seal-not-enabled");
  });

  it("refuses async-module on classic scripts and CJS with the exact carrier reason", () => {
    const dir = tempDir("bla-w4b-carrier-");
    put(dir, "index.html", '<!doctype html><html><body><script src="app.js"></script></body></html>');
    const input = put(dir, "app.js", `function boot() { return document.title; }\nboot();\n`);
    const res = protectTarget({
      inputPath: input,
      outputPath: join(dir, "app.out.js"),
      intensity: "balanced",
      seed: "w4b-carrier",
      browserSelfSeal: true,
      browserSelfSealMode: "async-module",
    });
    expect(res.browserSelfSealEnabled).toBeUndefined();
    expect(res.browserSelfSealMode).toBe("async-module");
    expect(res.browserSelfSealSkipped).toMatch(/requires an ES module with top-level await/);
    const code = readFileSync(res.outputPath, "utf8");
    expect(code).not.toMatch(/\bawait\s*\(\s*async\s+function/);
    // No credit for a skipped binding.
    const verified = verifyTarget(res.outputPath, input, { autoDetectBindings: true });
    expect(verified.defenseScoreGaps?.map((g) => g.id) ?? []).toContain("self-seal-not-enabled");
  });

  it("skips non-JS formats with the format named", () => {
    const dir = tempDir("bla-w4b-fmt-");
    const input = put(dir, "mod.py", "def add(a, b):\n    return a + b\n");
    const res = protectTarget({
      inputPath: input,
      outputPath: join(dir, "mod.out.py"),
      intensity: "balanced",
      seed: "w4b-fmt",
      browserSelfSeal: true,
    });
    expect(res.browserSelfSealEnabled).toBeUndefined();
    expect(res.browserSelfSealSkipped).toMatch(/python-source/);
  });

  it("credits an installed sync-tostring seal and drops credit after tampering", () => {
    const dir = tempDir("bla-w4b-credit-");
    put(dir, "index.html", '<!doctype html><html><body><script src="app.js"></script></body></html>');
    const input = put(dir, "app.js", CLASSIC_SRC);
    const res = protectTarget({
      inputPath: input,
      outputPath: join(dir, "app.out.js"),
      intensity: "bankrupt",
      seed: "w4b-credit",
      browserSelfSeal: true,
    });
    expect(res.browserSelfSealEnabled).toBe(true);
    const verified = verifyTarget(res.outputPath, input, {
      browserSelfSealEnabled: true,
      autoDetectBindings: true,
    });
    expect(verified.defenseScoreGaps?.map((g) => g.id) ?? []).not.toContain("self-seal-not-enabled");

    const tampered = readFileSync(res.outputPath, "utf8").replace(/^ {2}/gm, "    ");
    writeFileSync(res.outputPath, tampered, "utf8");
    const afterTamper = verifyTarget(res.outputPath, input, {
      browserSelfSealEnabled: true,
      autoDetectBindings: true,
    });
    expect(afterTamper.overallPassed).toBe(false);
    expect(afterTamper.checks.some((c) => c.id === "browser-self-seal-digest-integrity" && !c.passed)).toBe(true);
    expect(afterTamper.defenseScoreGaps?.map((g) => g.id) ?? []).toContain("self-seal-not-enabled");
  });

  it("hardenProject reports enabled + skipped artifacts and explains the white-box limit in nextSteps", () => {
    const dir = tempDir("bla-w4b-harden-");
    put(dir, "package.json", JSON.stringify({ name: "mixed", version: "1.0.0" }));
    put(
      dir,
      "dist/index.html",
      '<!doctype html><html><body><script src="./web.js"></script></body></html>',
    );
    put(dir, "dist/web.js", `var T = "${SECRET}";\nfunction render() { return document.title + T; }\nrender();\n`);
    put(dir, "dist/server.cjs", `const p = require("node:path");\nmodule.exports = () => p.join("a", "b");\n`);
    const report = hardenProject({
      directory: join(dir, "dist"),
      intensity: "balanced",
      seed: "w4b-harden",
      browserSelfSeal: true,
      selfSeal: true,
      applyStateRoot: tempDir("bla-w4b-state-"),
    });
    expect(report.overallSuccess).toBe(true);
    expect(report.browserSelfSeal).toBe(true);
    expect(report.browserSelfSealMode).toBe("sync-tostring");
    expect(report.browserSelfSealEnabled).toBe(true);
    expect(report.browserSelfSealSkipped?.map((s) => s.relativePath)).toEqual(["server.cjs"]);
    const steps = (report.nextSteps ?? []).join("\n");
    expect(steps).toMatch(/browser_self_seal \(sync-tostring\) is active/);
    expect(steps).toMatch(/cannot provide white-box secrecy/);
    expect(steps).toMatch(/server\.cjs/);
  });

  it("html-bundle seals inline scripts, finalizes them, and runs identically", () => {
    const dir = tempDir("bla-w4b-html-");
    const html = put(
      dir,
      "page.html",
      `<!doctype html><html><body><script>var K = "${SECRET}"; function show() { return K.slice(0, 4); } globalThis.__x = show();</script></body></html>`,
    );
    const res = protectTarget({
      inputPath: html,
      outputPath: join(dir, "page.out.html"),
      intensity: "balanced",
      seed: "w4b-html",
      browserSelfSeal: true,
    });
    expect(res.browserSelfSealEnabled).toBe(true);
    const outHtml = readFileSync(res.outputPath, "utf8");
    expect(outHtml).not.toContain(BROWSER_SELF_SEAL_PLACEHOLDERS[0]);
    expect(outHtml).not.toContain(BROWSER_SELF_SEAL_PLACEHOLDERS[1]);
    const body = /<script>\n([\s\S]*?)\n<\/script>/.exec(outHtml)?.[1];
    expect(body).toBeDefined();
    expect(verifyBrowserSelfSealSyncDigest(body!).verified).toBe(true);
    expect(runInBrowserVm(body!).globals.__x).toBe("sk_l");
  });

  it("keeps the existing selfSeal browser-skip warning intact alongside browserSelfSeal", () => {
    const dir = tempDir("bla-w4b-both-");
    put(dir, "index.html", '<!doctype html><html><body><script src="app.js"></script></body></html>');
    const input = put(dir, "app.js", CLASSIC_SRC);
    const res = protectTarget({
      inputPath: input,
      outputPath: join(dir, "app.out.js"),
      intensity: "balanced",
      seed: "w4b-both",
      selfSeal: true,
      browserSelfSeal: true,
    });
    expect(res.selfSeal).toBeUndefined();
    expect(res.browserSelfSealEnabled).toBe(true);
    expect(res.protectionWarnings?.some((w) => /self-seal binding was requested.*browser bundle/i.test(w))).toBe(true);
  });
});

describe("browser self-seal — CLI, .blarc and MCP plumbing", () => {
  it("CLI parses --browser-self-seal and --browser-self-seal-mode and enforces the dependency", () => {
    const ok = parseCliArgs(["harden", ".", "--browser-self-seal", "--browser-self-seal-mode", "async-module"]);
    expect(ok.argErrors).toEqual([]);
    expect(ok.browserSelfSeal).toBe(true);
    expect(ok.browserSelfSealMode).toBe("async-module");

    const eq = parseCliArgs(["protect", "a.js", "--browser-self-seal", "--browser-self-seal-mode=sync-tostring"]);
    expect(eq.argErrors).toEqual([]);
    expect(eq.browserSelfSealMode).toBe("sync-tostring");

    const orphan = parseCliArgs(["harden", ".", "--browser-self-seal-mode", "async-module"]);
    expect(orphan.argErrors).toContain("--browser-self-seal-mode requires --browser-self-seal");

    const bad = parseCliArgs(["harden", ".", "--browser-self-seal", "--browser-self-seal-mode", "bogus"]);
    expect(bad.argErrors).toContain("--browser-self-seal-mode must be sync-tostring or async-module");

    const off = parseCliArgs(["harden", "."]);
    expect(off.browserSelfSeal).toBe(false);
    expect(off.browserSelfSealMode).toBeUndefined();
  });

  it(".blarc defaults browserSelfSeal off and validates both keys", () => {
    expect(DEFAULT_BLA_CONFIG.browserSelfSeal).toBe(false);
    const dir = tempDir("bla-w4b-blarc-");
    put(dir, ".blarc", JSON.stringify({ browserSelfSeal: true, browserSelfSealMode: "async-module" }));
    const loaded = loadBlaConfig(dir);
    expect(loaded.config.browserSelfSeal).toBe(true);
    expect(loaded.config.browserSelfSealMode).toBe("async-module");

    const badMode = tempDir("bla-w4b-blarc-bad-");
    put(badMode, ".blarc", JSON.stringify({ browserSelfSealMode: "nope" }));
    expect(() => loadBlaConfig(badMode)).toThrow(/browserSelfSealMode/);

    const badBool = tempDir("bla-w4b-blarc-bool-");
    put(badBool, ".blarc", JSON.stringify({ browserSelfSeal: "yes" }));
    expect(() => loadBlaConfig(badBool)).toThrow(/browserSelfSeal.*boolean/);
  });

  it("MCP exposes browser_self_seal / browser_self_seal_mode and validates them", async () => {
    const handlers: McpEngineHandlers = {
      hardenProject: vi.fn(),
      defendTarget: vi.fn(),
      auditTarget: vi.fn(),
      protectTarget: vi.fn(),
      verifyTarget: vi.fn(),
      runShowcaseBenchmark: vi.fn(),
      emitCompileTimeNativeHeader: vi.fn(),
      runDoctor: vi.fn(),
      inspectReleaseExposure: vi.fn(),
      initBlaConfig: vi.fn(),
    };
    const call = (name: string, args: Record<string, unknown>) =>
      handleMcpRequest(
        { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name, arguments: args } },
        handlers,
      );
    const orphan = await call("bla_protect", {
      input_path: "/tmp/x.js",
      browser_self_seal_mode: "async-module",
    });
    expect(orphan?.error?.code).toBe(-32602);
    expect(orphan?.error?.message).toMatch(/browser_self_seal_mode requires browser_self_seal: true/);

    const bad = await call("bla_harden", { browser_self_seal: true, browser_self_seal_mode: "nope" });
    expect(bad?.error?.code).toBe(-32602);

    const hint = await call("bla_harden", { browserSelfSeal: true });
    expect(hint?.error?.code).toBe(-32602);
    expect(hint?.error?.message).toMatch(/did you mean 'browser_self_seal'/);
  });
});
