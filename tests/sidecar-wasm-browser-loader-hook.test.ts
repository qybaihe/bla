import { describe, expect, it } from "vitest";
import vm from "node:vm";
import {
  bindWasmSidecarEntanglement,
  computeWasmSidecarCodeIdentity,
  stripWasmSidecarCustomSection,
  WASM_SIDECAR_LOADER_MARKER,
  SIDECAR_ENTANGLE_SCHEMA,
} from "../src/shields/runtime/sidecar-entangle.js";
import {
  entangleWasmBrowserLoaderWithSidecars,
  generateSidecarWasmBrowserLoaderSnippet,
} from "../src/index.js";
import { collectDefenseScoreGaps } from "../src/engine/defense-score-honesty.js";

/** Minimal WASM exporting compute_score(i32)->i32 = x*42+7 (so f(1) === 49). */
function fixtureComputeScore(): Buffer {
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x06, 0x01, 0x60,
    0x01, 0x7f, 0x01, 0x7f, 0x03, 0x02, 0x01, 0x00, 0x07, 0x11, 0x01, 0x0d,
    0x63, 0x6f, 0x6d, 0x70, 0x75, 0x74, 0x65, 0x5f, 0x73, 0x63, 0x6f, 0x72,
    0x65, 0x00, 0x00, 0x0a, 0x0c, 0x01, 0x0a, 0x00, 0x20, 0x00, 0x41, 0x2a,
    0x6c, 0x41, 0x07, 0x6a, 0x0b,
  ]);
}

/** Empty WASM module (valid magic + version, no exports). */
function fixtureEmptyModule(): Buffer {
  return Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
}

const BASE_URL = "https://app.example/";
const SIDECAR_LABEL = "sib.bin";
const SIDECAR_URL = new URL(SIDECAR_LABEL, BASE_URL).href;
const SIDECAR_BYTES = new TextEncoder().encode("sidecar-payload\n");

function boundModule(): Buffer {
  return bindWasmSidecarEntanglement({
    entryPath: "core.wasm",
    sidecarPaths: [SIDECAR_LABEL],
    seedTag: "browser-rt-v1",
    entryBytes: fixtureComputeScore(),
    sidecarBytes: [SIDECAR_BYTES],
  }).bytes;
}

/** Fresh wrapper so the snippet patches THIS object, never the shared global WebAssembly. */
function freshWebAssembly(): Record<string, unknown> {
  const real = WebAssembly;
  const is =
    typeof (real as unknown as { instantiateStreaming?: unknown })
      .instantiateStreaming === "function"
      ? real.instantiateStreaming.bind(real)
      : undefined;
  const cs =
    typeof (real as unknown as { compileStreaming?: unknown })
      .compileStreaming === "function"
      ? real.compileStreaming.bind(real)
      : undefined;
  return {
    instantiate: real.instantiate.bind(real),
    compile: real.compile.bind(real),
    validate: real.validate.bind(real),
    Module: real.Module,
    Instance: real.Instance,
    Memory: real.Memory,
    Table: real.Table,
    instantiateStreaming: is,
    compileStreaming: cs,
  };
}

function makeFetch(map: Map<string, Uint8Array>) {
  return (input: unknown) => {
    const href =
      typeof input === "string" ? input : (input as { href: string }).href;
    const bytes = map.get(href);
    if (!bytes) return Promise.resolve({ ok: false });
    const ab = bytes.buffer.slice(
      bytes.byteOffset,
      bytes.byteOffset + bytes.byteLength,
    );
    return Promise.resolve({ ok: true, arrayBuffer: () => Promise.resolve(ab) });
  };
}

/** Run the snippet in an isolated browser-like sandbox and return its patched WebAssembly. */
function installHook(
  snippet: string,
  fetchMap: Map<string, Uint8Array>,
): {
  instantiate: (...a: unknown[]) => Promise<{ instance: { exports: Record<string, unknown> } }>;
  instantiateStreaming: (...a: unknown[]) => Promise<{ instance: { exports: Record<string, unknown> } }>;
  compile: (...a: unknown[]) => Promise<unknown>;
  compileStreaming: (...a: unknown[]) => Promise<unknown>;
  Module: unknown;
} {
  const WA = freshWebAssembly();
  const sandbox: Record<string, unknown> = {
    WebAssembly: WA,
    crypto: globalThis.crypto,
    fetch: makeFetch(fetchMap),
    TextEncoder,
    TextDecoder,
    URL,
    Response,
    Uint8Array,
    ArrayBuffer,
    Promise,
    Reflect,
    Array,
    Object,
    JSON,
    RegExp,
    Error,
    String,
    Number,
    console,
  };
  vm.createContext(sandbox);
  vm.runInContext(snippet, sandbox);
  return WA as never;
}

function wasmResponse(bytes: Uint8Array): Response {
  return new Response(Uint8Array.from(bytes), {
    status: 200,
    headers: { "Content-Type": "application/wasm" },
  });
}

function snippetForBound(bound: Buffer): string {
  return generateSidecarWasmBrowserLoaderSnippet({
    codeIdentityHex: computeWasmSidecarCodeIdentity(bound),
    carrier: "script",
    baseUrl: BASE_URL,
  }).preamble;
}

describe("browser WASM sidecar loader hook", () => {
  it("rejects non-hex identities", () => {
    expect(() =>
      generateSidecarWasmBrowserLoaderSnippet({ codeIdentityHex: "deadbeef" }),
    ).toThrow(/64-char/);
  });

  it("emits a browser-safe snippet (WebCrypto + fetch, no node builtins)", () => {
    const moduleSnippet = generateSidecarWasmBrowserLoaderSnippet({
      codeIdentityHex: computeWasmSidecarCodeIdentity(fixtureComputeScore()),
      carrier: "module",
    }).preamble;
    expect(moduleSnippet).toContain(WASM_SIDECAR_LOADER_MARKER);
    expect(moduleSnippet).toContain("crypto.subtle.digest");
    expect(moduleSnippet).toContain("fetch(");
    expect(moduleSnippet).toContain("import.meta.url");
    expect(moduleSnippet).not.toMatch(/require\(|node:|__dirname|createRequire/);

    const scriptSnippet = generateSidecarWasmBrowserLoaderSnippet({
      codeIdentityHex: computeWasmSidecarCodeIdentity(fixtureComputeScore()),
      carrier: "script",
    }).preamble;
    expect(scriptSnippet).not.toContain("import.meta");
    expect(scriptSnippet).toContain("document.currentScript");
  });

  it("intact module instantiates and keeps the export (behavior-equivalent)", async () => {
    const bound = boundModule();
    const WA = installHook(
      snippetForBound(bound),
      new Map([[SIDECAR_URL, SIDECAR_BYTES]]),
    );
    const { instance } = await WA.instantiate(Uint8Array.from(bound));
    expect(typeof instance.exports.compute_score).toBe("function");
    expect((instance.exports.compute_score as (x: number) => number)(1)).toBe(49);
  });

  it("compile resolves for the intact module", async () => {
    const bound = boundModule();
    const WA = installHook(
      snippetForBound(bound),
      new Map([[SIDECAR_URL, SIDECAR_BYTES]]),
    );
    const mod = await WA.compile(Uint8Array.from(bound));
    expect(mod).toBeInstanceOf(WA.Module as never);
  });

  it("stripping the custom section fails closed", async () => {
    const bound = boundModule();
    const stripped = stripWasmSidecarCustomSection(bound);
    const WA = installHook(
      snippetForBound(bound),
      new Map([[SIDECAR_URL, SIDECAR_BYTES]]),
    );
    await expect(WA.instantiate(Uint8Array.from(stripped))).rejects.toThrow(
      /missing or unreadable|integrity binding mismatch/,
    );
  });

  it("a mutated sibling sidecar fails closed", async () => {
    const bound = boundModule();
    const WA = installHook(
      snippetForBound(bound),
      new Map([[SIDECAR_URL, new TextEncoder().encode("tampered\n")]]),
    );
    await expect(WA.instantiate(Uint8Array.from(bound))).rejects.toThrow(
      /integrity binding mismatch/,
    );
  });

  it("a missing sidecar (fetch fails) fails closed", async () => {
    const bound = boundModule();
    const WA = installHook(snippetForBound(bound), new Map());
    await expect(WA.instantiate(Uint8Array.from(bound))).rejects.toThrow(
      /integrity binding mismatch/,
    );
  });

  it("an unrelated module still instantiates (pass-through)", async () => {
    const bound = boundModule();
    const WA = installHook(
      snippetForBound(bound),
      new Map([[SIDECAR_URL, SIDECAR_BYTES]]),
    );
    const { instance } = await WA.instantiate(
      Uint8Array.from(fixtureEmptyModule()),
    );
    expect(instance.exports.compute_score).toBeUndefined();
  });

  it("instantiateStreaming and compileStreaming verify a clone before native compile", async () => {
    const bound = boundModule();
    const stripped = stripWasmSidecarCustomSection(bound);
    const WA = installHook(
      snippetForBound(bound),
      new Map([[SIDECAR_URL, SIDECAR_BYTES]]),
    );

    const response = wasmResponse(bound);
    const { instance } = await WA.instantiateStreaming(response);
    // The verifier reads a clone; the native API then consumes the original.
    expect(response.bodyUsed).toBe(true);
    expect(response.headers.get("Content-Type")).toBe("application/wasm");
    expect((instance.exports.compute_score as (x: number) => number)(1)).toBe(49);

    const mod = await WA.compileStreaming(Promise.resolve(wasmResponse(bound)));
    expect(mod).toBeInstanceOf(WA.Module as never);

    await expect(
      WA.instantiateStreaming(wasmResponse(stripped)),
    ).rejects.toThrow(/missing or unreadable|integrity binding mismatch/);
    await expect(
      WA.compileStreaming(wasmResponse(stripped)),
    ).rejects.toThrow(/missing or unreadable|integrity binding mismatch/);
  });

  it("instantiateStreaming fails closed when a sibling sidecar was altered", async () => {
    const bound = boundModule();
    const WA = installHook(
      snippetForBound(bound),
      new Map([[SIDECAR_URL, new TextEncoder().encode("tampered\n")]]),
    );

    await expect(
      WA.instantiateStreaming(wasmResponse(bound)),
    ).rejects.toThrow(/integrity binding mismatch/);
  });

  it("entangle is idempotent via the shared loader marker", () => {
    const bound = boundModule();
    const once = entangleWasmBrowserLoaderWithSidecars({
      loaderSource: '"use strict";\nconsole.log(1);\n',
      wasmBytes: bound,
      carrier: "script",
      baseUrl: BASE_URL,
    });
    expect(once.code).toContain(WASM_SIDECAR_LOADER_MARKER);
    expect(once.inject.schema).toBe(SIDECAR_ENTANGLE_SCHEMA);
    expect(once.codeIdentityHex).toBe(computeWasmSidecarCodeIdentity(bound));
    const twice = entangleWasmBrowserLoaderWithSidecars({
      loaderSource: once.code,
      wasmBytes: bound,
      carrier: "script",
      baseUrl: BASE_URL,
    });
    expect(twice.code).toBe(once.code);
  });

  it("honesty: shipping the browser snippet without wiring keeps the host-verify-only gap", () => {
    const gaps = collectDefenseScoreGaps({
      detectedFormat: "wasm",
      sidecarEntangleEnabled: true,
    });
    expect(gaps.map((g) => g.id)).toContain("wasm-sidecar-host-verify-only");
  });
});
