import vm from "node:vm";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  detectBrowserWasmLoaderCarrier,
  isSafeBrowserWasmJsLoader,
  selectBrowserWasmJsLoader,
  WASM_SIDECAR_LOADER_MARKER,
  WASM_SIDECAR_SECTION_NAME,
} from "../src/shields/runtime/sidecar-entangle.js";
import { inspectWasmBinary } from "../src/shields/formats/wasm.js";
import { hardenProject } from "../src/engine/harden.js";
import { protectTarget } from "../src/engine/protector.js";
import { verifyTarget } from "../src/engine/verifier.js";

/** Minimal WASM exporting compute_score(i32)->i32 = x*42+7. */
function fixtureComputeScore(): Buffer {
  return Buffer.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x06, 0x01, 0x60,
    0x01, 0x7f, 0x01, 0x7f, 0x03, 0x02, 0x01, 0x00, 0x07, 0x11, 0x01, 0x0d,
    0x63, 0x6f, 0x6d, 0x70, 0x75, 0x74, 0x65, 0x5f, 0x73, 0x63, 0x6f, 0x72,
    0x65, 0x00, 0x00, 0x0a, 0x0c, 0x01, 0x0a, 0x00, 0x20, 0x00, 0x41, 0x2a,
    0x6c, 0x41, 0x07, 0x6a, 0x0b,
  ]);
}

const SCRIPT_LOADER = `fetch("./core.wasm").then((r) => WebAssembly.instantiateStreaming(r));\n`;
const OBSERVABLE_SCRIPT_LOADER = `fetch("./core.wasm").then((r) => WebAssembly.instantiateStreaming(r)).then((res) => { globalThis.__blaValue = res.instance.exports.compute_score(1); }).catch((e) => { globalThis.__blaError = String((e && e.message) || e); });\n`;
const MODULE_LOADER = `export async function load() {\n  const res = await fetch(new URL("./core.wasm", import.meta.url));\n  return WebAssembly.instantiateStreaming(res);\n}\n`;

const tempDirs: string[] = [];
function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-wasm-browser-autowire-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("browser WASM loader detection", () => {
  it("accepts fetch + async WASM loaders and picks their carrier", () => {
    expect(
      isSafeBrowserWasmJsLoader({
        source: SCRIPT_LOADER,
        filename: "loader.js",
        wasmBasename: "core.wasm",
      }),
    ).toBe(true);
    expect(detectBrowserWasmLoaderCarrier("loader.js", SCRIPT_LOADER)).toBe("script");
    expect(
      isSafeBrowserWasmJsLoader({
        source: MODULE_LOADER,
        filename: "loader.mjs",
        wasmBasename: "core.wasm",
      }),
    ).toBe(true);
    expect(detectBrowserWasmLoaderCarrier("loader.mjs", MODULE_LOADER)).toBe("module");
    expect(detectBrowserWasmLoaderCarrier("loader.js", MODULE_LOADER)).toBe("module");
  });

  it("refuses Node, sync-only, user-import, minified, test, and already-hooked loaders", () => {
    const nodeLoader = `const fs = require("node:fs");\nconst bytes = fs.readFileSync("./core.wasm");\nWebAssembly.instantiate(bytes);\n`;
    const syncOnly = `fetch("./core.wasm").then((r) => r.arrayBuffer()).then((b) => new WebAssembly.Module(b));\n`;
    const userImport = `import { helper } from "./util.js";\nfetch("./core.wasm").then((r) => WebAssembly.instantiate(r));\n`;
    expect(
      isSafeBrowserWasmJsLoader({ source: nodeLoader, filename: "loader.js", wasmBasename: "core.wasm" }),
    ).toBe(false);
    expect(
      isSafeBrowserWasmJsLoader({ source: syncOnly, filename: "loader.js", wasmBasename: "core.wasm" }),
    ).toBe(false);
    expect(
      isSafeBrowserWasmJsLoader({
        source: userImport,
        filename: "loader.mjs",
        wasmBasename: "core.wasm",
      }),
    ).toBe(false);
    expect(
      isSafeBrowserWasmJsLoader({
        source: SCRIPT_LOADER,
        filename: "loader.min.js",
        wasmBasename: "core.wasm",
      }),
    ).toBe(false);
    expect(
      isSafeBrowserWasmJsLoader({
        source: SCRIPT_LOADER,
        filename: "loader.test.js",
        wasmBasename: "core.wasm",
      }),
    ).toBe(false);
    expect(
      isSafeBrowserWasmJsLoader({
        source: `${SCRIPT_LOADER}// ${WASM_SIDECAR_LOADER_MARKER}\n`,
        filename: "loader.js",
        wasmBasename: "core.wasm",
      }),
    ).toBe(false);
    expect(
      isSafeBrowserWasmJsLoader({
        source: SCRIPT_LOADER,
        filename: "loader.js",
        wasmBasename: "other.wasm",
      }),
    ).toBe(false);
  });

  it("selects stem/loader/index and refuses ambiguous or app files", () => {
    const candidate = (name: string) => ({ name, source: SCRIPT_LOADER });
    expect(
      selectBrowserWasmJsLoader("core.wasm", [
        candidate("helper.js"),
        candidate("loader.js"),
        candidate("index.js"),
      ]),
    ).toBe("loader.js");
    expect(
      selectBrowserWasmJsLoader("core.wasm", [candidate("core.js"), candidate("loader.js")]),
    ).toBe("core.js");
    expect(selectBrowserWasmJsLoader("core.wasm", [candidate("a.js"), candidate("b.js")])).toBeNull();
    expect(selectBrowserWasmJsLoader("core.wasm", [candidate("license.js")])).toBeNull();
  });
});

/** Run a protected classic-script loader against a browser-like sandbox. */
function runBrowserLoaderInVm(
  loaderSource: string,
  wasmBytes: Buffer,
  sidecarBytes: Uint8Array,
): Record<string, unknown> {
  const real = WebAssembly;
  const WA: Record<string, unknown> = {
    instantiate: real.instantiate.bind(real),
    compile: real.compile.bind(real),
    validate: real.validate.bind(real),
    Module: real.Module,
    Instance: real.Instance,
    Memory: real.Memory,
    Table: real.Table,
    instantiateStreaming: real.instantiateStreaming.bind(real),
    compileStreaming: real.compileStreaming.bind(real),
  };
  const sandbox: Record<string, unknown> = {
    WebAssembly: WA,
    crypto: globalThis.crypto,
    fetch: (input: unknown) => {
      const url = typeof input === "string" ? input : (input as { href: string }).href;
      if (url.endsWith("sib.bin")) {
        const ab = sidecarBytes.buffer.slice(
          sidecarBytes.byteOffset,
          sidecarBytes.byteOffset + sidecarBytes.byteLength,
        );
        return Promise.resolve({ ok: true, arrayBuffer: () => Promise.resolve(ab) });
      }
      if (url.endsWith("core.wasm")) {
        return Promise.resolve(
          new Response(new Uint8Array(wasmBytes), {
            status: 200,
            headers: { "Content-Type": "application/wasm" },
          }),
        );
      }
      return Promise.resolve({ ok: false });
    },
    document: {
      currentScript: { src: "https://app.example/loader.js" },
      baseURI: "https://app.example/",
    },
    location: { href: "https://app.example/loader.js" },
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
  sandbox.self = { location: { href: "https://app.example/loader.js" } };
  const context = vm.createContext(sandbox);
  vm.runInContext(loaderSource, context);
  return sandbox;
}

async function waitForSandboxSettled(sandbox: Record<string, unknown>): Promise<void> {
  for (let i = 0; i < 100; i++) {
    if (sandbox.__blaValue !== undefined || sandbox.__blaError !== undefined) return;
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

describe("browser WASM loader auto-wire", () => {
  it("protectTarget prepends the browser hook, plants the section, and clears the honesty gap", () => {
    const dir = makeTempDir();
    const entry = join(dir, "core.wasm");
    writeFileSync(entry, fixtureComputeScore());
    writeFileSync(join(dir, "sib.bin"), "sidecar-payload\n", "utf8");
    writeFileSync(join(dir, "loader.js"), SCRIPT_LOADER, "utf8");

    const res = protectTarget({
      inputPath: entry,
      outputPath: entry,
      intensity: "balanced",
      seed: "pt-wasm-browser-loader",
      wasmPreserveExports: ["compute_score"],
      sidecarEntangle: true,
      sidecarEntanglePaths: ["sib.bin"],
      inPlace: true,
    });
    expect(res.sidecarEntangle).toBe(true);
    expect(res.wasmSidecarLoaderHookApplied).toBe(true);
    expect(res.counteredReaVectors).toContain("wasm-sidecar-entangle");

    const hooked = readFileSync(join(dir, "loader.js"), "utf8");
    expect(hooked).toContain(WASM_SIDECAR_LOADER_MARKER);
    expect(hooked).toContain("crypto.subtle");
    expect(hooked).toContain("fetch(");
    expect(() => new vm.Script(hooked)).not.toThrow();
    expect(inspectWasmBinary(readFileSync(entry)).customSectionNames).toContain(
      WASM_SIDECAR_SECTION_NAME,
    );
    const verification = verifyTarget(entry, undefined, { sidecarEntangleEnabled: true });
    expect((verification.defenseScoreGaps ?? []).map((g) => g.id)).not.toContain(
      "wasm-sidecar-host-verify-only",
    );
  });

  it("auto-wired browser loader verifies in a sandbox and fails closed when the sidecar changes", async () => {
    const dir = makeTempDir();
    const entry = join(dir, "core.wasm");
    writeFileSync(entry, fixtureComputeScore());
    const sidecar = "sidecar-payload\n";
    writeFileSync(join(dir, "sib.bin"), sidecar, "utf8");
    writeFileSync(join(dir, "loader.js"), OBSERVABLE_SCRIPT_LOADER, "utf8");

    const res = protectTarget({
      inputPath: entry,
      outputPath: entry,
      intensity: "balanced",
      seed: "pt-wasm-browser-runtime",
      wasmPreserveExports: ["compute_score"],
      sidecarEntangle: true,
      sidecarEntanglePaths: ["sib.bin"],
      inPlace: true,
    });
    expect(res.wasmSidecarLoaderHookApplied).toBe(true);
    const hooked = readFileSync(join(dir, "loader.js"), "utf8");
    const wasmBytes = readFileSync(entry);

    const intact = runBrowserLoaderInVm(
      hooked,
      wasmBytes,
      new TextEncoder().encode(sidecar),
    );
    await waitForSandboxSettled(intact);
    expect(intact.__blaError).toBeUndefined();
    expect(intact.__blaValue).toBe(49);

    const tamperedSidecar = new TextEncoder().encode("tampered-payload\n");
    const tampered = runBrowserLoaderInVm(hooked, wasmBytes, tamperedSidecar);
    await waitForSandboxSettled(tampered);
    expect(tampered.__blaValue).toBeUndefined();
    expect(String(tampered.__blaError)).toMatch(/integrity binding mismatch/);
  });

  it("hardenProject auto-wires dist/loader.js beside core.wasm", () => {
    const dir = makeTempDir();
    const dist = join(dir, "dist");
    mkdirSync(dist, { recursive: true });
    writeFileSync(join(dist, "core.wasm"), fixtureComputeScore());
    writeFileSync(join(dist, "sib.bin"), "sidecar-payload\n", "utf8");
    writeFileSync(join(dist, "loader.js"), SCRIPT_LOADER, "utf8");

    const report = hardenProject({
      directory: dir,
      intensity: "balanced",
      seed: "harden-wasm-browser-loader",
      sidecarEntangle: true,
      wasmPreserveExports: ["compute_score"],
    });
    expect(report.overallSuccess).toBe(true);
    expect(report.sidecarEntangleError).toBeUndefined();

    const outDist = join(report.outputDirectory, "dist");
    const hooked = readFileSync(join(outDist, "loader.js"), "utf8");
    expect(hooked).toContain(WASM_SIDECAR_LOADER_MARKER);
    expect(() => new vm.Script(hooked)).not.toThrow();
    expect(inspectWasmBinary(readFileSync(join(outDist, "core.wasm"))).customSectionNames).toContain(
      WASM_SIDECAR_SECTION_NAME,
    );
  });
});
