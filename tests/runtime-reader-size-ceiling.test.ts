import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  buildEsmPrehoistCaptureDataUrl,
  generateSelfSealSnippet,
} from "../src/shields/runtime/self-seal.js";
import {
  bindWasmSidecarEntanglement,
  computeSidecarBindingDigest,
  generateSidecarJsPreamble,
  generateSidecarPythonPreamble,
  generateSidecarWasmLoaderSnippet,
  generateSidecarPycLoaderSnippet,
  computeWasmSidecarCodeIdentity,
} from "../src/shields/runtime/sidecar-entangle.js";
import { generateSidecarWasmBrowserLoaderSnippet } from "../src/shields/runtime/wasm-browser-sidecar-loader.js";
import { generateSidecarAsarMainJsPreamble } from "../src/shields/runtime/sidecar-loaders/asar.js";
import { SeededPrng } from "../src/core/prng.js";
import { PY3, python3 } from "./helpers/python-interpreter.js";

/**
 * The offline verifier refuses to read a bound sidecar above
 * `MAX_SIDECAR_VERIFY_PART_BYTES` (256 MiB) instead of loading it whole, but
 * the generated runtime readers (self-seal `_readRaw`, the JS/Python sidecar
 * preambles, the Node/browser WASM loader hooks and the ASAR main-JS preamble)
 * read whatever path they are handed with no ceiling. A protected program
 * whose sibling/entry/sidecar is made very large after protection (a sparse
 * multi-GB file) would allocate that size at load time on every measurement.
 *
 * These tests lower the ceiling through the generators' `maxReadBytes` option
 * (the same pattern as `collectSidecarVerifyParts({ maxBytes })`) so the
 * refusal is exercised without a 256 MiB fixture.
 */
const dirs: string[] = [];
function scratch(name: string): string {
  const dir = mkdtempSync(join(tmpdir(), `bla-runtime-read-ceiling-${name}-`));
  dirs.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function sparse(path: string, size: number, head = ""): void {
  writeFileSync(path, head, "utf8");
  truncateSync(path, size);
}

function runNode(dir: string, file: string, args: string[] = []): { status: number; out: string } {
  const r = spawnSync(process.execPath, [file, ...args], {
    cwd: dir,
    encoding: "utf8",
    timeout: 15_000,
  });
  return { status: r.status ?? 1, out: `${r.stderr ?? ""}${r.stdout ?? ""}` };
}

function hasPython(): boolean {
  return PY3 !== null;
}

describe("self-seal runtime reader enforces a read ceiling", () => {
  it("hard-fails instead of allocating a sibling above the ceiling", () => {
    const dir = scratch("self-seal");
    sparse(join(dir, "sib.bin"), 64, "");
    const snippet = generateSelfSealSnippet(new SeededPrng("ceiling-self-seal"), {
      siblingPaths: ["sib.bin"],
      expectedSiblingSha256: { "sib.bin": "a".repeat(64) },
      hardFailOnSiblingMismatch: true,
      maxReadBytes: 16,
    });
    const entry = join(dir, "entry.cjs");
    writeFileSync(entry, `${snippet.code}\nconsole.log("RAN");\n`, "utf8");
    const res = runNode(dir, entry);
    expect(res.status).not.toBe(0);
    expect(res.out).toMatch(/integrity check failed/);
    expect(res.out).not.toContain("RAN");
  });

  it("still measures a sibling under the ceiling", () => {
    const dir = scratch("self-seal-ok");
    writeFileSync(join(dir, "sib.bin"), "tiny", "utf8");
    const snippet = generateSelfSealSnippet(new SeededPrng("ceiling-self-seal-ok"), {
      siblingPaths: ["sib.bin"],
      hardFailOnSiblingMismatch: true,
      maxReadBytes: 65536,
    });
    const entry = join(dir, "entry.cjs");
    writeFileSync(entry, `${snippet.code}\nconsole.log("RAN");\n`, "utf8");
    const res = runNode(dir, entry);
    expect(res.status, res.out).toBe(0);
    expect(res.out).toContain("RAN");
  });

  it("the ESM pre-hoist capture reader enforces its ceiling", () => {
    // The data URL module exports r(p); load it as a module in a child process.
    const dir = scratch("self-seal-esm");
    sparse(join(dir, "sib.bin"), 64, "");
    const mod = join(dir, "probe.mjs");
    writeFileSync(
      mod,
      `import { r } from ${JSON.stringify(buildEsmPrehoistCaptureDataUrl(16))};\n` +
        `try { r(${JSON.stringify(join(dir, "sib.bin"))}); console.log("READ_OK"); } catch (e) { console.log("THREW:" + e.message); }\n`,
      "utf8",
    );
    const res = runNode(dir, mod);
    expect(res.status, res.out).toBe(0);
    expect(res.out).toContain("THREW:");
    expect(res.out).not.toContain("READ_OK");
  });
});

describe("generated sidecar readers enforce a read ceiling", () => {
  it("JS preamble hard-fails when a sidecar is above the ceiling", () => {
    const dir = scratch("js-preamble");
    sparse(join(dir, "sib.bin"), 64, "");
    const entryPath = "main.js";
    const sibName = "sib.bin";
    const sibBytes = readFileSync(join(dir, sibName));
    const digest = computeSidecarBindingDigest(
      { pathLabel: entryPath, bytes: new TextEncoder().encode("module.exports = {};\n") },
      [{ pathLabel: sibName, bytes: sibBytes }],
      "ceiling-js",
    );
    const inject = generateSidecarJsPreamble({
      entryPath,
      sidecarPaths: [sibName],
      seedTag: "ceiling-js",
      expectedHex: digest.hex,
      maxReadBytes: 16,
    });
    const entry = join(dir, entryPath);
    writeFileSync(entry, `${inject.preamble}\nconsole.log("RAN");\n`, "utf8");
    const res = runNode(dir, entry);
    expect(res.status).not.toBe(0);
    expect(res.out).toMatch(/integrity binding mismatch/);
  });

  it.skipIf(!hasPython())("Python preamble raises when a sidecar is above the ceiling", () => {
    const dir = scratch("py-preamble");
    sparse(join(dir, "sib.bin"), 64, "");
    const entryPath = "main.py";
    const sibName = "sib.bin";
    const sibBytes = readFileSync(join(dir, sibName));
    const digest = computeSidecarBindingDigest(
      { pathLabel: entryPath, bytes: new TextEncoder().encode("print('RAN')\n") },
      [{ pathLabel: sibName, bytes: sibBytes }],
      "ceiling-py",
    );
    const inject = generateSidecarPythonPreamble({
      entryPath,
      sidecarPaths: [sibName],
      seedTag: "ceiling-py",
      expectedHex: digest.hex,
      maxReadBytes: 16,
    });
    const entry = join(dir, entryPath);
    writeFileSync(entry, `${inject.preamble}\nprint("RAN")\n`, "utf8");
    const r = spawnSync(python3(), [entryPath], { cwd: dir, encoding: "utf8", timeout: 15_000 });
    expect(r.status).not.toBe(0);
    expect(`${r.stderr}${r.stdout}`).toMatch(/integrity binding mismatch/);
    expect(`${r.stderr}${r.stdout}`).not.toContain("RAN");
  });

  it("Node WASM loader hook fails closed when a sidecar in the note is above the ceiling", () => {
    const dir = scratch("wasm-node");
    const wasmBytes = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
      0x03, 0x02, 0x01, 0x00,
      0x07, 0x11, 0x01, 0x0d, 0x63, 0x6f, 0x6d, 0x70,
      0x75, 0x74, 0x65, 0x5f, 0x73, 0x63, 0x6f, 0x72,
      0x65, 0x00, 0x00,
      0x0a, 0x0c, 0x01, 0x0a, 0x00, 0x20, 0x00, 0x41,
      0x2a, 0x6c, 0x41, 0x07, 0x6a, 0x0b,
    ]);
    const identity = computeWasmSidecarCodeIdentity(wasmBytes);
    const hook = generateSidecarWasmLoaderSnippet({
      codeIdentityHex: identity,
      carrier: "commonjs",
      maxReadBytes: 16,
    });
    // Sidecar bound note planted into a wasm custom section via the host helper.
    sparse(join(dir, "sib.bin"), 64, "");
    writeFileSync(
      join(dir, "loader.cjs"),
      `${hook.preamble}\n` +
        `const fs = require("node:fs");\n` +
        `const bytes = fs.readFileSync(__dirname + "/core.wasm");\n` +
        `WebAssembly.instantiate(bytes).then(() => console.log("RAN")).catch((e) => { console.error(e.message); process.exit(1); });\n`,
      "utf8",
    );
    // Bind the wasm entry to the oversized sidecar so the note lists it.
    const sibBytes = readFileSync(join(dir, "sib.bin"));
    const bound = bindWasmSidecarEntanglement({
      entryPath: "core.wasm",
      sidecarPaths: ["sib.bin"],
      seedTag: "ceiling-wasm",
      entryBytes: wasmBytes,
      sidecarBytes: [sibBytes],
    });
    writeFileSync(join(dir, "core.wasm"), bound.bytes);
    const res = runNode(dir, join(dir, "loader.cjs"));
    expect(res.status).not.toBe(0);
    expect(res.out).toMatch(/integrity binding mismatch/);
    expect(res.out).not.toContain("RAN");
  });

  it("browser WASM loader hook fails closed instead of hashing an oversized sidecar response", async () => {
    const wasmBytes = Buffer.from([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
      0x03, 0x02, 0x01, 0x00,
      0x07, 0x11, 0x01, 0x0d, 0x63, 0x6f, 0x6d, 0x70,
      0x75, 0x74, 0x65, 0x5f, 0x73, 0x63, 0x6f, 0x72,
      0x65, 0x00, 0x00,
      0x0a, 0x0c, 0x01, 0x0a, 0x00, 0x20, 0x00, 0x41,
      0x2a, 0x6c, 0x41, 0x07, 0x6a, 0x0b,
    ]);
    const big = new TextEncoder().encode("x".repeat(4096));
    const bound = bindWasmSidecarEntanglement({
      entryPath: "core.wasm",
      sidecarPaths: ["sib.bin"],
      seedTag: "ceiling-browser",
      entryBytes: wasmBytes,
      sidecarBytes: [big],
    });
    const hook = generateSidecarWasmBrowserLoaderSnippet({
      codeIdentityHex: computeWasmSidecarCodeIdentity(bound.bytes),
      carrier: "script",
      maxReadBytes: bound.bytes.length + 16,
    });
    const wasmResponse = () =>
      new Response(new Uint8Array(bound.bytes), {
        status: 200,
        headers: { "Content-Type": "application/wasm" },
      });
    const sandbox: Record<string, unknown> = {
      WebAssembly: { Module: class {}, instantiate: async () => ({}) },
      crypto: globalThis.crypto,
      fetch: (input: unknown) => {
        const url = typeof input === "string" ? input : (input as { href: string }).href;
        if (url.endsWith("core.wasm")) return Promise.resolve(wasmResponse());
        return Promise.resolve({
          ok: true,
          headers: { get: (name: string) => (name.toLowerCase() === "content-length" ? String(big.byteLength) : null) },
          arrayBuffer: () => Promise.resolve(big.buffer.slice(0)),
        });
      },
      document: { currentScript: { src: "https://app.example/loader.js" }, baseURI: "https://app.example/" },
      location: { href: "https://app.example/loader.js" },
      TextEncoder, TextDecoder, URL, Response, Uint8Array, ArrayBuffer, Promise, Reflect, Array, Object, JSON, RegExp, Error, String, Number,
      console,
    };
    sandbox.self = { location: { href: "https://app.example/loader.js" } };
    const vm = await import("node:vm");
    vm.runInContext(hook.preamble, vm.createContext(sandbox));
    const wasm = sandbox.WebAssembly as { instantiate: (b: Uint8Array) => Promise<unknown> };
    await expect(wasm.instantiate(new Uint8Array(bound.bytes))).rejects.toThrow(/integrity binding mismatch/);
  });

  it.skipIf(!hasPython())("Python .pyc loader hook fails closed when the pinned artifact is above the ceiling", () => {
    const dir = scratch("pyc-loader");
    // A sparse file larger than the ceiling stands in for the protected .pyc.
    sparse(join(dir, "sample.pyc"), 64, "");
    const hook = generateSidecarPycLoaderSnippet({
      codeIdentityHex: "b".repeat(64),
      pycRelPaths: ["sample.pyc"],
      maxReadBytes: 16,
    });
    writeFileSync(join(dir, "loader.py"), `${hook.preamble}\nprint("RAN")\n`, "utf8");
    const r = spawnSync(python3(), ["loader.py"], { cwd: dir, encoding: "utf8", timeout: 15_000 });
    expect(r.status).not.toBe(0);
    expect(`${r.stderr}${r.stdout}`).toMatch(/integrity binding mismatch/);
    expect(`${r.stderr}${r.stdout}`).not.toContain("RAN");
  });

  it("ASAR main JS preamble fails closed when a sidecar member is above the ceiling", () => {
    const bridgePath = "enclave/hardware-tee-bridge.js";
    const bridgeBytes = Buffer.from("bridge-body\n");
    const entryLabel = "app.asar";
    const digest = computeSidecarBindingDigest(
      { pathLabel: entryLabel, bytes: Buffer.from("ignored") },
      [{ pathLabel: bridgePath, bytes: bridgeBytes }],
      "ceiling-asar",
    );
    const inject = generateSidecarAsarMainJsPreamble({
      entryPath: entryLabel,
      mainRelativePath: "main.js",
      sidecarPaths: [bridgePath],
      seedTag: "ceiling-asar",
      expectedHex: digest.hex,
      maxReadBytes: 4,
    });
    const dir = scratch("asar");
    // Main JS sits at the asar root so the member read path equals bridgePath.
    const mainFile = join(dir, "main.js");
    writeFileSync(mainFile, `${inject.preamble}\nconsole.log("RAN");\n`, "utf8");
    const bridge = join(dir, bridgePath);
    mkdirSync(join(dir, "enclave"), { recursive: true });
    writeFileSync(bridge, "too-large-bridge-body\n", "utf8");
    const res = runNode(dir, mainFile);
    expect(res.status).not.toBe(0);
    expect(res.out).toMatch(/integrity binding mismatch/);
  });
});
