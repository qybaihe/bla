import vm from "node:vm";
import { describe, expect, it } from "vitest";
import { generateSidecarWasmBrowserLoaderSnippet } from "../src/shields/runtime/wasm-browser-sidecar-loader.js";

/**
 * The snippet's header promises it "fails closed at load time". On a host
 * without `crypto.subtle` it used to set an IIFE-local binding and `return`,
 * leaving `WebAssembly.instantiate` / `compile` unpatched — the protected module
 * then loaded unverified with no error. The Node sibling throws at load for the
 * same condition; the browser hook must do the same.
 */
describe("browser WASM sidecar loader fail-closed", () => {
  const preamble = generateSidecarWasmBrowserLoaderSnippet({
    codeIdentityHex: "a".repeat(64),
    carrier: "script",
  }).preamble;

  it("throws at load when WebCrypto is unavailable", () => {
    const context = vm.createContext({
      WebAssembly: { instantiate() {} },
      console,
    });
    expect(() => vm.runInContext(preamble, context)).toThrow(/WebCrypto/i);
  });
});