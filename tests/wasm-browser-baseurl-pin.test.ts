import { describe, expect, it } from "vitest";
import { generateSidecarWasmBrowserLoaderSnippet } from "../src/shields/runtime/wasm-browser-sidecar-loader.js";

// SF-22: a baked baseUrl must be pinned to an absolute http(s) origin at
// generation time, and the emitted snippet must refuse cross-origin sidecar
// resolution instead of trusting whatever page URL happens to be current.
const ID = "a".repeat(64);

describe("browser loader baseUrl pinning", () => {
  it("pins an http(s) baseUrl into the snippet and enforces same-origin fetch", () => {
    const out = generateSidecarWasmBrowserLoaderSnippet({
      codeIdentityHex: ID,
      carrier: "script",
      baseUrl: "https://cdn.example/app/",
    });
    expect(out.preamble).toContain("https://cdn.example/app/");
    expect(out.preamble).toMatch(/__sameOrigin|origin/);
  });

  it("refuses a non-http(s) baseUrl at generation time", () => {
    expect(() =>
      generateSidecarWasmBrowserLoaderSnippet({
        codeIdentityHex: ID,
        carrier: "script",
        baseUrl: "javascript:alert(1)",
      }),
    ).toThrow(/baseUrl|http/i);
    expect(() =>
      generateSidecarWasmBrowserLoaderSnippet({
        codeIdentityHex: ID,
        carrier: "script",
        baseUrl: "//evil.example/",
      }),
    ).toThrow(/baseUrl|http/i);
  });
});
