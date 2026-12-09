import { describe, expect, it } from "vitest";
import {
  extractStringLiterals,
  lintPlaintextSecretsSource,
} from "../src/engine/plaintext-secret-lint.js";

/**
 * The HTML fallback exists for real markup. A JavaScript/TypeScript source that
 * merely mentions `<script` (a UI string, a sanitizer regex, a template) is not
 * markup, and switching it to attribute-only extraction hides every object,
 * array, call and return literal — including a shipped cleartext secret.
 */
describe("plaintext-secret extraction on JS that mentions <script", () => {
  const source = [
    'const tpl = "<script src=\\"https://cdn.example/x.js\\"></script>";',
    'const cfg = { apiToken: "a1b2c3d4e5f6a7b8c9d0a1b2c3d4e5f6" };',
  ].join("\n");

  it("extracts object-literal values from a parsed JS source", () => {
    expect(extractStringLiterals(source)).toContain(
      "a1b2c3d4e5f6a7b8c9d0a1b2c3d4e5f6",
    );
  });

  it("still refuses a cleartext high-entropy secret in that file", () => {
    const report = lintPlaintextSecretsSource(source, { path: "panel.js" });
    expect(report.shouldRefuseBankrupt).toBe(true);
  });
});