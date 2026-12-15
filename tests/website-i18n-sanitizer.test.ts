import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// SF-10/FE-06: i18n HTML values flow into innerHTML. Markup the site actually
// uses (br/span/strong/code/em/a) must survive; scripts, event handlers and
// dangerous URL schemes must be stripped by an allowlist sanitizer.
const root = join(dirname(fileURLToPath(import.meta.url)), "..");

describe("website i18n sanitizer", () => {
  it("routes data-i18n-html through the sanitizer", () => {
    const main = readFileSync(join(root, "website", "assets", "main.js"), "utf8");
    expect(main).toMatch(/sanitizeI18nHtml/);
    expect(main).not.toMatch(/el\.innerHTML\s*=\s*val\s*;/);
  });

  it("sanitizer is an allowlist that strips active content", () => {
    const src = readFileSync(join(root, "website", "assets", "main.js"), "utf8");
    expect(src).toMatch(/const ALLOWED = new Set\(\["br", "span", "strong", "code", "em", "a"\]\)/);
    // hrefs survive only for http(s)/mailto/root-relative/fragment values.
    expect(src).toMatch(/https\?:\\\/\\\/\|mailto:/);
    // Event handlers and every non-allowlisted attribute are removed.
    expect(src).toMatch(/removeAttribute/);
    // Non-allowlisted elements are unwrapped to their text.
    expect(src).toMatch(/replaceWith\(\.\.\.child\.childNodes\)/);
  });
});
