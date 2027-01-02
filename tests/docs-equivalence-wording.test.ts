import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

/**
 * The website used to claim a blanket "100% runtime equivalence", while the
 * README is careful: the benchmark executes JS/WASM fixtures, checks SQLite
 * query parity, and uses format-specific structural checks elsewhere — not
 * every check is an executable equivalence test. Pin the public surfaces to
 * the honest wording so a future edit cannot silently re-blanket the claim.
 * (Translated README/i18n locales are out of scope here; the English source
 * surfaces and the version/count facts are pinned.)
 */

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");

describe("public equivalence wording matches the README caveat", () => {
  it("website hero and overview no longer claim blanket 100% equivalence", () => {
    const index = read("website/index.html");
    expect(index).not.toContain("100% of original runtime behavior");
    expect(index).not.toContain("100% Runtime Equivalence");
    const llms = read("website/llms.txt");
    expect(llms).not.toContain("100% runtime equivalence");
  });

  it("llms.txt does not call the unsigned manifest schema signed", () => {
    const llms = read("website/llms.txt");
    // The schema describes optional signatures; it is not itself a signed
    // schema document.
    expect(llms).not.toContain("Signed Defense Manifest Schema");
    expect(llms).toContain("Defense Manifest Schema (`defense-manifest-v1.json`)");
  });

  it("SECURITY.md supported versions cover the current minor line", () => {
    const security = read("SECURITY.md");
    const [major, minor] = (JSON.parse(read("package.json")) as { version: string }).version.split(".");
    const minorNumber = Number(minor);
    expect(security).toContain(`| ${major}.${minorNumber}.x | Yes |`);
    if (minorNumber > 0) {
      expect(security).not.toContain(`| ${major}.${minorNumber - 1}.x | Yes |`);
    }
  });

  it("STATE.md counts the weave acceptance tests the code defines (7)", () => {
    const state = read("STATE.md");
    expect(state).not.toContain("all 6 `WEAVE_ACCEPTANCE_TESTS`");
    expect(state).toContain("all 7 `WEAVE_ACCEPTANCE_TESTS`");
  });

  it("CONTRIBUTING.md names the current package and softens the absolute claim", () => {
    const contributing = read("CONTRIBUTING.md");
    expect(contributing).toContain("bla-agents");
    expect(contributing).not.toContain("100% side-effect free");
  });
});
