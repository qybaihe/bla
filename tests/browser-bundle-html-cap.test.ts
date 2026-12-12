import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { classifyBrowserBundlesWithStatus } from "../src/engine/browser-bundle.js";

const dirs: string[] = [];
function tempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-browser-cap-"));
  dirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/**
 * The HTML evidence walk stops at 64 pages. A silent stop looks identical to a
 * complete scan, and an incomplete scan can leave a browser bundle classified
 * as Node (which ships an integrity binding the page cannot load), so the cap
 * has to be visible to the caller.
 */
describe("browser bundle HTML scan cap", () => {
  it("reports the scan as truncated when more pages exist than the cap allows", () => {
    const dir = tempDir();
    const assets = join(dir, "assets");
    mkdirSync(assets);
    writeFileSync(join(assets, "app.js"), "const value = 1;\nmodule.exports = { value };\n");
    for (let i = 0; i < 70; i += 1) {
      writeFileSync(join(assets, `page-${i}.html`), '<script src="./app.js"></script>');
    }

    const report = classifyBrowserBundlesWithStatus(
      [{ path: join(assets, "app.js"), relativePath: "assets/app.js" }],
      dir,
    );

    expect(report.htmlScanTruncated).toBe(true);
    expect(report.htmlFilesScanned).toBeLessThanOrEqual(64);
    // The JS page asset is still recognised from the pages that were read.
    expect(report.verdicts.get(join(assets, "app.js"))).toBeDefined();
  });

  it("is not truncated when every page fits inside the cap", () => {
    const dir = tempDir();
    const assets = join(dir, "assets");
    mkdirSync(assets);
    writeFileSync(join(assets, "app.js"), "const value = 1;\nmodule.exports = { value };\n");
    writeFileSync(join(assets, "index.html"), '<script src="./app.js"></script>');

    const report = classifyBrowserBundlesWithStatus(
      [{ path: join(assets, "app.js"), relativePath: "assets/app.js" }],
      dir,
    );

    expect(report.htmlScanTruncated).toBe(false);
    expect(report.htmlFilesScanned).toBe(1);
  });
});
