import { mkdirSync, mkdtempSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { classifyBrowserBundlesWithStatus } from "../src/engine/browser-bundle.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("browser bundle unread script visibility", () => {
  it("names an oversized candidate script instead of silently skipping it", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-browser-unread-"));
    dirs.push(dir);
    mkdirSync(join(dir, "assets"));
    const app = join(dir, "assets", "app.js");
    const huge = join(dir, "assets", "huge.js");
    writeFileSync(app, 'import "./huge.js";\ndocument.body.textContent = "x";\n');
    writeFileSync(huge, "export const x = 1;\n");
    truncateSync(huge, 8 * 1024 * 1024 + 1);

    const report = classifyBrowserBundlesWithStatus(
      [
        { path: app, relativePath: "assets/app.js" },
        { path: huge, relativePath: "assets/huge.js" },
      ],
      dir,
    );

    expect(report.unscannedScripts).toEqual(["assets/huge.js"]);
    expect(report.htmlScanTruncated).toBe(false);
  });

  it("reports no unscanned scripts when every candidate was read", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-browser-read-"));
    dirs.push(dir);
    const app = join(dir, "app.js");
    writeFileSync(app, 'document.body.textContent = "x";\n');
    const report = classifyBrowserBundlesWithStatus(
      [{ path: app, relativePath: "app.js" }],
      dir,
    );
    expect(report.unscannedScripts).toEqual([]);
  });
});
