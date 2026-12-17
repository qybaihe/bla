import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";
import { packAsarBuffer } from "../src/shields/formats/asar.js";

/**
 * A member that does not parse is a member the audit did not understand, so
 * the container that holds it was not fully scanned either. The HTML-bundle
 * branch already propagates each inline script's parse status; the ASAR branch
 * and the directory branch did not, so an archive or tree with one unparseable
 * member could still report a finished scan and a protected verdict.
 */

const roots: string[] = [];
function scratch(): string {
  const root = mkdtempSync(join(tmpdir(), "bla-member-parse-"));
  roots.push(root);
  return root;
}
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

// A syntax error Babel reports but recovers from, so the analyzer sees a tree
// and still marks the parse as recovered rather than complete.
const BROKEN_JS = "export function broken( {\n";

describe("member parse failures are not a finished scan", () => {
  it("does not call an ASAR fully parsed when a member fails to parse", () => {
    const root = scratch();
    const asar = packAsarBuffer([
      { relativePath: "good.js", content: Buffer.from("export const ok = 1;\n") },
      { relativePath: "bad.js", content: Buffer.from(BROKEN_JS) },
    ]);
    const path = join(root, "app.asar");
    writeFileSync(path, asar);

    const report = auditTarget(path);

    expect(report.reaSimulation.parseStatus).not.toBe("complete");
  });

  it("does not call a directory fully parsed when a JS member fails to parse", () => {
    const root = scratch();
    writeFileSync(join(root, "good.js"), "export const ok = 1;\n");
    writeFileSync(join(root, "bad.js"), BROKEN_JS);

    const report = auditTarget(root);

    expect(report.reaSimulation.parseStatus).not.toBe("complete");
  });

  it("still calls a container fully parsed when every member parses", () => {
    const root = scratch();
    const asar = packAsarBuffer([
      { relativePath: "one.js", content: Buffer.from("export const one = 1;\n") },
      { relativePath: "two.js", content: Buffer.from("export const two = 2;\n") },
    ]);
    const path = join(root, "app.asar");
    writeFileSync(path, asar);

    const report = auditTarget(path);

    expect(report.reaSimulation.parseStatus).toBe("complete");
  });
});