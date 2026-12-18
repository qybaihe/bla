import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";
import { protectTarget } from "../src/engine/protector.js";
import { packAsarBuffer } from "../src/shields/formats/asar.js";

/**
 * Container audits aggregate member parse statuses worst-wins: a member Babel
 * cannot parse marks the container `failed`, a member parsed only with error
 * recovery marks it `recovered`, and nested container members (such as HTML
 * bundles in a directory) propagate their own status to the parent tree.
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

// Babel cannot recover from an unterminated parameter list: analyzeJsSourceForAudit
// catches the parse exception and reports `failed`.
const FAILED_JS = "export function broken( {\n";
// Top-level `return` is valid CommonJS; Babel parses the AST with `errorRecovery`
// and records "'return' outside of function", so the analyzer reports `recovered`.
const RECOVERED_CJS = "if (!module.parent) return;\nmodule.exports = 1;\n";
const GOOD_JS = "export const ok = 1;\n";

describe("member parse failures are not a finished scan", () => {
  it("reports failed for an ASAR with an unparseable JS member", () => {
    const root = scratch();
    const asar = packAsarBuffer([
      { relativePath: "good.js", content: Buffer.from(GOOD_JS) },
      { relativePath: "bad.js", content: Buffer.from(FAILED_JS) },
    ]);
    const path = join(root, "app.asar");
    writeFileSync(path, asar);

    expect(auditTarget(path).reaSimulation.parseStatus).toBe("failed");
  });

  it("reports failed for a directory with an unparseable JS member", () => {
    const root = scratch();
    writeFileSync(join(root, "good.js"), GOOD_JS);
    writeFileSync(join(root, "bad.js"), FAILED_JS);

    expect(auditTarget(root).reaSimulation.parseStatus).toBe("failed");
  });

  it("reports recovered for ASAR, directory, and HTML members parsed with error recovery", () => {
    const root = scratch();
    const asarPath = join(root, "app.asar");
    writeFileSync(
      asarPath,
      packAsarBuffer([
        { relativePath: "good.js", content: Buffer.from(GOOD_JS) },
        { relativePath: "cjs.cjs", content: Buffer.from(RECOVERED_CJS) },
      ]),
    );
    const dir = join(root, "tree");
    mkdirSync(dir);
    writeFileSync(join(dir, "good.js"), GOOD_JS);
    writeFileSync(join(dir, "cjs.cjs"), RECOVERED_CJS);
    const htmlPath = join(root, "index.html");
    writeFileSync(htmlPath, `<!doctype html><script>${RECOVERED_CJS}</script>`);

    expect(auditTarget(asarPath).reaSimulation.parseStatus).toBe("recovered");
    expect(auditTarget(dir).reaSimulation.parseStatus).toBe("recovered");
    expect(auditTarget(htmlPath).reaSimulation.parseStatus).toBe("recovered");
  });

  it("keeps failed when a later recovered member is aggregated in directory, ASAR, and HTML", () => {
    const root = scratch();
    const dir = join(root, "tree");
    mkdirSync(dir);
    writeFileSync(join(dir, "a-failed.js"), FAILED_JS);
    writeFileSync(join(dir, "z-recovered.cjs"), RECOVERED_CJS);

    const asarPath = join(root, "app.asar");
    writeFileSync(
      asarPath,
      packAsarBuffer([
        { relativePath: "a-failed.js", content: Buffer.from(FAILED_JS) },
        { relativePath: "z-recovered.cjs", content: Buffer.from(RECOVERED_CJS) },
      ]),
    );

    const htmlPath = join(root, "index.html");
    writeFileSync(
      htmlPath,
      `<!doctype html><script>${FAILED_JS}</script><script>${RECOVERED_CJS}</script>`,
    );

    expect(auditTarget(dir).reaSimulation.parseStatus).toBe("failed");
    expect(auditTarget(asarPath).reaSimulation.parseStatus).toBe("failed");
    expect(auditTarget(htmlPath).reaSimulation.parseStatus).toBe("failed");
  });

  it("propagates nested HTML bundle parse status into the parent directory audit", () => {
    const root = scratch();
    const failedDir = join(root, "failed-tree");
    mkdirSync(failedDir);
    writeFileSync(join(failedDir, "good.js"), GOOD_JS);
    writeFileSync(
      join(failedDir, "page.html"),
      `<!doctype html><script>${GOOD_JS}</script><script>${FAILED_JS}</script>`,
    );
    expect(auditTarget(failedDir).reaSimulation.parseStatus).toBe("failed");

    const recoveredDir = join(root, "recovered-tree");
    mkdirSync(recoveredDir);
    writeFileSync(join(recoveredDir, "good.js"), GOOD_JS);
    writeFileSync(
      join(recoveredDir, "page.html"),
      `<!doctype html><script>${RECOVERED_CJS}</script>`,
    );
    expect(auditTarget(recoveredDir).reaSimulation.parseStatus).toBe("recovered");
  });

  it("keeps BLA_PROTECTED for a hardened tree with a recovered CommonJS member", () => {
    const root = scratch();
    const source = join(root, "source.js");
    writeFileSync(
      source,
      'export function verifyLicense(key) { return key.startsWith("ENT-") && key.length === 28; }\n',
    );
    const tree = join(root, "tree");
    mkdirSync(tree);
    protectTarget({
      inputPath: source,
      outputPath: join(tree, "app.js"),
      intensity: "bankrupt",
      seed: "recovered-member-verdict",
    });
    writeFileSync(join(tree, "cjs.cjs"), RECOVERED_CJS);

    const report = auditTarget(tree);
    expect(report.reaSimulation.parseStatus).toBe("recovered");
    expect(report.protectionStatus).toBe("BLA_PROTECTED");
    expect(report.headlineWarning).toContain("SHIELD ACTIVE");
  });

  it("still calls a container fully parsed when every member parses", () => {
    const root = scratch();
    const asar = packAsarBuffer([
      { relativePath: "one.js", content: Buffer.from("export const one = 1;\n") },
      { relativePath: "two.js", content: Buffer.from("export const two = 2;\n") },
    ]);
    const path = join(root, "app.asar");
    writeFileSync(path, asar);

    expect(auditTarget(path).reaSimulation.parseStatus).toBe("complete");
  });
});
