import { mkdirSync, mkdtempSync, rmSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { auditTarget } from "../src/engine/auditor.js";

const dirs: string[] = [];
const dir = (): string => {
  const d = mkdtempSync(join(tmpdir(), "bla-audit-cache-"));
  dirs.push(d);
  return d;
};

afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("auditTarget file cache invalidation", () => {
  it("re-audits an in-place same-length rewrite instead of returning a stale report", () => {
    const root = dir();
    const file = join(root, "app.js");
    writeFileSync(file, "function alpha() { return 1; }\n");
    const first = auditTarget(file);

    writeFileSync(file, "function beta() { return 22; }\nfunction gamma() { return 3; }\n");
    const second = auditTarget(file);
    expect(second.sha256).not.toBe(first.sha256);
    expect(second.reaSimulation.totalFunctions).toBe(2);

    writeFileSync(file, "function zeta() { return 44; }\nfunction gamma() { return 3; }\n");
    const third = auditTarget(file);
    expect(third.byteSize).toBe(second.byteSize);
    expect(third.sha256).not.toBe(second.sha256);
    expect(third.exposedItems.some((e) => e.name === "zeta")).toBe(true);
  });

  it("re-audits a directory when a nested file changes even if the root mtime is restored", () => {
    const root = dir();
    const nested = join(root, "sub");
    mkdirSync(nested);
    const file = join(nested, "app.js");
    writeFileSync(file, "module.exports = 1;\n");
    const first = auditTarget(root);
    const rootStatTime = new Date("2020-01-01T00:00:00Z");
    utimesSync(root, rootStatTime, rootStatTime);

    writeFileSync(file, "module.exports = 2;\n");
    utimesSync(root, rootStatTime, rootStatTime);
    const second = auditTarget(root);
    expect(second.sha256).not.toBe(first.sha256);
  });

  it("preserves the caller's raw path spelling in recommendedCommand across cache hits", () => {
    const root = dir();
    const file = join(root, "app.js");
    writeFileSync(file, "module.exports = 1;\n");
    const rel = relative(process.cwd(), file);

    const viaRelative = auditTarget(rel);
    const viaAbsolute = auditTarget(file);
    const viaRelativeAgain = auditTarget(rel);

    expect(viaRelative.recommendedCommand).toBe(`npx bla-agents protect ${rel}`);
    expect(viaAbsolute.recommendedCommand).toBe(`npx bla-agents protect ${file}`);
    expect(viaRelativeAgain.recommendedCommand).toBe(`npx bla-agents protect ${rel}`);
    expect(viaRelativeAgain.sha256).toBe(viaAbsolute.sha256);
  });
});
