import type * as NodeFs from "node:fs";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { detectArtifactFormat } from "../src/core/detector.js";
import { auditTarget } from "../src/engine/auditor.js";
import { discoverHardenTargets } from "../src/engine/harden.js";

// Inject an open failure for specific basenames so the unreadable-artifact
// contract is exercised on Windows and root too, where chmod 000 stays readable.
const deniedOpens = new Set<string>();
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof NodeFs>();
  const openSync = ((path: unknown, ...rest: unknown[]) => {
    if ([...deniedOpens].some((suffix) => String(path).endsWith(suffix))) {
      const error = new Error(
        `EACCES: permission denied, open '${String(path)}'`,
      ) as NodeJS.ErrnoException;
      error.code = "EACCES";
      throw error;
    }
    return (actual.openSync as unknown as (p: unknown, ...r: unknown[]) => unknown)(path, ...rest);
  }) as typeof actual.openSync;
  return { ...actual, default: actual, openSync };
});

const roots: string[] = [];
function scratch(): string {
  const root = mkdtempSync(join(tmpdir(), "bla-detect-unreadable-"));
  roots.push(root);
  return root;
}
afterEach(() => {
  deniedOpens.clear();
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe("unreadable artifacts during detection and discovery", () => {
  it("still classifies a readable file", () => {
    const root = scratch();
    const file = join(root, "entry.js");
    writeFileSync(file, "console.log('x');\n");
    expect(detectArtifactFormat(file)).toBe("javascript");
  });

  it("reports a missing path as unknown", () => {
    const root = scratch();
    expect(detectArtifactFormat(join(root, "missing.js"))).toBe("unknown");
  });

  it("harden discovery keeps readable artifacts and names the one it cannot open", () => {
    const root = scratch();
    writeFileSync(join(root, "ok.js"), "module.exports = 1;\n");
    writeFileSync(join(root, "locked.js"), "module.exports = 2;\n");
    deniedOpens.add(join("locked.js"));

    const discovery = discoverHardenTargets(root);

    expect(discovery.artifacts.map((a) => a.relativePath)).toEqual(["ok.js"]);
    expect(discovery.readErrors).toHaveLength(1);
    expect(discovery.readErrors[0]).toContain("locked.js: EACCES");
  });

  it("directory audit names an unreadable non-JS artifact instead of aborting", () => {
    const root = scratch();
    writeFileSync(join(root, "ok.js"), "module.exports = 1;\n");
    writeFileSync(join(root, "locked.wasm"), Buffer.from([0x00, 0x61, 0x73, 0x6d, 1, 0, 0, 0]));
    deniedOpens.add(join("locked.wasm"));

    const report = auditTarget(root);

    expect(report.unreadableFiles).toEqual(["locked.wasm"]);
    expect(report.reaSimulation.parseStatus).toBe("partial");
  });

  it("single-file audit still records an open failure instead of misreporting an unsupported format", () => {
    const root = scratch();
    const file = join(root, "locked.js");
    writeFileSync(file, "module.exports = 1;\n");
    deniedOpens.add(join("locked.js"));

    const report = auditTarget(file);

    expect(report.detectedFormat).toBe("unknown");
    expect(report.unreadableFiles).toEqual(["locked.js: EACCES"]);
    expect(report.reaSimulation.parseStatus).toBe("partial");
  });
});
