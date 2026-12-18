import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { discoverAndLintSealSidecars } from "../src/engine/seal-commitment-lint.js";
import { discoverAndLintWasmSealXorKnownPlaintext } from "../src/engine/wasm-seal-xor-known-plaintext-lint.js";
import { discoverAndLintWasmXorMaskSidecars } from "../src/engine/wasm-xor-mask-sidecar-lint.js";
import { discoverAndLintBindScope } from "../src/engine/bind-scope.js";

// A permission error cannot be produced portably (chmod 000 is ignored on
// Windows and by root), so inject one read failure for a locked name and pass
// everything else through. The WASM gates read through `openSync`, the seal gate
// and bind-scope through `readFileSync`.
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  const isLocked = (path: unknown): boolean => String(path).includes("locked.");
  const denied = () =>
    Object.assign(new Error("EACCES: permission denied"), { code: "EACCES" });
  const readFileSync = ((path: Parameters<typeof actual.readFileSync>[0], ...rest: unknown[]) => {
    if (isLocked(path)) throw denied();
    return (actual.readFileSync as (...args: unknown[]) => unknown)(path, ...rest);
  }) as typeof actual.readFileSync;
  const openSync = ((path: Parameters<typeof actual.openSync>[0], ...rest: unknown[]) => {
    if (isLocked(path)) throw denied();
    return (actual.openSync as (...args: unknown[]) => number)(path, ...rest);
  }) as typeof actual.openSync;
  return { ...actual, readFileSync, openSync };
});

const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-lint-unreadable-rest-"));
  tempDirs.push(dir);
  return dir;
}

const wasmHeader = Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);

interface GapReport {
  readonly path: string;
  readonly truncated?: boolean;
  readonly findings: ReadonlyArray<{ readonly id: string; readonly evidence?: string }>;
}

describe("remaining lint discovery names an unreadable candidate instead of aborting", () => {
  it("wasm-xor-mask: one unreadable .wasm becomes a reported gap", () => {
    const dir = scratch();
    writeFileSync(join(dir, "app.wasm"), wasmHeader);
    writeFileSync(join(dir, "locked.wasm"), wasmHeader);

    const reports = discoverAndLintWasmXorMaskSidecars(dir) as readonly GapReport[];

    expect(reports.some((r) => r.path === join(dir, "app.wasm"))).toBe(true);
    const gap = reports.find((r) => r.findings.some((f) => f.id === "wasm-xor-mask-discovery-truncated"));
    expect(gap, "no gap report for the unreadable .wasm").toBeDefined();
    expect(gap!.findings.some((f) => /locked\.wasm/.test(f.evidence ?? ""))).toBe(true);
  });

  it("wasm-seal-xor: one unreadable .wasm becomes a reported gap", () => {
    const dir = scratch();
    writeFileSync(join(dir, "app.wasm"), wasmHeader);
    writeFileSync(join(dir, "locked.wasm"), wasmHeader);

    const reports = discoverAndLintWasmSealXorKnownPlaintext(dir) as readonly GapReport[];

    expect(reports.some((r) => r.path === join(dir, "app.wasm"))).toBe(true);
    const gap = reports.find((r) => r.findings.some((f) => f.id === "wasm-seal-xor-discovery-truncated"));
    expect(gap, "no gap report for the unreadable .wasm").toBeDefined();
    expect(gap!.findings.some((f) => /locked\.wasm/.test(f.evidence ?? ""))).toBe(true);
  });

  it("seal-commitment: one unreadable seal.json becomes a reported gap", () => {
    const dir = scratch();
    writeFileSync(join(dir, "seal.json"), JSON.stringify({ algorithm: "sha256", revision: "a".repeat(64) }));
    writeFileSync(join(dir, "locked.seal.json"), JSON.stringify({ algorithm: "sha256" }));

    const reports = discoverAndLintSealSidecars(dir) as readonly GapReport[];

    expect(reports.some((r) => r.path === join(dir, "seal.json"))).toBe(true);
    const gap = reports.find((r) => r.findings.some((f) => f.id === "seal-walk-truncated"));
    expect(gap, "no gap report for the unreadable seal file").toBeDefined();
    expect(gap!.findings.some((f) => /locked\.seal\.json/.test(f.evidence ?? ""))).toBe(true);
  });

  it("bind-scope already reports an unreadable contract as a parse error (no gap needed)", () => {
    const dir = scratch();
    writeFileSync(join(dir, "bind-scope.json"), JSON.stringify({ schema: "bla-bind-scope/v1", domains: [] }));
    writeFileSync(join(dir, "locked.bind-scope.json"), JSON.stringify({ schema: "bla-bind-scope/v1" }));

    const reports = discoverAndLintBindScope(dir) as ReadonlyArray<{
      readonly path: string;
      readonly ok: boolean;
      readonly reasons: readonly string[];
    }>;

    // Confirms the sibling gate never throws out of its own map: the locked file
    // becomes a named `parse-error` report rather than an exception.
    const readable = reports.find((r) => r.path === join(dir, "bind-scope.json"));
    const locked = reports.find((r) => r.path === join(dir, "locked.bind-scope.json"));
    expect(readable).toBeDefined();
    expect(locked, "locked contract was not reported at all").toBeDefined();
    expect(locked!.reasons).toContain("parse-error");
  });
});