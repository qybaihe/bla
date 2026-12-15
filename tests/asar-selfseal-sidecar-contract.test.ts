import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runCli } from "../src/cli.js";
import { hardenProject } from "../src/engine/harden.js";
import { protectTarget } from "../src/engine/protector.js";
import { verifyTarget } from "../src/engine/verifier.js";
import { packAsarBuffer, unpackAsarBuffer, type VirtualAsarFile } from "../src/shields/formats/asar.js";
import { SELF_DIGEST_PLACEHOLDER, verifySelfSealSelfDigest } from "../src/shields/runtime/self-seal.js";
import {
  ASAR_SIDECAR_ARCHIVE_NOTE_PATH,
  verifyAsarSidecarArchiveNote,
} from "../src/shields/runtime/sidecar-entangle.js";

/**
 * Empirical v3.10.10 regression (Orca #201 / LASIK audit):
 * `protectTarget` hashed `enclave/hardware-tee-bridge.js` into
 * `.bla/sidecar.v1.json` BEFORE its self-digest placeholder was finalized, and
 * the archive writer then replaced the placeholder inside the packed ASAR.
 * An untouched ASAR hardened with `--self-seal --sidecar-entangle` exited 1 at
 * startup (`integrity binding mismatch`), while `bla verify <asar>` still
 * exited 0 because sidecar auto-detection omitted `electron-asar`.
 */

const roots: string[] = [];
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-asar-seal-sidecar-"));
  roots.push(dir);
  return dir;
}

afterEach(() => {
  for (const dir of roots.splice(0)) rmSync(dir, { recursive: true, force: true });
  vi.restoreAllMocks();
});

const MAIN_SOURCE = [
  "function quote(units) { return units * 2; }",
  'console.log(JSON.stringify({ quoted: quote(21), marker: "asar-entry-ok" }));',
  "",
].join("\n");

function writeSampleAsar(path: string): void {
  writeFileSync(
    path,
    packAsarBuffer([
      { relativePath: "package.json", content: Buffer.from('{"name":"demo","main":"main.js"}\n') },
      { relativePath: "main.js", content: Buffer.from(MAIN_SOURCE) },
    ]),
  );
}

/** Unpack to disk and run `main.js` in a clean child Node process. */
function executeAsarMain(asarPath: string): { status: number | null; stdout: string; stderr: string } {
  const runDir = mkdtempSync(join(tmpdir(), "bla-asar-exec-"));
  roots.push(runDir);
  for (const member of unpackAsarBuffer(readFileSync(asarPath))) {
    if (member.link !== undefined) continue;
    const dest = join(runDir, member.relativePath);
    mkdirSync(dirname(dest), { recursive: true });
    writeFileSync(dest, member.content);
  }
  const proc = spawnSync(process.execPath, [join(runDir, "main.js")], {
    encoding: "utf8",
    env: { ...process.env, NODE_OPTIONS: "" },
  });
  return { status: proc.status, stdout: proc.stdout, stderr: proc.stderr };
}

function repackWithout(asarPath: string, drop: (m: VirtualAsarFile) => boolean, mutate?: (m: VirtualAsarFile) => VirtualAsarFile): Buffer {
  const members = unpackAsarBuffer(readFileSync(asarPath))
    .filter((m) => !drop(m))
    .map((m) => (mutate ? mutate(m) : m));
  return packAsarBuffer(members);
}

describe("ASAR self-seal + sidecar-entangle finalization and verify fail-closed", () => {
  it("executes an untouched ASAR hardened with both flags and passes bla verify", async () => {
    const dir = scratch();
    const input = join(dir, "app.asar");
    const output = join(dir, "out", "app.asar");
    writeSampleAsar(input);

    const protectedRes = protectTarget({
      inputPath: input,
      outputPath: output,
      intensity: "balanced",
      seed: "asar-selfseal-sidecar",
      selfSeal: true,
      sidecarEntangle: true,
    });
    expect(protectedRes.sidecarEntangle).toBe(true);

    const asarBytes = readFileSync(output);
    const members = unpackAsarBuffer(asarBytes);
    const bridge = members.find((m) => m.relativePath === "enclave/hardware-tee-bridge.js");
    expect(bridge).toBeDefined();
    expect(bridge!.content.includes(SELF_DIGEST_PLACEHOLDER)).toBe(false);
    expect(verifySelfSealSelfDigest(bridge!.content).verified).toBe(true);
    expect(verifyAsarSidecarArchiveNote({ asarBytes }).ok).toBe(true);

    const expected = executeAsarMain(input);
    expect(expected.status).toBe(0);
    const actual = executeAsarMain(output);
    expect(actual.stderr).toBe("");
    expect(actual.status).toBe(0);
    expect(actual.stdout).toBe(expected.stdout);

    const report = verifyTarget(output, input, { autoDetectBindings: true });
    expect(report.checks.find((c) => c.id === "sidecar-sibling-digest-integrity")).toBeUndefined();
    expect(report.overallPassed).toBe(true);

    vi.spyOn(console, "log").mockImplementation(() => {});
    expect(await runCli(["verify", output, "--json"])).toBe(0);
  }, 120_000);

  it("fails closed at runtime and in bla verify when the bound bridge is tampered", async () => {
    const dir = scratch();
    const input = join(dir, "app.asar");
    const output = join(dir, "out", "app.asar");
    const tampered = join(dir, "out", "tampered.asar");
    writeSampleAsar(input);
    protectTarget({
      inputPath: input,
      outputPath: output,
      intensity: "balanced",
      seed: "asar-selfseal-sidecar-tamper",
      selfSeal: true,
      sidecarEntangle: true,
    });

    const tamperedBytes = repackWithout(
      output,
      () => false,
      (m) =>
        m.relativePath === "enclave/hardware-tee-bridge.js" && m.link === undefined
          ? { ...m, content: Buffer.concat([m.content, Buffer.from("\n// tampered\n")]) }
          : m,
    );
    writeFileSync(tampered, tamperedBytes);

    expect(verifyAsarSidecarArchiveNote({ asarBytes: tamperedBytes }).ok).toBe(false);
    const run = executeAsarMain(tampered);
    expect(run.status).not.toBe(0);
    expect(`${run.stderr}${run.stdout}`).toMatch(/integrity binding mismatch/);

    const report = verifyTarget(tampered, input, { autoDetectBindings: true });
    const check = report.checks.find((c) => c.id === "sidecar-sibling-digest-integrity");
    expect(check?.passed).toBe(false);
    expect(report.overallPassed).toBe(false);

    // Even with no original and no --sidecar-entangle flag, CLI verify must fail closed.
    vi.spyOn(console, "log").mockImplementation(() => {});
    expect(await runCli(["verify", tampered, "--json"])).not.toBe(0);
  }, 120_000);

  it("fails bla verify when the archive note is stripped but the main preamble remains", () => {
    const dir = scratch();
    const input = join(dir, "app.asar");
    const output = join(dir, "out", "app.asar");
    const stripped = join(dir, "out", "stripped-note.asar");
    writeSampleAsar(input);
    protectTarget({
      inputPath: input,
      outputPath: output,
      intensity: "balanced",
      seed: "asar-selfseal-sidecar-strip",
      selfSeal: true,
      sidecarEntangle: true,
    });
    writeFileSync(
      stripped,
      repackWithout(output, (m) => m.relativePath === ASAR_SIDECAR_ARCHIVE_NOTE_PATH),
    );

    const report = verifyTarget(stripped, undefined, { autoDetectBindings: true });
    expect(report.checks.find((c) => c.id === "sidecar-sibling-digest-integrity")?.passed).toBe(false);
    expect(report.overallPassed).toBe(false);
  }, 120_000);

  it("keeps hardenProject ASAR output runnable and verified with selfSeal + sidecarEntangle", () => {
    const dir = scratch();
    const project = join(dir, "project");
    const outDir = join(dir, "hardened");
    mkdirSync(join(project, "dist"), { recursive: true });
    writeSampleAsar(join(project, "dist", "app.asar"));

    const report = hardenProject({
      directory: project,
      outputDirectory: outDir,
      intensity: "balanced",
      seed: "asar-harden-seal-sidecar",
      selfSeal: true,
      sidecarEntangle: true,
    });
    expect(report.overallSuccess).toBe(true);
    const hardenedAsar = join(outDir, "dist", "app.asar");
    expect(verifyAsarSidecarArchiveNote({ asarBytes: readFileSync(hardenedAsar) }).ok).toBe(true);
    const run = executeAsarMain(hardenedAsar);
    expect(run.status).toBe(0);
    expect(JSON.parse(run.stdout)).toEqual({ quoted: 42, marker: "asar-entry-ok" });
  }, 120_000);
});
