import { chmodSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

const probeControl = vi.hoisted(() => ({ failLint: false, failWeave: false }));

vi.mock("../src/engine/packaging-gates.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/engine/packaging-gates.js")>();
  return {
    ...actual,
    scanPackagingGates: (...args: Parameters<typeof actual.scanPackagingGates>) => {
      if (probeControl.failLint) throw new Error("lint probe failure");
      return actual.scanPackagingGates(...args);
    },
  };
});

vi.mock("../src/shields/weave/weave-decoy.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/shields/weave/weave-decoy.js")>();
  return {
    ...actual,
    verifyWeaveTarget: (...args: Parameters<typeof actual.verifyWeaveTarget>) => {
      if (probeControl.failWeave) throw new Error("weave probe failure");
      return actual.verifyWeaveTarget(...args);
    },
  };
});

import { runDoctor } from "../src/setup/doctor.js";
import { formatDoctorReport } from "../src/ui/reporter.js";

const tempRoots: string[] = [];
function makeTempRoot(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempRoots.push(dir);
  return dir;
}

function stubOsTempDir(dir: string): void {
  vi.stubEnv("TMPDIR", dir);
  vi.stubEnv("TEMP", dir);
  vi.stubEnv("TMP", dir);
}

afterEach(() => {
  probeControl.failLint = false;
  probeControl.failWeave = false;
  vi.unstubAllEnvs();
  for (const dir of tempRoots.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

describe("doctor reports every empirically-verified shield", () => {
  const report = runDoctor({ homeDir: "/nonexistent-bla-home" });

  it("probes the AI model, Erlang BEAM and EVM bytecode engines", () => {
    expect(report.engines.aiModelShield).toBe("ready");
    expect(report.engines.erlangBeamShield).toBe("ready");
    expect(report.engines.evmBytecodeShield).toBe("ready");
  });

  it("keeps every pure-TypeScript shield engine available", () => {
    const unavailable = Object.entries(report.engines)
      .filter(([name]) => name !== "sqliteRuntime")
      .filter(([, status]) => status === "unavailable");
    expect(unavailable).toEqual([]);
  });

  it("surfaces the newly-probed subsystems in the CLI readiness report", () => {
    const text = formatDoctorReport(report);
    expect(text).toContain("AI Model (Safetensors / GGUF)");
    expect(text).toContain("Erlang BEAM");
    expect(text).toContain("EVM Bytecode");
    expect(text).toContain("SQLite");
  });

  it("probes the JVM, PCAP, GPU PTX, Apple plist and .NET shields", () => {
    expect(report.engines.jvmClassShield).toBe("ready");
    expect(report.engines.pcapCaptureShield).toBe("ready");
    expect(report.engines.gpuPtxShield).toBe("ready");
    expect(report.engines.applePlistShield).toBe("ready");
    expect(report.engines.dotnetManagedShield).toBe("ready");
  });

  it("prints the remaining shield probes in the readiness report", () => {
    const text = formatDoctorReport(report);
    expect(text).toContain("JVM Class File");
    expect(text).toContain("PCAP Capture");
    expect(text).toContain("GPU PTX");
    expect(text).toContain("Apple Property List");
    expect(text).toContain(".NET Managed");
  });

  it("probes the UF2 firmware and IL2CPP metadata shields", () => {
    expect(report.engines.uf2FirmwareShield).toBe("ready");
    expect(report.engines.il2cppMetadataShield).toBe("ready");
  });

  it("prints the UF2 firmware and IL2CPP metadata probes in the readiness report", () => {
    const text = formatDoctorReport(report);
    expect(text).toContain("UF2 Firmware");
    expect(text).toContain("IL2CPP Metadata");
  });

  it("probes packaging-gates lint and weave verification and cleans up its isolated temp dir", () => {
    expect(report.engines.packagingGatesLint).toBe("ready");
    expect(report.engines.weaveVerifier).toBe("ready");

    const isolatedTmp = makeTempRoot("bla-doctor-test-tmp-");
    const isolatedHome = makeTempRoot("bla-doctor-test-home-");
    stubOsTempDir(isolatedTmp);
    const isolatedReport = runDoctor({ homeDir: isolatedHome, sqliteAvailableOverride: true });
    expect(isolatedReport.engines.packagingGatesLint).toBe("ready");
    expect(isolatedReport.engines.weaveVerifier).toBe("ready");
    expect(readdirSync(isolatedTmp)).toEqual([]);
    expect(readdirSync(isolatedHome)).toEqual([]);
  });

  it("cleans up probe temp directories even when the probes throw", () => {
    const isolatedTmp = makeTempRoot("bla-doctor-throw-tmp-");
    const isolatedHome = makeTempRoot("bla-doctor-throw-home-");
    stubOsTempDir(isolatedTmp);
    probeControl.failLint = true;
    probeControl.failWeave = true;

    const failed = runDoctor({ homeDir: isolatedHome, sqliteAvailableOverride: true });
    expect(failed.engines.packagingGatesLint).toBe("unavailable");
    expect(failed.engines.weaveVerifier).toBe("unavailable");
    expect(failed.healthy).toBe(false);
    expect(readdirSync(isolatedTmp)).toEqual([]);
    expect(readdirSync(isolatedHome)).toEqual([]);
  });

  it("falls back to homeDir when the OS temp directory cannot create probe directories", () => {
    const writableHome = makeTempRoot("bla-doctor-fallback-home-");
    const notADirectory = join(makeTempRoot("bla-doctor-fallback-blocker-"), "file");
    writeFileSync(notADirectory, "", "utf8");
    const readOnlyTmp =
      process.platform !== "win32" && process.getuid?.() !== 0
        ? makeTempRoot("bla-doctor-readonly-tmp-")
        : undefined;
    stubOsTempDir(notADirectory);

    const fallbackReport = runDoctor({ homeDir: writableHome, sqliteAvailableOverride: true });
    expect(fallbackReport.engines.packagingGatesLint).toBe("ready");
    expect(fallbackReport.engines.weaveVerifier).toBe("ready");
    expect(fallbackReport.healthy).toBe(true);
    expect(
      readdirSync(writableHome).filter(
        (name) => name.startsWith("bla-doctor-lint-") || name.startsWith("bla-doctor-weave-"),
      ),
    ).toEqual([]);

    if (readOnlyTmp !== undefined) {
      chmodSync(readOnlyTmp, 0o555);
      try {
        stubOsTempDir(readOnlyTmp);
        const readOnlyReport = runDoctor({ homeDir: writableHome, sqliteAvailableOverride: true });
        expect(readOnlyReport.engines.packagingGatesLint).toBe("ready");
        expect(readOnlyReport.engines.weaveVerifier).toBe("ready");
        expect(readOnlyReport.healthy).toBe(true);
      } finally {
        chmodSync(readOnlyTmp, 0o755);
      }
    }
  });

  it("prints the lint and weave probes in the readiness report", () => {
    const text = formatDoctorReport(report);
    expect(text).toContain("Packaging Gates Lint Engine");
    expect(text).toContain("Weave Structural Verifier");
  });
});
