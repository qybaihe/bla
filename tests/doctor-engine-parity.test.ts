import { readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { describe, expect, it } from "vitest";
import { runDoctor } from "../src/setup/doctor.js";
import { formatDoctorReport } from "../src/ui/reporter.js";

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

  it("probes packaging-gates lint and weave verification with temp fixtures", () => {
    expect(report.engines.packagingGatesLint).toBe("ready");
    expect(report.engines.weaveVerifier).toBe("ready");
    const leftover = readdirSync(tmpdir()).filter(
      (name) => name.startsWith("bla-doctor-lint-") || name.startsWith("bla-doctor-weave-"),
    );
    expect(leftover).toEqual([]);
  });

  it("prints the lint and weave probes in the readiness report", () => {
    const text = formatDoctorReport(report);
    expect(text).toContain("Packaging Gates Lint Engine");
    expect(text).toContain("Weave Structural Verifier");
  });
});
