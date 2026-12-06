import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { lintJsAesUnwrapSource } from "../src/engine/js-aes-unwrap-lint.js";
import { lintJsWasmHydrateDumpSource } from "../src/engine/js-wasm-hydrate-dump-lint.js";
import { lintLaneIndependence } from "../src/engine/lane-independence-lint.js";
import { lintPanelDeriveAbiSource } from "../src/engine/panel-derive-abi-lint.js";
import { lintPlaintextSecretsSource } from "../src/engine/plaintext-secret-lint.js";
import { lintReleaseHygieneFile } from "../src/engine/release-hygiene-lint.js";
import { lintWasmParamCarrierBuffer } from "../src/engine/wasm-param-carrier-lint.js";
import { lintWasmXorMaskSidecarBuffer } from "../src/engine/wasm-xor-mask-sidecar-lint.js";
import { lintWasmSealXorKnownPlaintextBuffer } from "../src/engine/wasm-seal-xor-known-plaintext-lint.js";

const tempDirs: string[] = [];
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** A valid module just over the 32 MiB scan window (one oversized custom section). */
function oversizedWasm(): Buffer {
  const payload = Buffer.alloc(32 * 1024 * 1024);
  payload[0] = 1; // custom-section name length
  payload[1] = 0x78; // "x"
  const size: number[] = [];
  let value = payload.length >>> 0;
  do {
    let byte = value & 0x7f;
    value >>>= 7;
    if (value) byte |= 0x80;
    size.push(byte);
  } while (value);
  return Buffer.concat([
    Buffer.from([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]),
    Buffer.from([0x00, ...size]),
    payload,
  ]);
}

describe("lint scan-window honesty", () => {
  it("reports the window when the JS AES lint truncates", () => {
    const report = lintJsAesUnwrapSource(" ".repeat(800_001));
    expect(report.truncated).toBe(true);
    expect(report.oneLineAdvice).toMatch(/window|truncat/i);
  });

  it("reports the window when the JS←WASM hydrate lint truncates", () => {
    const report = lintJsWasmHydrateDumpSource(" ".repeat(800_001));
    expect(report.truncated).toBe(true);
    expect(report.oneLineAdvice).toMatch(/window|truncat/i);
  });

  it("reports the window when the panel-derive lint truncates", () => {
    const report = lintPanelDeriveAbiSource(" ".repeat(500_001));
    expect(report.truncated).toBe(true);
    expect(report.oneLineAdvice).toMatch(/window|truncat/i);
  });

  it("reports the window when the WASM carrier lint truncates", () => {
    const report = lintWasmParamCarrierBuffer(Buffer.alloc(32 * 1024 * 1024 + 1));
    expect(report.truncated).toBe(true);
    expect(report.oneLineAdvice).toMatch(/window|truncat/i);
  });

  it("reports the window when the WASM XOR-mask lint truncates", () => {
    const report = lintWasmXorMaskSidecarBuffer(oversizedWasm(), { path: "oversized.wasm" });
    expect(report.truncated).toBe(true);
    expect(report.oneLineAdvice).toMatch(/window|truncat/i);
    expect(report.shouldRefuseBankrupt).toBe(false);
  });

  it("reports the window when the WASM seal-XOR lint truncates", () => {
    const report = lintWasmSealXorKnownPlaintextBuffer(oversizedWasm(), {
      path: "oversized.wasm",
      sealRaw: JSON.stringify({ revision: "ab".repeat(32) }),
    });
    expect(report.truncated).toBe(true);
    expect(report.oneLineAdvice).toMatch(/window|truncat/i);
    expect(report.shouldRefuseBankrupt).toBe(false);
  });

  it("reports the window when the lane-independence lint truncates", () => {
    const report = lintLaneIndependence(" ".repeat(400_001));
    expect(report.truncated).toBe(true);
    expect(report.scannedChars).toBe(400_000);
    expect(report.sourceChars).toBe(400_001);
    expect(report.oneLineAdvice).toMatch(/tail was not inspected/i);
  });

  it("reports the window when the plaintext-secret lint truncates", () => {
    const report = lintPlaintextSecretsSource(" ".repeat(800_001));
    expect(report.findings.map((finding) => finding.id)).toContain("plaintext-scan-truncated");
    expect(report.oneLineAdvice).toMatch(/tail was not inspected/i);
  });

  it("reports the window when a dotenv file is longer than the release-hygiene scan window", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-release-window-"));
    tempDirs.push(dir);
    writeFileSync(join(dir, ".env"), `SAFE=1\n${"# padding\n".repeat(30_000)}`, "utf8");

    const report = lintReleaseHygieneFile(join(dir, ".env"));
    expect(report.findings.map((finding) => finding.kind)).toContain(
      "release-hygiene-scan-truncated",
    );
    expect(report.shouldRefuseBankrupt).toBe(false);
    expect(report.oneLineAdvice).toMatch(/scan window|truncat/i);
  });
});
