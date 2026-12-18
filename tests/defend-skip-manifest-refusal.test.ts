import { mkdtempSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { defendTarget } from "../src/engine/defender.js";

const PCAP_MAGIC = 0xa1b2c3d4;

const tempDirs: string[] = [];
function tempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function pcapHeader(linkType: number): Buffer {
  const header = Buffer.alloc(24, 0);
  header.writeUInt32LE(PCAP_MAGIC, 0);
  header.writeUInt16LE(2, 4);
  header.writeUInt16LE(4, 6);
  header.writeUInt32LE(65535, 16);
  header.writeUInt32LE(linkType, 20);
  return header;
}

function pcapRecord(payload: Buffer): Buffer {
  const header = Buffer.alloc(16, 0);
  header.writeUInt32LE(payload.length, 8);
  header.writeUInt32LE(payload.length, 12);
  return Buffer.concat([header, payload]);
}

describe("defendTarget refuses to emit a manifest when protection was skipped", () => {
  it("does not emit a manifest when protectionSkipped and emitManifest are both set", () => {
    const dir = tempDir("bla-defend-skip-manifest-");
    const input = join(dir, "capture.pcap");
    const output = join(dir, "capture.hardened.pcap");
    writeFileSync(
      input,
      Buffer.concat([
        pcapHeader(113), // LINKTYPE_LINUX_SLL — the shield passes it through
        pcapRecord(Buffer.from("12345678", "latin1")),
      ]),
    );

    const report = defendTarget({
      inputPath: input,
      outputPath: output,
      intensity: "balanced",
      seed: "defend-skip-manifest",
      emitManifest: true,
    });

    expect(report.protection.protectionSkipped).toMatch(/link type 113/);
    expect(report.overallSuccess).toBe(false);
    // Stage 5 must not emit an attestation manifest for a skipped protection.
    expect(report.manifestPath).toBeUndefined();
    expect(existsSync(`${output}.bla-manifest.json`)).toBe(false);
    const manifestStage = report.stages.find((s) => s.stage.startsWith("5-"));
    expect(manifestStage).toBeUndefined();
  });

  it("still emits a manifest when protection is not skipped", () => {
    const dir = tempDir("bla-defend-manifest-");
    const input = join(dir, "small.js");
    const output = join(dir, "small.hardened.js");
    writeFileSync(input, `const x = "my-super-secret-token-value-123456";`);

    const report = defendTarget({
      inputPath: input,
      outputPath: output,
      intensity: "bankrupt",
      seed: "defend-manifest",
      emitManifest: true,
    });

    expect(report.protection.protectionSkipped).toBeUndefined();
    expect(report.overallSuccess).toBe(true);
    expect(report.manifestPath).toBeDefined();
    expect(existsSync(report.manifestPath!)).toBe(true);
    const manifestStage = report.stages.find((s) => s.stage.startsWith("5-"));
    expect(manifestStage).toBeDefined();
    expect(manifestStage!.status).toBe("passed");
  });
});
