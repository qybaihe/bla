import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { defendTarget } from "../src/engine/defender.js";

/**
 * `protectionSkipped` is the engine's signal that a shield refused to touch an
 * artifact. The CLI, the MCP dispatcher and the reporter already act on it, so
 * the one-click stage summary must not keep calling that stage "passed".
 */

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

describe("defend stage summary honesty", () => {
  it("marks the shield stage warn when protection was skipped", () => {
    const dir = tempDir("bla-defend-skip-");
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
      seed: "defend-stage-skip",
    });

    expect(report.protection.protectionSkipped).toMatch(/link type 113/);
    const shieldStage = report.stages.find((s) => s.stage.startsWith("3-"));
    expect(shieldStage).toBeDefined();
    expect(shieldStage!.status).toBe("warn");
    expect(shieldStage!.headline).toMatch(/skipped/i);
    // The headline verdict is what the CLI exit code and the MCP `isError` flag
    // read, so a skipped shield must not leave it true.
    expect(report.overallSuccess).toBe(false);
  });
});
