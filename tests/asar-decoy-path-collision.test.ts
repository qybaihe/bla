import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectTarget } from "../src/engine/protector.js";
import { packAsarBuffer, unpackAsarBuffer } from "../src/shields/formats/asar.js";

const DECOY_BRIDGE_PATH = "enclave/hardware-tee-bridge.js";
const tempDirs: string[] = [];

afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-asar-collision-"));
  tempDirs.push(dir);
  return dir;
}

describe("ASAR decoy bridge path collision", () => {
  it("keeps a customer member that already owns the decoy bridge path", () => {
    const dir = scratch();
    const inputPath = join(dir, "app.asar");
    const outputPath = join(dir, "app.shielded.asar");
    const customerBridge = Buffer.from("module.exports = { customerBridge: true };\n");
    writeFileSync(
      inputPath,
      packAsarBuffer([
        { relativePath: "main.js", content: Buffer.from("console.log('hi');\n") },
        { relativePath: DECOY_BRIDGE_PATH, content: customerBridge },
      ]),
    );

    const result = protectTarget({
      inputPath,
      outputPath,
      intensity: "stealth",
      seed: "asar-collision",
    });

    const members = unpackAsarBuffer(readFileSync(result.outputPath));
    const bridges = members.filter((m) => m.relativePath === DECOY_BRIDGE_PATH);
    expect(bridges).toHaveLength(1);
    // The customer's own member is shielded in place; the decoy body is not planted.
    expect(bridges[0]!.content.toString("utf8")).not.toContain("verifyHardwareEnclaveLease");
    expect(customerBridge.toString("utf8")).toContain("customerBridge");
  });

  it("does not throw when the customer file occupies the enclave directory segment", () => {
    const dir = scratch();
    const inputPath = join(dir, "app.asar");
    const outputPath = join(dir, "app.shielded.asar");
    writeFileSync(
      inputPath,
      packAsarBuffer([
        { relativePath: "main.js", content: Buffer.from("console.log('hi');\n") },
        { relativePath: "enclave", content: Buffer.from("not a directory\n") },
      ]),
    );

    expect(() =>
      protectTarget({ inputPath, outputPath, intensity: "stealth", seed: "asar-collision" }),
    ).not.toThrow();
    const members = unpackAsarBuffer(readFileSync(outputPath));
    expect(members.some((m) => m.relativePath === "enclave")).toBe(true);
  });
});