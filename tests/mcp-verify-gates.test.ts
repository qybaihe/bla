import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { initBlaConfig } from "../src/core/config.js";
import { generateManifestSigningKeyPair, signManifestPayload } from "../src/core/manifest-signing.js";
import { inspectReleaseExposure } from "../src/core/release-exposure.js";
import { auditTarget } from "../src/engine/auditor.js";
import { defendTarget } from "../src/engine/defender.js";
import { runShowcaseBenchmark } from "../src/engine/benchmark.js";
import { hardenProject } from "../src/engine/harden.js";
import { protectTarget } from "../src/engine/protector.js";
import { verifyTarget } from "../src/engine/verifier.js";
import { handleMcpRequest, type McpEngineHandlers } from "../src/mcp/server.js";
import { emitCompileTimeNativeHeader } from "../src/shields/formats/headers.js";
import { runDoctor } from "../src/setup/doctor.js";

const dirs: string[] = [];
afterEach(() => {
  for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-mcp-verify-gates-"));
  dirs.push(dir);
  return dir;
}

const handlers: McpEngineHandlers = {
  auditTarget,
  defendTarget,
  hardenProject,
  protectTarget,
  verifyTarget,
  runShowcaseBenchmark,
  emitCompileTimeNativeHeader,
  initBlaConfig,
  inspectReleaseExposure,
  runDoctor,
};

async function callVerify(
  args: Record<string, unknown>,
  overrides: Partial<McpEngineHandlers> = {},
) {
  const response = await handleMcpRequest(
    {
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "bla_verify", arguments: args },
    },
    { ...handlers, ...overrides },
  );
  expect(response?.error).toBeUndefined();
  return response!.result as {
    isError: boolean;
    structuredContent: Record<string, unknown>;
  };
}

function scratchArtifact(): { artifact: string; base: string } {
  const base = scratch();
  const artifact = join(base, "app.cjs");
  writeFileSync(artifact, "exports.value = 42;\n", "utf8");
  return { artifact, base };
}

function writingVerification(artifact: string, defenseScore: number) {
  const real = verifyTarget(artifact);
  return () => ({ ...real, overallPassed: true, defenseScore });
}

function writeManifest(base: string, payload: Record<string, unknown>): string {
  const pair = generateManifestSigningKeyPair();
  const signed = signManifestPayload(payload, pair.privateKeyPem);
  const manifestPath = join(base, "app.cjs.bla-manifest.json");
  writeFileSync(manifestPath, JSON.stringify(signed, null, 2), "utf8");
  return manifestPath;
}

describe("MCP bla_verify score gate and required artifact", () => {
  it("refuses below fail_under and passes at the threshold", async () => {
    const { artifact } = scratchArtifact();
    const verify = writingVerification(artifact, 70);

    const atThreshold = await callVerify(
      { target_path: artifact, fail_under: 70 },
      { verifyTarget: verify },
    );
    expect(atThreshold.isError).toBe(false);
    expect(atThreshold.structuredContent.failUnder).toEqual({
      threshold: 70,
      defenseScore: 70,
      passed: true,
    });

    const below = await callVerify(
      { target_path: artifact, fail_under: 80 },
      { verifyTarget: verify },
    );
    expect(below.isError).toBe(true);
    expect(below.structuredContent.failUnder).toEqual({
      threshold: 80,
      defenseScore: 70,
      passed: false,
    });
  });

  it("rejects fail_under outside 0-100", async () => {
    const { artifact } = scratchArtifact();
    const response = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "bla_verify",
          arguments: { target_path: artifact, fail_under: 101 },
        },
      },
      handlers,
    );
    expect(response?.error?.code).toBe(-32602);
    expect(response?.error?.message).toContain("fail_under");
  });

  it("refuses require_artifact when manifest_path is omitted", async () => {
    const { artifact } = scratchArtifact();
    const result = await callVerify(
      { target_path: artifact, require_artifact: true },
      { verifyTarget: writingVerification(artifact, 90) },
    );
    expect(result.isError).toBe(true);
    expect(result.structuredContent.manifestVerification).toMatchObject({
      ok: false,
      artifactVerified: false,
      reason: expect.stringContaining("require_artifact requires manifest_path"),
    });
  });

  it("refuses a signed manifest without a protectedSha256 when require_artifact is true", async () => {
    const { artifact, base } = scratchArtifact();
    const manifestPath = writeManifest(base, {
      schema: "bla-defense-manifest/v1",
      blaVersion: "3.15.2",
      detectedFormat: "javascript",
    });

    const result = await callVerify(
      { target_path: artifact, manifest_path: manifestPath, require_artifact: true },
      { verifyTarget: writingVerification(artifact, 90) },
    );
    expect(result.isError).toBe(true);
    expect(result.structuredContent.manifestVerification).toMatchObject({
      ok: false,
      artifactVerified: false,
      reason: expect.stringContaining("protectedSha256"),
    });
  });

  it("accepts a signed manifest whose protectedSha256 matches the target", async () => {
    const { artifact, base } = scratchArtifact();
    const digest = createHash("sha256").update(readFileSync(artifact)).digest("hex");
    const manifestPath = writeManifest(base, {
      schema: "bla-defense-manifest/v1",
      blaVersion: "3.15.2",
      detectedFormat: "javascript",
      protectedSha256: digest,
    });

    const result = await callVerify(
      { target_path: artifact, manifest_path: manifestPath, require_artifact: true },
      { verifyTarget: writingVerification(artifact, 90) },
    );
    expect(result.isError).toBe(false);
    expect(result.structuredContent.manifestVerification).toMatchObject({
      ok: true,
      artifactVerified: true,
    });
  });
});
