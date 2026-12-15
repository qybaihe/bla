import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { encryptStrings } from "../src/engine/encrypt-strings.js";
import { handleMcpRequest } from "../src/mcp/server.js";

const scratchDirs: string[] = [];

afterEach(() => {
  for (const dir of scratchDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe("encrypt-strings post-transform refusal", () => {
  it("does not write or report success when a sensitive literal survives the transform", () => {
    const root = mkdtempSync(join(tmpdir(), "bla-encrypt-refusal-"));
    scratchDirs.push(root);
    const input = join(root, "input");
    const outDir = join(root, "out");
    mkdirSync(input, { recursive: true });
    writeFileSync(
      join(input, "license.cjs"),
      'const deriveLocal = require("deriveLocal");\nconst flag = "FLAG{ABCDEFGHIJKLMNOP}";\nmodule.exports = { deriveLocal, flag };\n',
      "utf8",
    );

    const report = encryptStrings({ path: input, seed: "encrypt-refusal-test", outDir });

    expect(report.status).toBe("refused");
    expect(report.postLintClean).toBe(false);
    expect(report.totalEncrypted).toBe(1);
    expect(report.files).toHaveLength(1);
    expect(report.files[0]?.written).toBe(false);
    expect(existsSync(join(outDir, "license.cjs"))).toBe(false);
  });

  it("marks the MCP operation as an error when the post-transform lint refuses", async () => {
    const root = mkdtempSync(join(tmpdir(), "bla-encrypt-refusal-mcp-"));
    scratchDirs.push(root);
    const input = join(root, "input");
    const outDir = join(root, "out");
    mkdirSync(input, { recursive: true });
    writeFileSync(
      join(input, "license.cjs"),
      'const deriveLocal = require("deriveLocal");\nconst flag = "FLAG{ABCDEFGHIJKLMNOP}";\nmodule.exports = { deriveLocal, flag };\n',
      "utf8",
    );

    const response = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "bla_encrypt_strings",
        arguments: { path: input, seed: "encrypt-refusal-mcp-test", out_dir: outDir },
      },
    });

    expect(response?.result).toMatchObject({
      isError: true,
      structuredContent: { status: "refused", postLintClean: false },
    });
    expect(existsSync(join(outDir, "license.cjs"))).toBe(false);
  });

  it("refuses in-place and existing-output MCP calls without asking to confirm an unwritable file", async () => {
    const root = mkdtempSync(join(tmpdir(), "bla-encrypt-refusal-inplace-"));
    scratchDirs.push(root);
    const original =
      'const deriveLocal = require("deriveLocal");\nconst flag = "FLAG{ABCDEFGHIJKLMNOP}";\nmodule.exports = { deriveLocal, flag };\n';
    const inputFile = join(root, "license.cjs");
    writeFileSync(inputFile, original, "utf8");
    const outDir = join(root, "out");
    mkdirSync(outDir, { recursive: true });
    const existingOut = join(outDir, "license.cjs");
    writeFileSync(existingOut, "previous output\n", "utf8");

    const inPlace = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "bla_encrypt_strings",
        arguments: { path: inputFile, seed: "encrypt-inplace-refusal" },
      },
    });
    expect(inPlace?.result).toMatchObject({
      isError: true,
      structuredContent: {
        status: "refused",
        files: [{ written: false, postLintClean: false }],
      },
    });
    expect(JSON.stringify(inPlace?.result)).not.toContain("confirmation_required");
    expect(readFileSync(inputFile, "utf8")).toBe(original);

    const toExisting = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "bla_encrypt_strings",
        arguments: { path: inputFile, seed: "encrypt-inplace-refusal", out_dir: outDir },
      },
    });
    expect(toExisting?.result).toMatchObject({
      isError: true,
      structuredContent: { status: "refused" },
    });
    expect(JSON.stringify(toExisting?.result)).not.toContain("confirmation_required");
    expect(readFileSync(existingOut, "utf8")).toBe("previous output\n");
  });

  it("confirms only clean files in a mixed directory and writes no refused file", async () => {
    const root = mkdtempSync(join(tmpdir(), "bla-encrypt-refusal-mixed-"));
    scratchDirs.push(root);
    const input = join(root, "input");
    const outDir = join(root, "out");
    mkdirSync(input, { recursive: true });
    mkdirSync(outDir, { recursive: true });
    writeFileSync(join(input, "license.cjs"), 'module.exports = "FLAG{CLEANLY_ENCRYPTED_12345}";\n', "utf8");
    mkdirSync(join(input, "nested"), { recursive: true });
    mkdirSync(join(outDir, "nested"), { recursive: true });
    writeFileSync(
      join(input, "nested", "license.cjs"),
      'const deriveLocal = require("deriveLocal");\nconst flag = "FLAG{SURVIVING_LITERAL_123}";\nmodule.exports = { deriveLocal, flag };\n',
      "utf8",
    );
    writeFileSync(join(outDir, "license.cjs"), "old clean\n", "utf8");
    writeFileSync(join(outDir, "nested", "license.cjs"), "old nested\n", "utf8");

    const preview = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "bla_encrypt_strings",
        arguments: { path: input, seed: "encrypt-mixed", out_dir: outDir },
      },
    });
    expect(preview?.result).toMatchObject({
      isError: true,
      structuredContent: {
        status: "confirmation_required",
        wouldOverwrite: [join(outDir, "license.cjs")],
      },
    });
    expect(readFileSync(join(outDir, "license.cjs"), "utf8")).toBe("old clean\n");
    expect(readFileSync(join(outDir, "nested", "license.cjs"), "utf8")).toBe("old nested\n");

    const confirmed = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "bla_encrypt_strings",
        arguments: { path: input, seed: "encrypt-mixed", out_dir: outDir, confirm_overwrite: true },
      },
    });
    expect(confirmed?.result).toMatchObject({
      isError: true,
      structuredContent: {
        status: "refused",
        writeReceipt: { wrote: [join(outDir, "license.cjs")] },
      },
    });
    expect(readFileSync(join(outDir, "license.cjs"), "utf8")).not.toBe("old clean\n");
    expect(readFileSync(join(outDir, "nested", "license.cjs"), "utf8")).toBe("old nested\n");
  });
});
