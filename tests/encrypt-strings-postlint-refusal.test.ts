import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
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
});
