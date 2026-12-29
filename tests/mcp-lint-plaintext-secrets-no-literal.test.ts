import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { handleMcpRequest } from "../src/mcp/server.js";

const tempDirs: string[] = [];
afterEach(() => {
  for (const d of tempDirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

const SECRET = "sk-live-51H7exampleKEYvalue0001234567890abcdef";

async function call(name: string, args: Record<string, unknown>) {
  return handleMcpRequest({
    jsonrpc: "2.0",
    id: 1,
    method: "tools/call",
    params: { name, arguments: args },
  });
}

describe("MCP bla_lint_plaintext_secrets never hands the agent the secret bytes", () => {
  it("strips the internal `literal` field from both content text and structuredContent", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-mcp-plaintext-"));
    tempDirs.push(dir);
    writeFileSync(join(dir, "panel.js"), `const k = "${SECRET}";\n`, "utf8");

    const res = await call("bla_lint_plaintext_secrets", { path: dir });
    expect(res?.error).toBeUndefined();
    const result = res!.result as {
      isError?: boolean;
      content: ReadonlyArray<{ text: string }>;
      structuredContent: {
        shouldRefuseBankrupt: boolean;
        reports: ReadonlyArray<{
          findings: ReadonlyArray<Record<string, unknown>>;
        }>;
      };
    };

    expect(result.isError).toBe(true);
    expect(result.structuredContent.shouldRefuseBankrupt).toBe(true);
    const finding = result.structuredContent.reports[0]!.findings[0]!;
    expect(finding.literal).toBeUndefined();
    // The redacted evidence (class + length + sha prefix) stays enough to act on.
    expect(String(finding.evidence)).toMatch(/^redacted:/);
    expect(String(finding.evidence)).toContain(String(SECRET.length));

    const serialized = JSON.stringify(result.structuredContent) + result.content.map((c) => c.text).join("\n");
    expect(serialized).not.toContain(SECRET);
    expect(serialized).not.toContain(SECRET.slice(0, 20));
  });
});
