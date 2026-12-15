import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

/**
 * `docs/cli-and-mcp.md` is the agent-facing contract for the MCP tools. The
 * `bla_verify` tool accepts the signed-attestation parameters
 * (`manifest_path`, `public_key_path`, `require_pinned_key`), but the document
 * listed none of them, so an agent reading the contract could not use the
 * signed-manifest path at all. Pin the documented parameters to the schema.
 */

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const read = (rel: string): string => readFileSync(join(ROOT, rel), "utf8");

describe("the MCP reference documents the bla_verify attestation parameters", () => {
  it("names the signed-manifest parameters on the bla_verify entry", () => {
    const docs = read("docs/cli-and-mcp.md");
    const line = docs.split("\n").find((l) => l.startsWith("- `bla_verify`"));
    expect(line).toBeDefined();
    expect(line).toContain("manifest_path");
    expect(line).toContain("public_key_path");
    expect(line).toContain("require_pinned_key");
  });

  it("keeps the documented parameters in step with the tool schema", () => {
    const schema = read("src/mcp/server.ts");
    for (const param of ["manifest_path", "public_key_path", "require_pinned_key"]) {
      expect(schema).toContain(`${param}: {`);
    }
  });
});
