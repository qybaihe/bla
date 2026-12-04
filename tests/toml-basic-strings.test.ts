import { expect, it } from "vitest";
import { readCodexTomlMcp, writeCodexTomlMcp } from "../src/setup/clients.js";

it("accepts TOML long Unicode escapes and literal tabs in user settings and arguments", () => {
  const content = 'label = "workspace\\U0001F642"\n\n[mcp_servers.bla]\ncommand = "node"\nargs = ["server\\U0001F642.js", "tab\tvalue", "\\u0041"]\n';
  const parsed = readCodexTomlMcp(content);
  expect(parsed.status).toBe("valid");
  expect(parsed.entry?.args).toEqual(["server🙂.js", "tab\tvalue", "A"]);
  expect(readCodexTomlMcp(writeCodexTomlMcp(content, "bla", parsed.entry!)).entry).toEqual(parsed.entry);
});

it.each([String.raw`"\uD800"`, String.raw`"\U00110000"`, String.raw`"\/"`, String.raw`"\x41"`])(
  "rejects strings outside TOML Unicode and escape rules: %s", literal => {
    expect(readCodexTomlMcp(`label = ${literal}\n[mcp_servers.bla]\ncommand = "node"\n`).status).toBe("malformed");
  },
);
