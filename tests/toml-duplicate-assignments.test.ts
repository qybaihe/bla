import { expect, it } from "vitest";
import { readCodexTomlMcp, writeCodexTomlMcp } from "../src/setup/clients.js";
const registration={command:"npx",args:["bla-agents","mcp"]};
it.each([
  'limit = 1\nlimit = 2\n[mcp_servers.bla]\ncommand="node"\n',
  '[mcp_servers.bla]\ncommand="node"\ncommand="other"\n',
  '[mcp_servers.bla]\ncommand="node"\n"command"="other"\n',
  '[mcp_servers.bla]\ncommand="node"\nargs=[\n"a"\n]\nargs=["b"]\n',
  'description="""first\nline"""\ndescription="second"\n[mcp_servers.bla]\ncommand="node"\n',
])("refuses duplicate TOML assignments before editing: %s", content=>{
  expect(readCodexTomlMcp(content).status).toBe("malformed");
  expect(()=>writeCodexTomlMcp(content,"bla",registration)).toThrow(/duplicate/i);
});
it("allows the same key name in separate tables",()=>{
  const content='[mcp_servers.other]\ncommand="other"\n[mcp_servers.bla]\ncommand="node"\n';
  expect(readCodexTomlMcp(content).status).toBe("valid");
  expect(readCodexTomlMcp(writeCodexTomlMcp(content,"bla",registration)).entry).toEqual(registration);
});
