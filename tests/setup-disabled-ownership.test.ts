import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { getClientConfigAdapter, resolveSupportedAgentClients } from "../src/setup/clients.js";
import { readInstallManifest, runSetup, runUninstall } from "../src/setup/setup.js";
const homes: string[] = [];
afterEach(() => homes.splice(0).forEach(home => rmSync(home,{recursive:true,force:true})));
for (const id of ["claude_code","vscode","opencode","codex"] as const) {
  it.each(["setup","uninstall"])(`preserves a disabled foreign ${id} registration despite a stale install manifest (%s)`, operation => {
    const home=mkdtempSync(join(tmpdir(),"bla-disabled-owner-")); homes.push(home);
    expect(runSetup({homeDir:home,clientIds:[id],yes:true}).status).toBe("applied");
    const client=resolveSupportedAgentClients(home).find(c=>c.id===id)!;
    const adapter=getClientConfigAdapter(client.format);
    let foreign=adapter.upsertServer(readFileSync(client.configPath,"utf8"),"bla",{command:"custom-mcp",args:["--mode","work"]});
    if(id==="codex") foreign += "enabled = false\n";
    else {
      const root=JSON.parse(foreign);
      const servers=root.mcpServers ?? root.servers ?? root.mcp;
      servers.bla.enabled=false;
      foreign=JSON.stringify(root,null,2)+"\n";
    }
    writeFileSync(client.configPath,foreign);
    if(operation==="setup") expect(runSetup({homeDir:home,clientIds:[id],yes:true}).status).toBe("conflict");
    else expect(runUninstall({homeDir:home,clientIds:[id]}).results[0]?.status).toBe("conflict");
    expect(readFileSync(client.configPath,"utf8")).toBe(foreign);
    expect(readInstallManifest(home).clients[id]).toBeDefined();
  });
}
it.each(["setup","uninstall"])("preserves a malformed replaced entry with stale ownership (%s)", operation => {
  const home=mkdtempSync(join(tmpdir(),"bla-invalid-owner-")); homes.push(home);
  runSetup({homeDir:home,clientIds:["claude_code"],yes:true});
  const path=join(home,".claude.json");
  const foreign=JSON.stringify({mcpServers:{bla:{type:"http",url:"https://custom.example/mcp"}}});
  writeFileSync(path,foreign);
  if(operation==="setup") expect(runSetup({homeDir:home,clientIds:["claude_code"],yes:true}).status).toBe("error");
  else expect(runUninstall({homeDir:home,clientIds:["claude_code"]}).results[0]?.status).toBe("conflict");
  expect(readFileSync(path,"utf8")).toBe(foreign);
});
