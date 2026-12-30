import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { inspectProductionDebugPosture } from "../src/core/debug-posture.js";
const roots:string[]=[];
afterEach(()=>roots.splice(0).forEach(root=>rmSync(root,{recursive:true,force:true})));
const canCreateSymlinks=(()=>{const root=mkdtempSync(join(tmpdir(),"bla-debug-symlink-probe-"));try{writeFileSync(join(root,"target"),"x");symlinkSync(join(root,"target"),join(root,"link"));return true;}catch{return false;}finally{rmSync(root,{recursive:true,force:true});}})();
it("keeps oversized configuration inputs unknown instead of reading them without bounds",()=>{
  const root=mkdtempSync(join(tmpdir(),"bla-debug-bounds-"));roots.push(root);
  const padding=" ".repeat(1024*1024);
  writeFileSync(join(root,"package.json"),JSON.stringify({scripts:{start:"node --inspect --remote-debugging-port=9222 app.js"}})+padding);
  writeFileSync(join(root,".env.production"),'NODE_OPTIONS="--inspect"\n'+padding);
  writeFileSync(join(root,"entitlements.plist"),'<plist><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>'+padding);
  writeFileSync(join(root,"AndroidManifest.xml"),'<manifest><application android:debuggable="true"/></manifest>'+padding);
  const report=inspectProductionDebugPosture({targetDir:root});
  expect(report.overallPosture).toBe("unknown");
  expect(report.checks.map(check=>check.status)).toEqual(["unknown","unknown","unknown","unknown"]);
});
it("names skipped non-regular configuration inputs instead of claiming none exist",()=>{
  const root=mkdtempSync(join(tmpdir(),"bla-debug-skipped-"));roots.push(root);
  for(const name of ["package.json",".env.production","entitlements.plist","AndroidManifest.xml"]){
    mkdirSync(join(root,name));
  }
  const report=inspectProductionDebugPosture({targetDir:root});
  expect(report.checks.map(check=>check.status)).toEqual(["unknown","unknown","unknown","unknown"]);
  const expectedInputs=[
    ["package.json",".env.production"],
    ["package.json"],
    ["entitlements.plist"],
    ["AndroidManifest.xml"],
  ];
  for(const [index,check] of report.checks.entries()){
    expect(check.observedConfig, check.id).toContain("Skipped configuration input(s)");
    expect(check.observedConfig, check.id).toContain("not a regular file");
    for(const name of expectedInputs[index]!){
      expect(check.observedConfig, check.id).toContain(name);
    }
  }
});
it.skipIf(!canCreateSymlinks)("refuses a symlinked configuration input without reading outside content",()=>{
  const root=mkdtempSync(join(tmpdir(),"bla-debug-symlink-"));roots.push(root);
  const outside=mkdtempSync(join(tmpdir(),"bla-debug-outside-"));roots.push(outside);
  const secret=join(outside,".env.production");
  writeFileSync(secret,'NODE_OPTIONS="--inspect"\n');
  symlinkSync(secret,join(root,".env.production"));
  const report=inspectProductionDebugPosture({targetDir:root});
  const node=report.checks[0]!;
  expect(node.status).toBe("unknown");
  expect(node.observedConfig).toContain("Skipped configuration input(s)");
  expect(node.observedConfig).toContain("symlink");
  expect(node.observedConfig).not.toContain("--inspect");
});

it.skipIf(process.platform==="win32"||process.getuid?.()===0)("names an unreadable regular configuration input instead of throwing",()=>{
  const root=mkdtempSync(join(tmpdir(),"bla-debug-unreadable-"));roots.push(root);
  const pkg=join(root,"package.json");
  writeFileSync(pkg,JSON.stringify({scripts:{start:"node --inspect app.js"}}));
  chmodSync(pkg,0o000);
  try{
    const report=inspectProductionDebugPosture({targetDir:root});
    expect(report.checks[0]!.status).toBe("unknown");
    expect(report.checks[0]!.observedConfig).toContain("Skipped configuration input(s)");
    expect(report.checks[0]!.observedConfig).toContain("package.json");
    expect(report.checks[0]!.observedConfig).toContain("EACCES");
    expect(report.checks[0]!.observedConfig).not.toContain("--inspect");
    expect(report.checks[1]!.status).toBe("unknown");
    expect(report.checks[1]!.observedConfig).toContain("Skipped configuration input(s)");
  }finally{
    chmodSync(pkg,0o600);
  }
});
