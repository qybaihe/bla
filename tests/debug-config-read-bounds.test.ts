import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { inspectProductionDebugPosture } from "../src/core/debug-posture.js";
const roots:string[]=[];
afterEach(()=>roots.splice(0).forEach(root=>rmSync(root,{recursive:true,force:true})));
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
