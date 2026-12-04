import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { inspectProductionDebugPosture } from "../src/core/debug-posture.js";
const roots:string[]=[];
afterEach(()=>roots.splice(0).forEach(root=>rmSync(root,{recursive:true,force:true})));
it("does not report commented environment or XML examples as active debug configuration",()=>{
  const root=mkdtempSync(join(tmpdir(),"bla-debug-comments-"));roots.push(root);
  writeFileSync(join(root,"package.json"),JSON.stringify({scripts:{start:"node app.js"}}));
  writeFileSync(join(root,".env.production"),'# NODE_OPTIONS="--inspect"\nNODE_OPTIONS="--max-old-space-size=1024" # --inspect-brk\n# ELECTRON_RUN_AS_NODE=1\n');
  writeFileSync(join(root,"entitlements.plist"),'<plist><dict><!-- <key>com.apple.security.get-task-allow</key><true/> --><key>com.apple.security.get-task-allow</key><false/></dict></plist>');
  writeFileSync(join(root,"AndroidManifest.xml"),'<!-- <application android:debuggable="true"/> --><manifest><application android:debuggable="false"/></manifest>');
  const report=inspectProductionDebugPosture({targetDir:root});
  expect(report.checks.map(check=>check.status)).toEqual(["not-observed","not-observed","not-observed","not-observed"]);
});
it("retains hashes and active inspector flags inside quoted environment values",()=>{
  const root=mkdtempSync(join(tmpdir(),"bla-debug-active-"));roots.push(root);
  writeFileSync(join(root,".env.production"),'NODE_OPTIONS="--title=#service --inspect=9229" # comment\n');
  expect(inspectProductionDebugPosture({targetDir:root}).checks[0]?.status).toBe("exposed");
});
