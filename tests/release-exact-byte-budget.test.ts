import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { inspectReleaseExposure } from "../src/core/release-exposure.js";
const roots: string[] = [];
afterEach(() => roots.splice(0).forEach(root => rmSync(root, {recursive:true, force:true})));
it("inspects files whose actual bytes exactly fill the read budget", () => {
  const root=mkdtempSync(join(tmpdir(), "bla-exact-budget-")); roots.push(root);
  writeFileSync(join(root,"a.js"), "const a=1;");
  writeFileSync(join(root,"b.js"), "const b=2;");
  const report=inspectReleaseExposure(root, {maxTotalBytes:20});
  expect(report).toMatchObject({status:"complete", filesInspected:2, bytesRead:20, limitations:[]});
  const short=inspectReleaseExposure(root, {maxTotalBytes:19});
  expect(short.status).toBe("partial");
  expect(short.filesInspected).toBe(1);
  expect(short.bytesRead).toBeLessThanOrEqual(19);
});
