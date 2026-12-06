import { expect, it } from "vitest";
import { parseCliArgs } from "../src/cli.js";
it.each(["-f","-y","-h","-v","-o","-c"])("does not consume %s as an output filename", flag=>{
  const result=parseCliArgs(["emit-headers","--output",flag]);
  expect(result.output).toBeUndefined();
  expect(result.argErrors.join(" ")).toMatch(/requires a value.*another flag/);
});
it("continues parsing the short option after a missing value",()=>{
  const result=parseCliArgs(["protect","app.js","--seed","-o","out.js"]);
  expect(result.seed).toBeUndefined();
  expect(result.output).toBe("out.js");
  expect(result.argErrors.join(" ")).toMatch(/--seed requires a value/);
});
it("retains explicitly bound dash names and negative numeric values",()=>{
  expect(parseCliArgs(["emit-headers","--output=-f"]).output).toBe("-f");
  expect(parseCliArgs(["--fail-under","-1"]).argErrors.join(" ")).toMatch(/between 0 and 100/);
});
