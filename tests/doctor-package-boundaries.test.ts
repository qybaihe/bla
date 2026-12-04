import { expect, it } from "vitest";
import { pinnedBlaVersionOf } from "../src/setup/doctor.js";
it.each(["other-bla-agents@1.0.0", "@other/bla-agents@1.0.0", "/cache/bla-agents@1.0.0", "https://example.test/bla-agents@1.0.0", "--label=bla-agents@1.0.0", "other-bla-shield@1.0.0"])("does not diagnose unrelated argument %s as the installed BLA release", value=>{
  expect(pinnedBlaVersionOf([value,"mcp"])).toBeNull();
});
it.each(["bla-agents@3.5.0", "--package=bla-agents@3.5.0", "bla-shield@3.5.0", "--package=bla-shield@3.5.0"])("keeps supported package pin syntax %s", value=>{
  expect(pinnedBlaVersionOf(["-y",value,"mcp"])).toBe("3.5.0");
});
