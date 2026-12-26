import { describe, expect, it } from "vitest";
import { isInsideBuildOutput } from "../src/engine/harden-apply.js";

const names = ["dist", "build", "bin"] as const;

describe("isInsideBuildOutput for hand-written bin scripts", () => {
  it("treats a file directly under bin/ as source, not build output", () => {
    expect(isInsideBuildOutput("bin/tool.js", names)).toBe(false);
    expect(isInsideBuildOutput("bin/cli.cjs", names)).toBe(false);
  });

  it("still treats .NET bin/<Configuration>/<framework>/ output as build output", () => {
    expect(isInsideBuildOutput("bin/Debug/net8.0/app.dll", names)).toBe(true);
    expect(isInsideBuildOutput("bin/Release/net48/app.exe", names)).toBe(true);
  });

  it("keeps other build directories unchanged", () => {
    expect(isInsideBuildOutput("dist/main.cjs", names)).toBe(true);
    expect(isInsideBuildOutput("build/app.js", names)).toBe(true);
  });
});
