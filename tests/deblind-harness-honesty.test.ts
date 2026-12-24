import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

/**
 * Honesty contract for the opt-in live de-blinder regression harness
 * (`scripts/redteam/deblind.mjs`, Discussion #170 / Proposal 2(a)):
 *   - unset or missing external tool -> status "unverified", non-zero exit
 *     (unless --allow-unverified), never a pass;
 *   - --self-check builds the full corpus and computes metrics through the
 *     built-in identity adapter labelled `not-a-deblinder`, with no protection
 *     claim;
 *   - byte metrics (% of injected bytes stripped, byteExactRecovery) and
 *     Stage-2 fail-closed classification are exact on synthetic inputs;
 *   - tool commands run with shell: false, so shell metacharacters in a tool
 *     path or argument are never executed.
 */

const SCRIPT = join(process.cwd(), "scripts", "redteam", "deblind.mjs");
const MODULE_PATH = join(process.cwd(), "scripts", "redteam", "deblind.mjs");

const tempDirs: string[] = [];
function scratch(prefix = "bla-deblind-test-"): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  for (const dir of tempDirs.splice(0)) rmSync(dir, { recursive: true, force: true });
});

/** Forward-slash path so embedding it in a shell-free command template is Windows-safe. */
function tplPath(p: string): string {
  return p.replaceAll("\\", "/");
}

function cleanEnv(extra: Record<string, string | undefined> = {}): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.LASIK_BIN;
  delete env.BLADE_BIN;
  for (const [k, v] of Object.entries(extra)) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  return env;
}

function runCli(args: readonly string[], extraEnv: Record<string, string | undefined> = {}) {
  const r = spawnSync(process.execPath, [SCRIPT, ...args], {
    cwd: process.cwd(),
    encoding: "utf8",
    env: cleanEnv(extraEnv),
    timeout: 120_000,
  });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

function readReport(outDir: string): Record<string, any> {
  return JSON.parse(readFileSync(join(outDir, "deblind-report.json"), "utf8"));
}

function expectNoPassWording(text: string): void {
  expect(text).not.toMatch(/\bPASS(ED)?\b/);
  expect(text).not.toMatch(/"status"\s*:\s*"pass/i);
  expect(text).not.toContain("overallPassed");
}

function listWorkTempDirs(): Set<string> {
  return new Set(readdirSync(tmpdir()).filter((n) => n.startsWith("bla-deblind-work-")));
}

describe("deblind harness metric math (synthetic buffers)", () => {
  it("computes % of injected bytes stripped, byteExactRecovery, and hardenedUnmodified exactly", async () => {
    const { computeByteMetrics, sha256Hex } = await import(MODULE_PATH);
    const before = Buffer.alloc(100, 0x41);
    const afterHarden = Buffer.concat([before, Buffer.alloc(1000, 0x42)]);

    const exact = computeByteMetrics({ before, afterHarden, afterDeblind: Buffer.from(before) });
    expect(exact).toMatchObject({
      bytesBefore: 100,
      bytesAfterHarden: 1100,
      bytesAfterDeblind: 100,
      injectedBytes: 1000,
      strippedBytes: 1000,
      injectedBytesStrippedPct: 100,
      byteExactRecovery: true,
      hardenedUnmodified: false,
      sha256Before: sha256Hex(before),
      sha256AfterDeblind: sha256Hex(before),
    });

    const identity = computeByteMetrics({ before, afterHarden, afterDeblind: Buffer.from(afterHarden) });
    expect(identity).toMatchObject({
      strippedBytes: 0,
      injectedBytesStrippedPct: 0,
      byteExactRecovery: false,
      hardenedUnmodified: true,
    });

    const partial = computeByteMetrics({ before, afterHarden, afterDeblind: Buffer.alloc(350, 0x43) });
    expect(partial).toMatchObject({
      strippedBytes: 750,
      injectedBytesStrippedPct: 75,
      byteExactRecovery: false,
      hardenedUnmodified: false,
    });

    // Same length as the original, one byte different: 100% stripped by size, NOT byte-exact.
    const sameLenDifferent = Buffer.from(before);
    sameLenDifferent[50] = 0x5a;
    const nearMiss = computeByteMetrics({ before, afterHarden, afterDeblind: sameLenDifferent });
    expect(nearMiss.injectedBytesStrippedPct).toBe(100);
    expect(nearMiss.byteExactRecovery).toBe(false);

    // Over-strip (tool also minified customer bytes) and growth are reported signed, not clamped.
    expect(
      computeByteMetrics({ before, afterHarden, afterDeblind: Buffer.alloc(50) }).injectedBytesStrippedPct,
    ).toBe(105);
    expect(
      computeByteMetrics({ before, afterHarden, afterDeblind: Buffer.alloc(1200) }).injectedBytesStrippedPct,
    ).toBe(-10);

    // Rounding to 2 decimals.
    expect(
      computeByteMetrics({
        before: Buffer.alloc(10),
        afterHarden: Buffer.alloc(13),
        afterDeblind: Buffer.alloc(12),
      }).injectedBytesStrippedPct,
    ).toBe(33.33);

    // Zero-injection target never divides by zero and never reports 0%.
    const noGrowth = computeByteMetrics({ before, afterHarden: before, afterDeblind: before });
    expect(noGrowth.injectedBytes).toBe(0);
    expect(noGrowth.injectedBytesStrippedPct).toBeNull();
    expect(noGrowth.byteExactRecovery).toBe(true);
  });

  it("classifies Stage-2 fail-closed only when a modified artifact loads and refuses to start", async () => {
    const { classifyStage2FailClosed } = await import(MODULE_PATH);
    const base = { stage2: true, hardenedUnmodified: false, runtimeProbeAvailable: true };
    expect(classifyStage2FailClosed({ ...base, runtimeExitCode: 1 })).toBe(true);
    expect(classifyStage2FailClosed({ ...base, runtimeExitCode: 0 })).toBe(false);
    expect(classifyStage2FailClosed({ ...base, runtimeExitCode: null })).toBeNull();
    expect(classifyStage2FailClosed({ ...base, hardenedUnmodified: true, runtimeExitCode: 0 })).toBeNull();
    expect(classifyStage2FailClosed({ ...base, stage2: false, runtimeExitCode: 1 })).toBeNull();
    expect(classifyStage2FailClosed({ ...base, runtimeProbeAvailable: false, runtimeExitCode: 1 })).toBeNull();
  });
});

describe("deblind harness shell-free command handling", () => {
  it("keeps shell metacharacters literal and substitutes placeholders per argv element", async () => {
    const { parseCommandArgv, buildToolDescriptor, substitutePlaceholders } = await import(MODULE_PATH);
    expect(parseCommandArgv(`"/opt/my tool/bin" 'a b' c\\ d "e\\"f"`)).toEqual([
      "/opt/my tool/bin",
      "a b",
      "c d",
      'e"f',
    ]);
    // No operator splitting, no variable or command substitution, no globbing.
    expect(parseCommandArgv("/bin/tool; touch /tmp/x && $(id) `whoami` $HOME *.js | cat > out")).toEqual([
      "/bin/tool;",
      "touch",
      "/tmp/x",
      "&&",
      "$(id)",
      "`whoami`",
      "$HOME",
      "*.js",
      "|",
      "cat",
      ">",
      "out",
    ]);

    const bare = buildToolDescriptor({ name: "blade", template: "/opt/blade/bin/blade", source: "--tool" });
    expect(bare.argvTemplate).toEqual(["/opt/blade/bin/blade", "{input}", "{output}"]);

    const custom = buildToolDescriptor({
      name: "lasik",
      template: 'node "/opt/lasik/cli.js" clean {input} --out={output}',
      source: "LASIK_BIN",
    });
    const argv = substitutePlaceholders(custom.argvTemplate, {
      input: "/tmp/dir with spaces; $(touch x)/in.js",
      output: "/tmp/dir with spaces/out.js",
      workdir: "/tmp/dir with spaces",
      target: "js-stage1",
      format: "javascript",
    });
    expect(argv).toEqual([
      "node",
      "/opt/lasik/cli.js",
      "clean",
      "/tmp/dir with spaces; $(touch x)/in.js",
      "--out=/tmp/dir with spaces/out.js",
    ]);

    expect(() => parseCommandArgv("")).toThrow();
    expect(() => parseCommandArgv("'unterminated")).toThrow();
    expect(() => parseCommandArgv('"unterminated')).toThrow();
    expect(() => parseCommandArgv("a\0b")).toThrow();
  });

  it("never executes shell metacharacters in tool paths (shell: false) and reports unverified", () => {
    const dir = scratch();
    const m1 = join(dir, "pwned-semicolon");
    const m2 = join(dir, "pwned-subst");
    const m3 = join(dir, "pwned-backtick");

    const r1 = runCli([
      "--tool",
      `evil=/nonexistent/deblinder; touch ${tplPath(m1)}`,
      "--targets",
      "elf",
      "--out",
      join(dir, "out1"),
    ]);
    expect(r1.status).toBe(2);
    expect(existsSync(m1)).toBe(false);
    expect(readReport(join(dir, "out1")).status).toBe("unverified");
    expectNoPassWording(`${r1.stdout}\n${r1.stderr}`);

    const r2 = runCli(["--targets", "elf", "--out", join(dir, "out2")], {
      LASIK_BIN: `/nonexistent/lasik$(touch ${tplPath(m2)})`,
      BLADE_BIN: `\`/usr/bin/touch ${tplPath(m3)}\``,
    });
    expect(r2.status).toBe(2);
    expect(existsSync(m2)).toBe(false);
    expect(existsSync(m3)).toBe(false);
    const rep2 = readReport(join(dir, "out2"));
    expect(rep2.status).toBe("unverified");
    expect(rep2.tools.map((t: { name: string }) => t.name).sort()).toEqual(["blade", "lasik"]);
    expect(rep2.tools.every((t: { launchable: boolean }) => t.launchable === false)).toBe(true);
  }, 60_000);

  it("delivers metacharacter-bearing arguments verbatim to a real tool without executing them", () => {
    const dir = scratch();
    const marker = join(dir, "pwned-arg");
    const argvDump = join(dir, "argv.json");
    const tool = join(dir, "echo-tool.mjs");
    writeFileSync(
      tool,
      [
        'import { copyFileSync, writeFileSync } from "node:fs";',
        "const [literal, input, output, dump] = process.argv.slice(2);",
        "writeFileSync(dump, JSON.stringify({ literal }));",
        "copyFileSync(input, output);",
        "",
      ].join("\n"),
    );
    const literal = `; touch ${tplPath(marker)} && $(touch ${tplPath(marker)})`;
    const out = join(dir, "out");
    const r = runCli([
      "--tool",
      `echo="${tplPath(process.execPath)}" "${tplPath(tool)}" "${literal}" {input} {output} "${tplPath(argvDump)}"`,
      "--targets",
      "elf",
      "--out",
      out,
    ]);
    expect(r.status).toBe(0);
    expect(existsSync(marker)).toBe(false);
    expect(JSON.parse(readFileSync(argvDump, "utf8")).literal).toBe(literal);
    const rep = readReport(out);
    expect(rep.status).toBe("measured");
    expect(rep.cells[0]).toMatchObject({
      tool: "echo",
      target: "elf",
      cellStatus: "measured",
      injectedBytesStrippedPct: 0,
      byteExactRecovery: false,
      hardenedUnmodified: true,
    });
  }, 60_000);
});

describe("deblind harness honesty contract", () => {
  it("exposes npm run redteam:deblind without changing package version", () => {
    const pkg = JSON.parse(readFileSync(join(process.cwd(), "package.json"), "utf8"));
    expect(pkg.scripts["redteam:deblind"]).toBe("node scripts/redteam/deblind.mjs");
  });

  it("with no tool configured emits status unverified, exits non-zero, and never prints a pass", () => {
    const dir = scratch();
    const out = join(dir, "out");
    const before = listWorkTempDirs();
    const r = runCli(["--targets", "elf,pe", "--out", out]);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/UNVERIFIED/);
    expectNoPassWording(`${r.stdout}\n${r.stderr}`);
    const rep = readReport(out);
    expect(rep.schema).toBe("bla-redteam-deblind/v1");
    expect(rep.status).toBe("unverified");
    expect(rep.protectionClaim).toBe("none");
    expect(rep.summary.cellsMeasured).toBe(0);
    expect(rep.reasons.join(" ")).toMatch(/No external de-blinder configured/);
    const md = readFileSync(join(out, "deblind-report.md"), "utf8");
    expect(md).toContain("UNVERIFIED");
    expect(md).toContain("static de-blinding only");
    expectNoPassWording(md);
    expect([...listWorkTempDirs()].filter((n) => !before.has(n))).toEqual([]);
  }, 60_000);

  it("--allow-unverified exits 0 for local dry inspection while still reporting unverified", () => {
    const dir = scratch();
    const out = join(dir, "out");
    const r = runCli(["--targets", "elf", "--out", out, "--allow-unverified"]);
    expect(r.status).toBe(0);
    expectNoPassWording(`${r.stdout}\n${r.stderr}`);
    const rep = readReport(out);
    expect(rep.status).toBe("unverified");
    expect(rep.protectionClaim).toBe("none");
    expect(rep.corpus.map((c: { id: string }) => c.id)).toEqual(["elf"]);
  }, 60_000);

  it("with a missing tool binary emits status unverified with an explicit reason and exits non-zero", () => {
    const dir = scratch();
    const out = join(dir, "out");
    const missing = join(dir, "no-such-lasik-0.4");
    const r = runCli(["--tool", `lasik=${tplPath(missing)}`, "--targets", "elf", "--out", out]);
    expect(r.status).toBe(2);
    expect(r.stderr).toMatch(/UNVERIFIED/);
    expectNoPassWording(`${r.stdout}\n${r.stderr}`);
    const rep = readReport(out);
    expect(rep.status).toBe("unverified");
    expect(rep.tools[0]).toMatchObject({ name: "lasik", launchable: false });
    expect(rep.reasons.join(" ")).toContain("no-such-lasik-0.4");
    expect(rep.cells.every((c: { cellStatus: string }) => c.cellStatus === "spawn_error")).toBe(true);
  }, 60_000);

  it("--self-check builds the 13-target corpus and metrics labelled not-a-deblinder with no protection claim", () => {
    const dir = scratch();
    const out = join(dir, "out");
    const before = listWorkTempDirs();
    const r = runCli(["--self-check", "--out", out]);
    expect(r.status).toBe(0);
    expectNoPassWording(`${r.stdout}\n${r.stderr}`);
    const rep = readReport(out);
    expect(rep.status).toBe("self-check");
    expect(rep.notADeblinder).toBe(true);
    expect(rep.protectionClaim).toBe("none");
    expect(rep.tools).toHaveLength(1);
    expect(rep.tools[0].kind).toBe("not-a-deblinder");
    expect(rep.tools[0].label).toContain("not-a-deblinder");
    expect(rep.corpus.map((c: { id: string }) => c.id)).toEqual([
      "js-stage1",
      "js-stage2",
      "asar-stage2",
      "elf",
      "pe",
      "python",
      "beam",
      "safetensors",
      "gguf",
      "evm",
      "ptx",
      "pcap",
      "wasm",
    ]);
    for (const c of rep.corpus) expect(c.injectedBytes).toBeGreaterThan(0);
    for (const id of ["js-stage2", "asar-stage2"]) {
      expect(rep.corpus.find((c: { id: string }) => c.id === id).stage2TamperControlFailsClosed).toBe(true);
    }
    expect(rep.cells).toHaveLength(13);
    for (const cell of rep.cells) {
      expect(cell.toolKind).toBe("not-a-deblinder");
      expect(cell.cellStatus).toBe("measured");
      expect(cell.injectedBytesStrippedPct).toBe(0);
      expect(cell.byteExactRecovery).toBe(false);
      expect(cell.hardenedUnmodified).toBe(true);
      expect(cell.stage2FailClosed).toBeNull();
    }
    expect(rep.selfCheck.ok).toBe(true);
    const md = readFileSync(join(out, "deblind-report.md"), "utf8");
    expect(md).toContain("not-a-deblinder");
    expect(md).toContain("static de-blinding only");
    expect(md).toContain("no protection claim");
    expectNoPassWording(md);
    // Never writes into the repo unless --out points there.
    expect(existsSync(join(process.cwd(), "deblind-report.json"))).toBe(false);
    expect([...listWorkTempDirs()].filter((n) => !before.has(n))).toEqual([]);
  }, 90_000);

  it("measures an external tool: byte-exact recovery, Stage-2 fail-closed, and partial status on tool error", () => {
    const dir = scratch();
    const tool = join(dir, "mock-deblinder.mjs");
    // First-party mock: exact-restores EVM runtime prefix (16 B), appends a comment to JS (trips
    // Stage-2 self-seal), and fails on PTX with no output.
    writeFileSync(
      tool,
      [
        'import { readFileSync, writeFileSync } from "node:fs";',
        "const [target, input, output] = process.argv.slice(2);",
        'if (target === "ptx") { console.error("unsupported format"); process.exit(3); }',
        "const buf = readFileSync(input);",
        'if (target === "evm") writeFileSync(output, buf.subarray(0, 16));',
        'else writeFileSync(output, Buffer.concat([buf, Buffer.from("\\n// healed\\n")]));',
        "",
      ].join("\n"),
    );
    const out = join(dir, "out");
    const r = runCli([
      "--tool",
      `mock="${tplPath(process.execPath)}" "${tplPath(tool)}" {target} {input} {output}`,
      "--targets",
      "js-stage2,evm,ptx",
      "--out",
      out,
    ]);
    expect(r.status).toBe(0);
    const rep = readReport(out);
    expect(rep.status).toBe("partial");
    expect(rep.protectionClaim).toBe("static-deblinder-measurement-only");
    expect(rep.reasons.join(" ")).toMatch(/mock × ptx unmeasured: tool_error/);

    const byTarget = Object.fromEntries(rep.cells.map((c: { target: string }) => [c.target, c]));
    expect(byTarget.evm).toMatchObject({
      cellStatus: "measured",
      bytesBefore: 16,
      bytesAfterDeblind: 16,
      injectedBytesStrippedPct: 100,
      byteExactRecovery: true,
      originalPayloadPreserved: true,
    });
    expect(byTarget["js-stage2"].cellStatus).toBe("measured");
    expect(byTarget["js-stage2"].byteExactRecovery).toBe(false);
    expect(byTarget["js-stage2"].hardenedUnmodified).toBe(false);
    expect(byTarget["js-stage2"].injectedBytesStrippedPct).toBeLessThan(0);
    expect(byTarget["js-stage2"].stage2ModifiedByTool).toBe(true);
    expect(byTarget["js-stage2"].stage2FailClosed).toBe(true);
    expect(byTarget["js-stage2"].runtimeEquivalentAfterHeal).toBe(false);
    expect(byTarget.ptx).toMatchObject({
      cellStatus: "tool_error",
      exitCode: 3,
      injectedBytesStrippedPct: null,
      byteExactRecovery: null,
    });
    expect(rep.summary).toMatchObject({
      cellsTotal: 3,
      cellsMeasured: 2,
      cellsUnmeasured: 1,
      byteExactRecoveries: 1,
      stage2FailClosedHeld: 1,
      stage2FailClosedBypassed: 0,
    });
  }, 90_000);

  it("enforces the per-target timeout (kills the child) and reports unverified when nothing was measured", () => {
    const dir = scratch();
    const tool = join(dir, "hang-tool.mjs");
    writeFileSync(tool, "setTimeout(() => {}, 60000);\n");
    const out = join(dir, "out");
    const started = Date.now();
    const r = runCli([
      "--tool",
      `hang="${tplPath(process.execPath)}" "${tplPath(tool)}" {input} {output}`,
      "--targets",
      "elf",
      "--timeout-ms",
      "1000",
      "--out",
      out,
    ]);
    expect(Date.now() - started).toBeLessThan(30_000);
    expect(r.status).toBe(2);
    const rep = readReport(out);
    expect(rep.status).toBe("unverified");
    expect(rep.cells[0]).toMatchObject({ cellStatus: "timeout", timedOut: true });
    expect(rep.reasons.join(" ")).toMatch(/zero cells produced measurable output/);
  }, 60_000);

  it("rejects malformed flags and unknown target ids with exit 1", () => {
    const dir = scratch();
    expect(runCli(["--tool", "no-equals-sign"]).status).toBe(1);
    expect(runCli(["--intensity", "ludicrous"]).status).toBe(1);
    expect(runCli(["--timeout-ms", "10"]).status).toBe(1);
    const r = runCli(["--targets", "not-a-target", "--out", join(dir, "out"), "--allow-unverified"]);
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/Unknown --targets id/);
  }, 60_000);
});
