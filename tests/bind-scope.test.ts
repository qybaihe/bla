import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  BIND_SCOPE_RUNTIME_MARKER,
  BIND_SCOPE_SCHEMA,
  applyBindScope,
  buildBindScopeContract,
  discoverAndLintBindScope,
  evaluateBindHost,
  evaluateBindTime,
  hostMatchesBindDomain,
  lintBindScopeFile,
  validateBindScopeContract,
} from "../src/engine/bind-scope.js";
import { handleMcpRequest } from "../src/mcp/server.js";
import { scanPackagingGates } from "../src/engine/packaging-gates.js";

const ENTRY = `"use strict";
module.exports.unlock = function unlock(key) {
  return key === "ok" ? "FLAG{in_scope}" : null;
};
`;

describe("bind-scope (Direction-4 honest code lock)", () => {
  it("requires public:true and rejects hidden fields / empty constraints", () => {
    expect(
      validateBindScopeContract({
        schema: BIND_SCOPE_SCHEMA,
        public: false,
        domains: ["app.example.com"],
      }).reasons,
    ).toContain("not-public");
    expect(
      validateBindScopeContract({
        schema: BIND_SCOPE_SCHEMA,
        public: true,
        domains: ["app.example.com"],
        covertAllow: ["evil.com"],
      }).reasons,
    ).toContain("hidden-field");
    expect(
      validateBindScopeContract({
        schema: BIND_SCOPE_SCHEMA,
        public: true,
      }).reasons,
    ).toContain("empty-constraints");
  });

  it("matches exact and *.suffix hosts; evaluates validity window", () => {
    expect(hostMatchesBindDomain("app.example.com", "app.example.com")).toBe(true);
    expect(hostMatchesBindDomain("x.example.com", "*.example.com")).toBe(true);
    expect(hostMatchesBindDomain("example.com", "*.example.com")).toBe(false);
    expect(evaluateBindHost("api.foo.test", ["*.foo.test"])).toBe(true);
    const from = "2026-01-01T00:00:00.000Z";
    const until = "2026-12-31T23:59:59.999Z";
    expect(evaluateBindTime(Date.parse("2026-06-01T00:00:00.000Z"), from, until)).toBe(true);
    expect(evaluateBindTime(Date.parse("2025-06-01T00:00:00.000Z"), from, until)).toBe(false);
    expect(evaluateBindTime(Date.parse("2027-06-01T00:00:00.000Z"), from, until)).toBe(false);
  });

  it("writes public contract + injects runtime check; in-scope loads, out-of-scope throws", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-bind-"));
    writeFileSync(join(dir, "license.cjs"), ENTRY);
    const report = applyBindScope({
      directory: dir,
      domains: ["allowed.example"],
      validFrom: "2020-01-01T00:00:00.000Z",
      validUntil: "2099-01-01T00:00:00.000Z",
    });
    expect(report.status).toBe("ok");
    expect(report.written).toBe(true);
    expect(report.runtimeInjected).toBe(true);
    expect(report.lint.ok).toBe(true);
    expect(existsSync(join(dir, "bind-scope.json"))).toBe(true);
    const contract = JSON.parse(readFileSync(join(dir, "bind-scope.json"), "utf8"));
    expect(contract.schema).toBe(BIND_SCOPE_SCHEMA);
    expect(contract.public).toBe(true);
    expect(contract.domains).toEqual(["allowed.example"]);

    const src = readFileSync(join(dir, "license.cjs"), "utf8");
    expect(src).toContain(BIND_SCOPE_RUNTIME_MARKER);

    const prev = process.env.BLA_BIND_HOST;
    try {
      process.env.BLA_BIND_HOST = "allowed.example";
      const mod = require(join(dir, "license.cjs"));
      expect(mod.unlock("ok")).toBe("FLAG{in_scope}");
    } finally {
      if (prev === undefined) delete process.env.BLA_BIND_HOST;
      else process.env.BLA_BIND_HOST = prev;
    }

    // Fresh copy for out-of-scope (module cache)
    const dir2 = mkdtempSync(join(tmpdir(), "bla-bind-oos-"));
    writeFileSync(join(dir2, "license.cjs"), ENTRY);
    applyBindScope({
      directory: dir2,
      domains: ["allowed.example"],
    });
    process.env.BLA_BIND_HOST = "evil.example";
    expect(() => require(join(dir2, "license.cjs"))).toThrow(/bind-scope: host not in public domains/);
    delete process.env.BLA_BIND_HOST;
  });

  it("lint refuses contract without runtime marker; packaging gates pick it up", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-bind-lint-"));
    writeFileSync(join(dir, "license.cjs"), ENTRY);
    writeFileSync(
      join(dir, "bind-scope.json"),
      JSON.stringify(buildBindScopeContract({ domains: ["a.example"] }), null, 2),
    );
    const reports = discoverAndLintBindScope(dir);
    expect(reports.length).toBe(1);
    expect(reports[0]!.shouldRefuseBankrupt).toBe(true);
    expect(reports[0]!.reasons).toContain("missing-runtime-check");

    const gates = scanPackagingGates({ directory: dir, intensity: "bankrupt" });
    expect(gates.gateCounts["bind-scope"]).toBeGreaterThanOrEqual(1);
    expect(gates.shouldRefuseBankrupt).toBe(true);
  });

  it("refuses a marker that is only text, and accepts the generated check", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-bind-spoof-"));
    const contract = join(dir, "bind-scope.json");
    const entry = join(dir, "license.cjs");
    writeFileSync(
      contract,
      JSON.stringify(buildBindScopeContract({ domains: ["a.example"] }), null, 2),
    );

    // The marker inside a comment is not a runtime check.
    writeFileSync(entry, `// ${BIND_SCOPE_RUNTIME_MARKER}: nothing executes here\n${ENTRY}`);
    const commented = lintBindScopeFile(contract, entry);
    expect(commented.runtimeCheckPresent).toBe(false);
    expect(commented.reasons).toContain("missing-runtime-check");
    expect(commented.shouldRefuseBankrupt).toBe(true);

    // Neither is the marker inside a string literal.
    writeFileSync(entry, `const NOTE = "${BIND_SCOPE_RUNTIME_MARKER}";\n${ENTRY}`);
    expect(lintBindScopeFile(contract, entry).runtimeCheckPresent).toBe(false);

    // The generated snippet still satisfies the gate (apply and dry-run agree).
    writeFileSync(entry, ENTRY);
    const applied = applyBindScope({ directory: dir, domains: ["a.example"], dryRun: true });
    expect(applied.runtimeInjected).toBe(true);
    expect(applied.lint.runtimeCheckPresent).toBe(true);
    expect(applied.lint.ok).toBe(true);
  });

  it("MCP bla_bind_scope dry_run writes nothing; apply then lint passes", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-bind-mcp-"));
    writeFileSync(join(dir, "license.cjs"), ENTRY);
    const dry = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "bla_bind_scope",
        arguments: {
          directory: dir,
          domains: ["mcp.example"],
          dry_run: true,
        },
      },
    });
    expect(dry?.error).toBeUndefined();
    expect(existsSync(join(dir, "bind-scope.json"))).toBe(false);

    const live = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: {
        name: "bla_bind_scope",
        arguments: {
          directory: dir,
          domains: ["mcp.example"],
          valid_until: "2099-12-31T00:00:00.000Z",
          confirm_overwrite: true,
        },
      },
    });
    expect(live?.error).toBeUndefined();
    expect((live!.result as { isError?: boolean }).isError).toBe(false);
    expect(existsSync(join(dir, "bind-scope.json"))).toBe(true);

    const lint = await handleMcpRequest({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "bla_lint_bind_scope",
        arguments: { path: dir },
      },
    });
    const content = (lint!.result as { structuredContent: { shouldRefuseBankrupt: boolean } })
      .structuredContent;
    expect(content.shouldRefuseBankrupt).toBe(false);
  });

  it("runs the expiration check before other statements on the use strict line", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-bind-sameline-"));
    const entry = join(dir, "index.cjs");
    writeFileSync(entry, '#!/usr/bin/env node\n"use strict"; console.log("SIDE_EFFECT_RAN");\n');
    const report = applyBindScope({
      directory: dir,
      entryPath: entry,
      validUntil: "2000-01-01T00:00:00.000Z",
    });
    expect(report.status).toBe("ok");

    const run = spawnSync(process.execPath, [entry], { encoding: "utf8" });
    expect(run.status).not.toBe(0);
    expect(run.stdout).toBe("");
    expect(run.stderr).toContain("after validUntil");
  });

  it("preserves strict mode in a single-line use strict file without a newline", () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-bind-nolb-"));
    const entry = join(dir, "index.cjs");
    writeFileSync(entry, '"use strict"; console.log((function () { return this === undefined; })());');
    const report = applyBindScope({
      directory: dir,
      entryPath: entry,
      validUntil: "2099-01-01T00:00:00.000Z",
    });
    expect(report.status).toBe("ok");

    const run = spawnSync(process.execPath, [entry], { encoding: "utf8" });
    expect(run.status).toBe(0);
    expect(run.stdout).toBe("true\n");
  });

  it("runs semicolonless directive entries cleanly when valid and throws the expiration error when expired", () => {
    const cases = [
      {
        name: "asi-strict",
        source: '"use strict"\nconsole.log((function () { return this === undefined; })());\n',
        validStdout: "true\n",
      },
      {
        name: "asi-use-client",
        source: `'use client'\nconsole.log("SIDE_EFFECT_RAN");\n`,
        validStdout: "SIDE_EFFECT_RAN\n",
      },
      {
        name: "single-no-semi",
        source: '"use strict"',
        validStdout: "",
      },
    ];
    for (const item of cases) {
      const validDir = mkdtempSync(join(tmpdir(), `bla-bind-asi-valid-${item.name}-`));
      const validEntry = join(validDir, "index.cjs");
      writeFileSync(validEntry, item.source);
      expect(
        applyBindScope({
          directory: validDir,
          entryPath: validEntry,
          validUntil: "2099-01-01T00:00:00.000Z",
        }).status,
      ).toBe("ok");
      const validRun = spawnSync(process.execPath, [validEntry], { encoding: "utf8" });
      expect(validRun.status, validRun.stderr).toBe(0);
      expect(validRun.stdout).toBe(item.validStdout);

      const expiredDir = mkdtempSync(join(tmpdir(), `bla-bind-asi-expired-${item.name}-`));
      const expiredEntry = join(expiredDir, "index.cjs");
      writeFileSync(expiredEntry, item.source);
      expect(
        applyBindScope({
          directory: expiredDir,
          entryPath: expiredEntry,
          validUntil: "2000-01-01T00:00:00.000Z",
        }).status,
      ).toBe("ok");
      const expiredRun = spawnSync(process.execPath, [expiredEntry], { encoding: "utf8" });
      expect(expiredRun.status).not.toBe(0);
      expect(expiredRun.stdout).toBe("");
      expect(expiredRun.stderr).toContain("after validUntil");
    }
  });
});
