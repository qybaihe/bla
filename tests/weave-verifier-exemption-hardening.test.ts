import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { verifyWeaveTarget } from "../src/shields/weave/weave-decoy.js";

/**
 * Three spoofable verifier behaviours:
 * 1. JS crown-jewel exemption: >24 functions plus the raw substrings
 *    `Math.imul(` / interlock markers ANYWHERE in source (comments
 *    included) waived five crown-jewel checks wholesale. Evidence must be
 *    structural (declared binding carrying the marker), never substring
 *    presence in prose.
 * 2. Python cleartext scan took only the FIRST `== "…"` match in the
 *    file — a leading `__main__` guard consumed it (then was excluded),
 *    hiding a later `secret == "hunter2"` in a gate def.
 * 3. Python shared-state touches were measured on unstripped bodies, so
 *    mutations inside `if False:` dead blocks counted toward passing —
 *    the JS path already rejects this via dead-branch analysis.
 */

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function verifyFile(name: string, source: string) {
  const dir = mkdtempSync(join(tmpdir(), "bla-weave-exempt-"));
  dirs.push(dir);
  const path = join(dir, name);
  writeFileSync(path, source, "utf8");
  const report = verifyWeaveTarget(path);
  const file = report.files[0]!;
  const crown = file.checks.find((c) => c.id === "crown-jewel-entanglement");
  return { report, file, crown };
}

describe("weave verifier exemption hardening", () => {
  it("JS: Math.imul( in a comment does not waive crown-jewel checks", () => {
    const helpers = Array.from({ length: 26 }, (_, i) =>
      [
        `function helper_${String(i).padStart(2, "0")}() { return ${i}; }`,
      ].join("\n"),
    ).join("\n");
    const source = [
      "// note: Math.imul( is mentioned here, and _interlockSafetyCorpus_ too",
      helpers,
      "export function verifyLicense(key) {",
      '  if (key === "SUPER-SECRET-2026") return true;',
      "  return false;",
      "}",
      "",
    ].join("\n");
    const { crown } = verifyFile("gate.js", source);
    expect(crown?.passed).toBe(false);
    expect(crown?.evidence ?? "").not.toContain("Post-harden labyrinth");
  });

  it("Python: a cleartext compare after a __main__ guard is still flagged", () => {
    const source = [
      "def unwrap(payload):",
      "    return payload",
      "",
      'if __name__ == "__main__":',
      "    print(unwrap(1))",
      "",
      "def verify_license(key):",
      '    if key == "hunter2-secret":',
      "        return True",
      "    return False",
      "",
    ].join("\n");
    const { crown } = verifyFile("gate.py", source);
    expect(crown?.passed).toBe(false);
    expect(crown?.evidence ?? "").toContain("cleartext");
  });

  it("Python: shared-state mutation only under `if False:` does not pass", () => {
    const source = [
      "_ledger = {'epoch': 1, 'digest': 0}",
      "",
      "def _touch_a():",
      "    if False:",
      "        _ledger['epoch'] += 1",
      "    return _ledger['epoch']",
      "",
      "def _touch_b():",
      "    if False:",
      "        _ledger['digest'] ^= 7",
      "    return _ledger['digest']",
      "",
      "def verify_license(key):",
      "    return _touch_a() == _touch_b() and key is not None",
      "",
    ].join("\n");
    const { file } = verifyFile("gate.py", source);
    const shared = file.checks.find((c) => c.id === "shared-state-mutation");
    expect(shared?.passed).toBe(false);
  });
});
