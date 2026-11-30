import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { protectPythonSource } from "../src/shields/formats/python.js";
import { python3 } from "./helpers/python-interpreter.js";

const PY3 = (() => {
  try {
    execFileSync(python3(), ["--version"], { stdio: "pipe" });
    return true;
  } catch {
    return false;
  }
})();

const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

function runPy(code: string): string {
  const dir = mkdtempSync(join(tmpdir(), "bla-py-str-"));
  dirs.push(dir);
  const file = join(dir, "prog.py");
  writeFileSync(file, code, "utf8");
  return execFileSync(python3(), [file], {
    encoding: "utf8",
    env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" },
  }).replace(/\r\n/g, "\n");
}

const SOURCE = `"""Module docstring stays visible."""
from __future__ import annotations

SECRET_TOKEN = "sk_live_internal_test_9d4e77a2"
ENDPOINT = "https://internal-settlement.test/v4/hook?key=whsec_abc123"
ESCAPES = "line1\\nline2\\x41\\u00e9\\\\done"
JOINED = "alpha-" "beta"

def fetch_config(key: str) -> dict:
    """Function docstring must stay intact."""
    return {"token": SECRET_TOKEN, "url": ENDPOINT, "esc": ESCAPES, "joined": JOINED, "key": key}

print(fetch_config("demo")["token"])
print(fetch_config("demo")["url"])
print(repr(fetch_config("demo")["esc"]))
print(fetch_config("demo")["joined"])
print(fetch_config.__doc__)
`;

describe.skipIf(!PY3)("Python customer string encryption at maximum/bankrupt", () => {
  it("hides plaintext secrets and URLs at bankrupt while preserving execution and docstrings", () => {
    const expected = runPy(SOURCE);
    const out = protectPythonSource(SOURCE, {
      intensity: "bankrupt",
      seed: "py-string-rb1",
      weaveDecoys: true,
    });

    expect(out.code).not.toContain("sk_live_internal_test_9d4e77a2");
    expect(out.code).not.toContain("internal-settlement.test/v4/hook");
    expect(out.code).toContain("Function docstring must stay intact.");
    expect(runPy(out.code)).toBe(expected);
  });

  it("normalizes CRLF inside multi-line literals like CPython's universal newlines", () => {
    const crlfSource = 'SECRET = """line one\r\nline two\rline three"""\r\nprint(repr(SECRET))\r\n';
    const expected = runPy(crlfSource);
    expect(expected).toBe("'line one\\nline two\\nline three'\n");
    const out = protectPythonSource(crlfSource, {
      intensity: "bankrupt",
      seed: "py-string-crlf",
      weaveDecoys: true,
    });
    expect(out.code).not.toContain("line one");
    expect(runPy(out.code)).toBe(expected);
  });

  it("fails closed when a peeler removes the tarpit warm-up call at bankrupt", () => {
    const out = protectPythonSource(SOURCE, {
      intensity: "bankrupt",
      seed: "py-string-rb1-strip",
      weaveDecoys: true,
    });
    // Remove the warm-up invocation `<warmName>(<STATE> & 0xFF)` line from the tarpit.
    const stripped = out.code.replace(/^[A-Za-z0-9_]*warm_runtime_bindings_[a-z0-9]+\([^\n]*\)\r?\n/im, "");
    expect(stripped).not.toBe(out.code);
    expect(() => runPy(stripped)).toThrow();
  });

  it("leaves strings untouched at stealth and balanced like the JS shield", () => {
    for (const intensity of ["stealth", "balanced"] as const) {
      const out = protectPythonSource(SOURCE, { intensity, seed: "py-string-low" });
      expect(out.code).toContain("sk_live_internal_test_9d4e77a2");
      expect(runPy(out.code)).toBe(runPy(SOURCE));
    }
  });
});
