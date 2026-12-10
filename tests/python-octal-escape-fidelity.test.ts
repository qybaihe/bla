import { execFileSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { protectPythonSource } from "../src/shields/formats/python.js";
import { PY3, python3 } from "./helpers/python-interpreter.js";

/**
 * `decodePlainPythonStringLiteral` decides the runtime value of a customer
 * `str` literal that the shield will XOR-encode. A three-digit octal escape in a
 * `str` yields the code point itself (`"\777"` is U+01FF, `"\400"` is U+0100),
 * unlike a `bytes` literal where it truncates to one byte. Masking the value
 * with `& 0xff` corrupted those literals while the report still counted them as
 * encoded, so a hardened module ran with a silently altered string.
 *
 * The real contract is equivalence: the hardened module must produce the same
 * value CPython produces for the original literal.
 */

const scratch = mkdtempSync(join(tmpdir(), "bla-python-octal-"));
afterAll(() => {
  rmSync(scratch, { recursive: true, force: true });
});

let counter = 0;
function ordOfModule(source: string): number {
  counter += 1;
  const file = join(scratch, `mod-${counter}.py`);
  writeFileSync(file, source, "utf8");
  const stdout = execFileSync(python3(), ["-I", "-B", file], {
    encoding: "utf8",
    stdio: "pipe",
  });
  return Number(stdout.trim());
}

const ESCAPES = ["\\400", "\\777", "\\377", "\\101", "\\0"] as const;

describe("python octal escape fidelity", () => {
  it.skipIf(!PY3)("keeps str octal escapes above 0o377 at their full code point", () => {
    for (const esc of ESCAPES) {
      const source = `X = "${esc}"\n`;
      const original = ordOfModule(`${source}\nimport sys\nsys.stdout.write(str(ord(X)))\n`);

      const report = protectPythonSource(source, { seed: `python-octal-${esc}`, intensity: "maximum" });
      const hardened = `${report.code}\nimport sys\nsys.stdout.write(str(ord(X)))\n`;
      const actual = ordOfModule(hardened);

      expect(actual, `octal escape ${esc} (expected ${original})`).toBe(original);
    }
  });
});
