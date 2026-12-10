import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

import { runCli } from "../src/cli.js";
import { protectTarget } from "../src/engine/protector.js";

/**
 * The reporter already prints "N inline <script> body(ies) shipped UNPROTECTED"
 * and the engine records every `protectionWarnings` entry, but `bla protect`
 * exited 0 for both. A `protect ... && publish` pipeline shipped the partially
 * unprotected artifact. `protectionSkipped` was the only signal that reached the
 * exit code.
 */
describe("bla protect exit code on partial protection", () => {
  it("exits 2 when inline <script> bodies ship unprotected", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-protect-partial-"));
    const input = join(dir, "panel.html");
    const output = join(dir, "panel.protected.html");
    // An unparseable inline body makes the AST shield throw for that body.
    writeFileSync(
      input,
      "<!doctype html>\n<html><body>\n<script>function ( {</script>\n</body></html>\n",
      "utf8",
    );
    try {
      // Premise: the engine records the failure and still ships the file.
      const direct = protectTarget({ inputPath: input, outputPath: output, intensity: "balanced" });
      expect(direct.metrics.inlineScriptsFailed).toBeGreaterThan(0);

      // Behaviour: the CLI must not report that run as success.
      expect(await runCli(["protect", input, "--output", output, "--json"])).toBe(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("exits 2 when a requested self-seal binding is dropped for a browser bundle", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-protect-browser-warn-"));
    const input = join(dir, "app.js");
    const output = join(dir, "app.protected.js");
    writeFileSync(
      join(dir, "index.html"),
      '<!doctype html><html><body><script src="app.js"></script></body></html>\n',
      "utf8",
    );
    writeFileSync(input, "export function boot() { return 1; }\nboot();\n", "utf8");
    try {
      const direct = protectTarget({
        inputPath: input,
        outputPath: output,
        intensity: "balanced",
        selfSeal: true,
      });
      expect(direct.protectionWarnings?.some((w) => /browser bundle/i.test(w))).toBe(true);

      const origLog = console.log;
      console.log = () => {};
      let exit: number;
      try {
        exit = await runCli(["protect", input, "--output", output, "--self-seal", "--json"]);
      } finally {
        console.log = origLog;
      }
      expect(exit).toBe(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("exits 2 when the emitted EVM runtime exceeds the EIP-170 deployment limit", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-protect-evm-warn-"));
    const input = join(dir, "vault.evm");
    const output = join(dir, "vault.protected.evm");
    writeFileSync(input, Buffer.from([0x60, 0x00]));
    try {
      const direct = protectTarget({ inputPath: input, outputPath: output, intensity: "maximum" });
      expect(direct.protectionWarnings?.some((w) => /EIP-170/.test(w))).toBe(true);

      const origLog = console.log;
      console.log = () => {};
      let exit: number;
      try {
        exit = await runCli([
          "protect",
          input,
          "--output",
          output,
          "--intensity",
          "maximum",
          "--json",
        ]);
      } finally {
        console.log = origLog;
      }
      expect(exit).toBe(2);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("still exits 0 when nothing was left unprotected", async () => {
    const dir = mkdtempSync(join(tmpdir(), "bla-protect-clean-"));
    const input = join(dir, "panel.html");
    const output = join(dir, "panel.protected.html");
    writeFileSync(
      input,
      "<!doctype html>\n<html><body>\n<script>const unlock = (token) => token === 'LIVE-KEY';</script>\n</body></html>\n",
      "utf8",
    );
    try {
      expect(await runCli(["protect", input, "--output", output, "--json"])).toBe(0);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
