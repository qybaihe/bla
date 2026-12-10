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
