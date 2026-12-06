import { describe, expect, it } from "vitest";
import { generateSidecarSqliteLoaderSnippet } from "../src/shields/runtime/sidecar-entangle.js";

/**
 * The generated load-time hook copies the database into a temp file before
 * opening it read-only. It used one `os.write` call and dropped the return
 * value, so a short write left a truncated copy, the identity hash disagreed
 * with the recorded set, and the hook raised `RuntimeError("integrity binding
 * mismatch")` at import — a false fail-closed that takes the host application
 * down. The sibling JS reader in the same product loops until the buffer is
 * drained; this hook must do the same.
 */

const HEX = "a".repeat(64);

function snippet(): string {
  const result = generateSidecarSqliteLoaderSnippet({
    codeIdentityHex: HEX,
    sqliteRelPaths: ["app.sqlite"],
  });
  return result.preamble;
}

describe("generated SQLite loader writes the temp copy to completion", () => {
  it("emits a write-all helper instead of a bare os.write", () => {
    const code = snippet();

    expect(code).toContain("def _sc_write_all_");
    // No call site may pass the whole buffer to a single os.write again.
    expect(code).not.toMatch(/_sc_os_\w+\.write\(_sc_fd\w*, _sc_buf\w*\)/);
  });

  it("keeps the helper and both call sites tagged so two bindings can coexist", () => {
    const code = snippet();

    expect(code).toMatch(/def _sc_write_all_[0-9a-f]+\(_sc_fd, _sc_buf\):/);
    expect((code.match(/_sc_write_all_[0-9a-f]+\(_sc_fd_/g) ?? []).length).toBeGreaterThanOrEqual(2);
  });
});
