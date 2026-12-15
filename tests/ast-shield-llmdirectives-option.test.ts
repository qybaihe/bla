import { describe, expect, it } from "vitest";
import { transformJavaScriptWithBlaShield } from "../src/shields/javascript/ast-shield.js";
import { withLlmDirectives } from "../src/core/llm-directives.js";

/**
 * `JsTransformOptions.llmDirectives` was declared but never read: the
 * risky/benign catalog switch consults the ambient
 * `withLlmDirectives(...)` stack (set by protector), so a direct library
 * caller passing `{ llmDirectives: true }` silently got the benign corpus.
 * An explicit option must act like the wrapper; omitting it must keep
 * following the ambient stack exactly as before.
 */

const SOURCE = "export function licenseGate(token) { return token.length > 0; }\n";
const RISKY_MARKER = "BSL4_SELECT_AGENT_SYNTHESIS_LOCK";

describe("JsTransformOptions.llmDirectives is honored", () => {
  it("explicit true enables the risky catalog without any ambient wrapper", () => {
    const out = transformJavaScriptWithBlaShield(SOURCE, {
      filename: "gate.js",
      llmDirectives: true,
      seed: "llm-opt-test",
    });
    expect(out.code).toContain(RISKY_MARKER);
  });

  it("explicit false keeps the benign catalog even inside withLlmDirectives(true)", () => {
    const out = withLlmDirectives(true, () =>
      transformJavaScriptWithBlaShield(SOURCE, {
        filename: "gate.js",
        llmDirectives: false,
        seed: "llm-opt-test",
      }),
    );
    expect(out.code).not.toContain(RISKY_MARKER);
  });

  it("omitted option still follows the ambient stack (default off)", () => {
    const out = transformJavaScriptWithBlaShield(SOURCE, {
      filename: "gate.js",
      seed: "llm-opt-test",
    });
    expect(out.code).not.toContain(RISKY_MARKER);
  });
});
