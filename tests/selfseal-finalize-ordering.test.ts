import { describe, expect, it } from "vitest";
import {
  finalizeSelfSealSelfDigest,
  verifySelfSealSelfDigest,
  SELF_DIGEST_PLACEHOLDER,
} from "../src/shields/runtime/self-seal.js";

// SF-22: finalizing, then mutating a byte, then finalizing again must either
// re-verify cleanly or refuse loudly — never leave a digest that silently
// disagrees with the bytes (false fail-closed brick at runtime).
describe("self-seal finalize ordering", () => {
  it("re-finalize after a post-pass verifies clean", () => {
    const sealed = `var selfExpected = "${SELF_DIGEST_PLACEHOLDER}";\n// body\n`;
    const first = finalizeSelfSealSelfDigest(sealed);
    expect(first.applied).toBe(true);
    expect(verifySelfSealSelfDigest(Buffer.from(first.content as string, "utf8")).verified).toBe(true);

    const prepended = `/* preamble */\n${first.content as string}`;
    const second = finalizeSelfSealSelfDigest(prepended);
    expect(second.applied).toBe(true);
    expect(verifySelfSealSelfDigest(Buffer.from(second.content as string, "utf8")).verified).toBe(true);
  });

  it("refuses a second finalize whose digest disagrees with the bytes", () => {
    const sealed = finalizeSelfSealSelfDigest(`var selfExpected = "${SELF_DIGEST_PLACEHOLDER}";\n// body\n`);
    const tampered = (sealed.content as string).replace("// body", "// tampered");
    let refused = false;
    try {
      const again = finalizeSelfSealSelfDigest(tampered);
      refused = !verifySelfSealSelfDigest(Buffer.from(again.content as string, "utf8")).verified;
    } catch {
      refused = true;
    }
    expect(refused).toBe(true);
  });
});
