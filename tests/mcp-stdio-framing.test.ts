import { describe, expect, it } from "vitest";
import { createStdioLineProcessor, MAX_STDIO_LINE_CHARS } from "../src/mcp/server.js";

// SF-06 (framing part): a framed body containing newlines is delivered whole
// (never split into NDJSON fragments), and an over-cap declared length is
// discarded by byte count so its fragments never surface as lines.
describe("stdio framing", () => {
  it("delivers an in-window framed body whole, then the next NDJSON line", () => {
    const lines: string[] = [];
    let oversized = 0;
    const processor = createStdioLineProcessor({
      onLine: (line) => lines.push(line),
      onOversizedLine: () => { oversized += 1; },
    });
    const body = `${"x".repeat(64)}\n{"fragment":true}\n${"y".repeat(64)}`;
    processor.push(`Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
    processor.push('{"jsonrpc":"2.0","id":7,"method":"ping"}\n');
    expect(oversized).toBe(0);
    expect(lines).toEqual([body, '{"jsonrpc":"2.0","id":7,"method":"ping"}']);
  });

  it("suppresses fragments of an over-cap declared frame", () => {
    const lines: string[] = [];
    let oversized = 0;
    const processor = createStdioLineProcessor({
      onLine: (line) => lines.push(line),
      onOversizedLine: () => { oversized += 1; },
    });
    const body = `${"x".repeat(64)}\n{"fragment":true}\n${"y".repeat(64)}`;
    processor.push(`Content-Length: ${MAX_STDIO_LINE_CHARS * 4 + 1}\r\n\r\n${body}`);
    expect(oversized).toBeGreaterThanOrEqual(1);
    expect(lines.some((l) => l.includes("fragment"))).toBe(false);
  });

  it("parses a well-formed Content-Length frame", () => {
    const lines: string[] = [];
    const processor = createStdioLineProcessor({ onLine: (line) => lines.push(line) });
    const body = '{"jsonrpc":"2.0","id":1,"method":"ping"}';
    processor.push(`Content-Length: ${Buffer.byteLength(body)}\r\n\r\n${body}`);
    expect(lines).toEqual([body]);
  });
});
