/**
 * Strip C0/C1 control characters from caller-supplied text before it reaches
 * the terminal. Artifact paths come from the tree being protected, so a file
 * name carrying `ESC]` or `ESC[` could otherwise rewrite the operator's
 * terminal (OSC 8 links, cursor moves, title changes). `\n` and `\t` are kept
 * for readability; `\r` is replaced like the rest, because a carriage return
 * returns the cursor to column 0 and can overwrite the line above it.
 *
 * Shared by every formatter that renders artifact-derived text, so a new report
 * cannot reintroduce the hole by forgetting the helper.
 */
export function sanitizeTerminalText(text: string): string {
  // Bidi overrides/isolates can reorder a rendered line without any escape
  // byte, and U+2028/U+2029 break lines outside the ESC alphabet. The invisible
  // marks below (zero-width space/non-joiner, LRM/RLM/ALM, BOM, soft hyphen,
  // Mongolian vowel separator) carry no escape byte either and can hide or
  // reorder a crafted artifact name, so they are replaced too. U+061C (Arabic
  // Letter Mark) is the bidi formatting character LRM/RLM are; leaving it out
  // let a crafted name still reorder a line on terminals that honour it.
  // U+200D (zero-width joiner) is deliberately kept: it is structural in emoji
  // sequences and does not reorder text on its own.
  return text.replace(
    /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b\u200c\u200e\u200f\u2028\u2029\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g,
    "?",
  );
}

/**
 * Serialize machine-readable output (CLI `--json`, and anything else that prints a
 * payload to a terminal) so artifact-derived strings cannot smuggle control
 * characters past `JSON.stringify`.
 *
 * `JSON.stringify` escapes C0 but leaves C1 (`U+0080`-`U+009F`) intact, so a crafted
 * file name carrying `U+009B`/`U+009D` can still drive a terminal that honours 8-bit
 * C1 even though every human-readable formatter goes through
 * {@link sanitizeTerminalText}. Non-ASCII is emitted as `\uXXXX` escapes: the output
 * stays valid JSON and round-trips exactly, which is the same rule the read-only
 * package applies to its own JSON (`packages/bla-readonly/src/cli.mjs`).
 */
/**
 * Escape every non-printable, non-ASCII code unit as `\uXXXX`, leaving
 * structural spaces/newlines. Shared by {@link stringifySanitizedJson} and any
 * caller that prints a bare string (an MCP error message) rather than a JSON
 * value, so a C1 byte cannot reach a host terminal.
 */
export function escapeNonAsciiForTerminal(text: string): string {
  return text.replace(/[^\x20-\x7e\n]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

export function stringifySanitizedJson(
  value: unknown,
  replacer?: ((key: string, value: unknown) => unknown) | null,
  space?: number | string,
): string | undefined {
  const json =
    replacer == null
      ? JSON.stringify(value, null, space)
      : JSON.stringify(value, replacer, space);
  // `\n` is excluded on purpose: it is the structural newline `space` indentation
  // emits, and a newline inside a string value is already escaped by JSON.stringify.
  return json === undefined ? undefined : escapeNonAsciiForTerminal(json);
}
