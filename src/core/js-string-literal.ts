/**
 * Serialize a value as a JavaScript literal that is also safe to embed inside
 * an HTML `<script>` block. `JSON.stringify` leaves `<`, U+2028 and U+2029
 * raw; a literal `</script>` closes the surrounding script element and the
 * line separators are invalid in older JavaScript parsers. The escaped output
 * is still valid JSON and evaluates to the same value.
 */
export function jsStringLiteral(value: unknown, space?: number | string): string {
  const json = JSON.stringify(value, null, space);
  if (json === undefined) return "undefined";
  return json
    .replace(/</g, "\\u003c")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}
