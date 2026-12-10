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
  // sequences and does not reorder text on its own. Combining diacritical marks
  // (U+0300-036F and the other combining blocks below), variation selectors
  // (U+FE00-FE0F) and the invisible operators (U+206A-206F) carry no escape byte
  // either, but they still let a crafted artifact name overprint or invisibly
  // alter a rendered name, so they are replaced too.
  return text.replace(
    /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u0300-\u036f\u0483-\u0489\u0591-\u05bd\u05bf\u05c1\u05c2\u05c4\u05c5\u05c7\u0610-\u061a\u061c\u064b-\u065f\u0670\u06d6-\u06ed\u180e\u1ab0-\u1aff\u1dc0-\u1dff\u200b\u200c\u200e\u200f\u2028\u2029\u202a-\u202e\u2060-\u206f\u20d0-\u20ff\ufeff\ufe00-\ufe0f\ufe20-\ufe2f]/g,
    "?",
  );
}
