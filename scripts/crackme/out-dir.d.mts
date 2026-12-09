/**
 * The CrackMe build deletes its output directory before writing. `--out` is a plain
 * argv value, so this refuses the directories whose removal is never intended.
 */
export function assertSafeChallengeOutDir(outDir: string, flag?: string): string;