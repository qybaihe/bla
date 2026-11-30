export const SELF_BIN_RELATIVE_TARGET: string;

export function selfBinCmdShim(): string;

export interface LinkSelfBinsOptions {
  readonly root: string;
  readonly binDir: string;
  readonly cliPath: string;
  readonly platform?: NodeJS.Platform;
  readonly binNames: readonly string[];
  readonly warn?: (message: string) => void;
}

export function linkSelfBins(options: LinkSelfBinsOptions): number;
