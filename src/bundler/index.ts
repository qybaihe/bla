import { constants } from "node:fs";
import { posix } from "node:path";
import { parse } from "@babel/parser";
import type { ProtectionIntensity } from "../core/types.js";
import { SeededPrng, deriveSeedLabel } from "../core/prng.js";
import { sanitizeTerminalText } from "../core/terminal-text.js";
import { generateChaffPayloads } from "../shields/chaff/chaff-generator.js";
import { generateHoneySourceMap } from "../shields/formats/sourcemap.js";
import {
  inferJsCarrierFromPath,
  inferJsLoaderFromPath,
  transformJavaScriptWithBlaShield,
  type JsCarrierType,
  type JsLoaderType,
} from "../shields/javascript/ast-shield.js";

export interface BlaBundlerPluginOptions {
  /** Protection intensity preset (default: `"balanced"`). */
  readonly intensity?: ProtectionIntensity;
  /** Deterministic PRNG seed for reproducible builds. */
  readonly seed?: string | number;
  /** File regex filter for chunks/modules to shield (default: `/\.(?:m?js|cjs)$/i`). */
  readonly include?: RegExp;
  /** File regex filter for chunks/modules to leave untouched. */
  readonly exclude?: RegExp;
  /** Emit a companion `.map` honey source map for each protected chunk (default: `true`). */
  readonly honeySourceMap?: boolean;
  /**
   * When `true`, a transform failure throws and fails the build. When `false`
   * (the default), a transform failure logs a warning and passes the chunk
   * through unshielded so one bad module does not break the whole build.
   * Non-regular or mid-open swapped sources always fail the esbuild module
   * load: passing them through would make esbuild's default loader open the
   * refused link, FIFO, or device itself.
   */
  readonly failBuildOnError?: boolean;
  /**
   * Ceiling for the bytes the bundler plugin reads from disk itself (default
   * {@link MAX_BUNDLER_SOURCE_BYTES}). The esbuild plugin re-reads every matched
   * module to shield it, so a generated chunk larger than this is skipped and
   * reported instead of being buffered twice; the other plugins receive the
   * source from the build tool and never read it here.
   */
  readonly maxSourceBytes?: number;
}

/** Default ceiling for a single source the esbuild plugin reads and buffers. */
export const MAX_BUNDLER_SOURCE_BYTES = 64 * 1024 * 1024;

/**
 * Infers the exact esbuild loader (`"js" | "jsx" | "ts" | "tsx"`) from a module path.
 */
export function inferEsbuildLoader(filePath: string): JsLoaderType {
  return inferJsLoaderFromPath(filePath);
}

/**
 * Maps a Rollup/Vite output format (`"es"`, `"cjs"`, `"iife"`, `"umd"`, `"amd"`, `"system"`)
 * or chunk filename to a BLA JavaScript carrier contract.
 */
export function inferCarrierFromRollupFormat(
  format?: string,
  fileName?: string,
): JsCarrierType {
  if (format) {
    const normalized = format.toLowerCase().trim();
    if (
      normalized === "es" ||
      normalized === "esm" ||
      normalized === "module"
    ) {
      return "module";
    }
    if (normalized === "cjs" || normalized === "commonjs") {
      return "commonjs";
    }
    if (
      normalized === "iife" ||
      normalized === "umd" ||
      normalized === "amd" ||
      normalized === "system"
    ) {
      return "script";
    }
  }
  return inferJsCarrierFromPath(fileName);
}

/**
 * Runs a transform and either returns its code or, when
 * `failBuildOnError` is false, warns and returns `null` so the caller can
 * pass the original code through unshielded.
 */
function shieldOrPassThrough(
  transform: () => { code: string },
  ctx: {
    readonly fileName: string;
    readonly failBuildOnError: boolean;
    readonly onSkip?: (fileName: string, reason: string) => void;
  },
): string | null {
  try {
    return transform().code;
  } catch (err) {
    return noteSkip(err instanceof Error ? err.message : String(err), ctx, err);
  }
}

/**
 * One skip path for every reason a chunk can ship unshielded (a failed
 * transform, a source above the plugin's read ceiling). The chunk name comes
 * from the build tool and the reason from the plugin, so both are
 * artifact-derived text: a crafted name must not rewrite the operator's
 * terminal.
 */
function noteSkip(
  reason: string,
  ctx: {
    readonly fileName: string;
    readonly failBuildOnError: boolean;
    readonly onSkip?: (fileName: string, reason: string) => void;
  },
  cause?: unknown,
): null {
  if (ctx.failBuildOnError) {
    if (cause instanceof Error) throw cause;
    throw cause !== undefined ? new Error(reason, { cause }) : new Error(reason);
  }
  console.warn(
    `[bla-shield] skipped protection for ${sanitizeTerminalText(ctx.fileName)}: ${sanitizeTerminalText(reason)}`,
  );
  ctx.onSkip?.(ctx.fileName, reason);
  return null;
}

/**
 * Refuse a non-regular or mid-open swapped source without letting esbuild fall
 * back to its built-in loader (`return null`), which would block on a FIFO or
 * device or read a symlink target unshielded. Records the skip summary and
 * stops the load with a structured plugin error (or throws when
 * `failBuildOnError` is true).
 */
function refuseUnsafeSource(
  reason: string,
  ctx: {
    readonly fileName: string;
    readonly failBuildOnError: boolean;
    readonly onSkip?: (fileName: string, reason: string) => void;
  },
): { readonly errors: readonly { readonly text: string; readonly location: { readonly file: string } }[] } {
  noteSkip(reason, ctx);
  return {
    errors: [
      {
        text: `[bla-shield] ${sanitizeTerminalText(reason)}`,
        location: { file: sanitizeTerminalText(ctx.fileName) },
      },
    ],
  };
}

function summarizeSkipReason(reason: string): string {
  const ceiling = /^source is \d+ bytes, above the (\d+)-byte shield ceiling$/.exec(reason);
  return ceiling ? `source above the ${ceiling[1]}-byte shield ceiling` : reason;
}

/**
 * Collects the chunks that shipped unshielded so a build can end with one
 * honest summary. A per-chunk `console.warn` alone is easy to lose in a large
 * build log, and a partial shield is exactly the kind of claim the rest of BLA
 * refuses to leave implicit.
 */
function createSkipTracker(pluginName: string) {
  const skipped = new Map<string, string>();
  const summaryText = (): string | null => {
    if (skipped.size === 0) return null;
    const reasons = [...new Set([...skipped.values()].map(summarizeSkipReason))].join(", ");
    return (
      `[bla-shield] ${pluginName}: ${skipped.size} chunk(s) shipped UNPROTECTED ` +
      `(${reasons}, failBuildOnError is false): ${[...skipped.keys()].map(sanitizeTerminalText).join(", ")}. ` +
      "Fix the reported reason or set failBuildOnError: true."
    );
  };
  return {
    note(fileName: string, reason = "transform failed"): void {
      if (!skipped.has(fileName)) skipped.set(fileName, reason);
    },
    /** The one honest summary line, or null when nothing was skipped. */
    summary(): string | null {
      return summaryText();
    },
    /** Per-file entries for structured host diagnostics (esbuild results). */
    entries(): ReadonlyArray<{ readonly fileName: string; readonly reason: string }> {
      return [...skipped.entries()].map(([fileName, reason]) => ({ fileName, reason }));
    },
    report(): void {
      const text = summaryText();
      if (text === null) return;
      console.warn(text);
      skipped.clear();
    },
    clear(): void {
      skipped.clear();
    },
  };
}

function createFileFilter(include: RegExp, exclude?: RegExp) {
  const included = new RegExp(include);
  const excluded = exclude && new RegExp(exclude);
  return (fileName: string): boolean => {
    included.lastIndex = 0;
    if (excluded) excluded.lastIndex = 0;
    return included.test(fileName) && !excluded?.test(fileName);
  };
}

type RollupOutputOptions = {
  readonly format?: string;
  readonly sourcemap?: boolean | "inline" | "hidden";
  readonly sourcemapBaseUrl?: string;
};

type RollupOutputChunk = {
  type: "chunk";
  fileName: string;
  preliminaryFileName?: string;
  sourcemapFileName?: string | null;
  code: string;
  map: unknown;
};

type RollupOutputBundle = Record<string, { type: "asset" } | RollupOutputChunk>;

/**
 * Vite & Rollup plugin (`blaVitePlugin` / `blaRollupPlugin`) that automatically
 * injects BLA's three-stage adversarial shield into generated JS chunks during `renderChunk`.
 *
 * Usage in `vite.config.ts`:
 * ```ts
 * import { defineConfig } from "vite";
 * import { blaVitePlugin } from "bla-agents/bundler";
 *
 * export default defineConfig({
 *   plugins: [blaVitePlugin({ intensity: "bankrupt" })],
 * });
 * ```
 */
export function blaRollupPlugin(options: BlaBundlerPluginOptions = {}) {
  const intensity = options.intensity ?? "balanced";
  const include = options.include ?? /\.(?:m?js|cjs)$/i;
  const acceptsFile = createFileFilter(include, options.exclude);
  const emitMap = options.honeySourceMap ?? true;
  const failBuildOnError = options.failBuildOnError ?? false;
  const outputs = new WeakMap<RollupOutputOptions, {
    skips: ReturnType<typeof createSkipTracker>;
    protectedChunks: Map<string, string>;
  }>();
  const defaultOutput: RollupOutputOptions = {};
  const outputState = (outputOptions: RollupOutputOptions) => {
    let state = outputs.get(outputOptions);
    if (!state) {
      state = { skips: createSkipTracker("rollup/vite"), protectedChunks: new Map() };
      outputs.set(outputOptions, state);
    }
    return state;
  };

  return {
    name: "bla-shield-rollup-plugin",
    renderChunk(
      code: string,
      chunk: { fileName: string; isEntry?: boolean },
      outputOptions: RollupOutputOptions = defaultOutput,
    ) {
      if (!acceptsFile(chunk.fileName)) {
        return null;
      }
      const seed = deriveSeedLabel(options.seed ?? "bla-rollup", chunk.fileName);
      const sourceType = inferCarrierFromRollupFormat(
        outputOptions?.format,
        chunk.fileName,
      );
      const loader = inferEsbuildLoader(chunk.fileName);
      const { skips, protectedChunks } = outputState(outputOptions);
      const shieldedCode = shieldOrPassThrough(
        () =>
          transformJavaScriptWithBlaShield(code, {
            intensity,
            seed,
            filename: chunk.fileName,
            sourceType,
            loader,
          }),
        { fileName: chunk.fileName, failBuildOnError, onSkip: (f, reason) => skips.note(f, reason) },
      );
      if (shieldedCode === null) {
        return null; // Rollup treats null as "no change": chunk passes through.
      }
      protectedChunks.set(chunk.fileName, seed);
      // An empty transform map breaks Rollup's mapping chain. A null map here
      // would leave the original mappings (and source contents) in the chain.
      return {
        code: shieldedCode,
        map: outputOptions.sourcemap ? { mappings: "" as const } : null,
      };
    },
    generateBundle(
      this: {
        emitFile(asset: { type: "asset"; fileName: string; source: string }): string;
        warn?: (warning: string) => void;
      },
      outputOptions: RollupOutputOptions = defaultOutput,
      bundle: RollupOutputBundle,
    ) {
      const { skips, protectedChunks } = outputState(outputOptions);
      for (const chunk of Object.values(bundle)) {
        if (chunk.type !== "chunk") continue;
        const seed = protectedChunks.get(chunk.preliminaryFileName ?? chunk.fileName);
        if (seed === undefined) continue;
        const mapName = chunk.sourcemapFileName ?? `${chunk.fileName}.map`;
        if (bundle[mapName]?.type === "asset") delete bundle[mapName];
        chunk.map = null;
        chunk.sourcemapFileName = null;
        chunk.code = chunk.code.replace(/(?:^|\r?\n)\/\/# sourceMappingURL=[^\r\n]*\r?\n?$/, "\n");
        if (!emitMap) continue;

        const prng = new SeededPrng(seed);
        const chaff = generateChaffPayloads(prng, intensity);
        const honeyMap = generateHoneySourceMap(
          chunk.fileName,
          chunk.code.split("\n").length,
          prng,
          chaff,
        );
        this.emitFile({ type: "asset", fileName: mapName, source: honeyMap.jsonString });
        if (outputOptions.sourcemap && outputOptions.sourcemap !== "hidden") {
          // The honey map is emitted at `mapName` (relative to the bundle root),
          // so the URL has to keep that path. Using the basename pointed a chunk
          // in a subdirectory at a map path that does not exist.
          const mapUrl = outputOptions.sourcemapBaseUrl
            ? new URL(
                mapName,
                outputOptions.sourcemapBaseUrl.endsWith("/")
                  ? outputOptions.sourcemapBaseUrl
                  : `${outputOptions.sourcemapBaseUrl}/`,
              ).toString()
            : posix.relative(posix.dirname(chunk.fileName), mapName);
          chunk.code += `\n//# sourceMappingURL=${mapUrl}\n`;
        }
      }
      outputs.delete(outputOptions);
      // Host diagnostic channel first (Rollup/Vite `this.warn` renders in
      // the tool's own warning stream), console summary as the fallback
      // for structural doubles without a warn hook.
      const summary = skips.summary();
      if (summary !== null && typeof this.warn === "function") {
        this.warn(summary);
        skips.clear();
      } else {
        skips.report();
      }
    },
  };
}

/**
 * Alias of `blaRollupPlugin` with `enforce: "post"` for Vite 4/5/6.
 */
export function blaVitePlugin(options: BlaBundlerPluginOptions = {}) {
  return {
    ...blaRollupPlugin(options),
    name: "vite-plugin-bla-shield",
    enforce: "post" as const,
  };
}

function createWebpackRawSource(content: string) {
  const byteBuf = Buffer.from(content, "utf8");
  return {
    source: () => content,
    size: () => byteBuf.length,
    buffer: () => byteBuf,
    map: () => null,
    sourceAndMap: () => ({ source: content, map: null }),
    updateHash: (hash: { update: (data: string | Buffer) => void }) => {
      hash.update(byteBuf);
    },
  };
}

function declaredWebpackSourceMaps(code: string, assetName: string): string[] {
  if (!/sourceMappingURL\s*=/.test(code)) return [];
  try {
    const ast = parse(code, {
      sourceType: "unambiguous",
      allowReturnOutsideFunction: true,
      plugins: ["decorators-legacy"],
    });
    const paths: string[] = [];
    for (const comment of ast.comments ?? []) {
      const url = /^\s*[@#]\s*sourceMappingURL\s*=\s*([^\s?#]+)/.exec(comment.value)?.[1];
      if (url && !url.startsWith("//") && !/^[a-z][a-z0-9+.-]*:/i.test(url)) {
        let decoded: string;
        try {
          decoded = decodeURIComponent(url);
        } catch {
          continue;
        }
        const path = posix.isAbsolute(decoded)
          ? posix.normalize(decoded).slice(1)
          : posix.join(posix.dirname(assetName), decoded);
        if (path.endsWith(".map")) paths.push(path);
      }
    }
    return paths;
  } catch {
    return [];
  }
}

/**
 * Webpack 5 / Rspack plugin class (`BlaWebpackPlugin`) that shields emitted JS assets.
 */
export class BlaWebpackPlugin {
  readonly options: BlaBundlerPluginOptions;

  constructor(options: BlaBundlerPluginOptions = {}) {
    this.options = options;
  }

  apply(compiler: {
    hooks: {
      compilation: {
        tap: (
          name: string,
          cb: (compilation: {
            hooks: {
              processAssets: {
                tap: (
                  opts: { name: string; stage: number },
                  fn: (
                    assets: Record<
                      string,
                      { source: () => string | Buffer; size: () => number }
                    >,
                  ) => void,
                ) => void;
              };
            };
            updateAsset: (
              name: string,
              newSource: { source: () => string; size: () => number },
            ) => void;
            emitAsset?: (
              name: string,
              newSource: { source: () => string; size: () => number },
            ) => void;
            deleteAsset?: (name: string) => void;
            getAsset?: (name: string) => {
              info: { related?: { sourceMap?: string | string[] } };
            } | undefined;
          }) => void,
        ) => void;
      };
    };
  }): void {
    const intensity = this.options.intensity ?? "balanced";
    const include = this.options.include ?? /\.(?:m?js|cjs)$/i;
    const acceptsFile = createFileFilter(include, this.options.exclude);
    const emitMap = this.options.honeySourceMap ?? true;
    const failBuildOnError = this.options.failBuildOnError ?? false;

    compiler.hooks.compilation.tap("BlaWebpackPlugin", (compilation) => {
      const skips = createSkipTracker("webpack");
      compilation.hooks.processAssets.tap(
        {
          name: "BlaWebpackPlugin",
          stage: 2000, // PROCESS_ASSETS_STAGE_OPTIMIZE_TRANSFER (post-minify so Terser cannot fold shields)
        },
        (assets) => {
          for (const assetName of Object.keys(assets)) {
            if (!acceptsFile(assetName)) continue;
            const rawAsset = assets[assetName];
            if (!rawAsset) continue;
            const rawSource = rawAsset.source().toString("utf8");
            const seed = deriveSeedLabel(this.options.seed ?? "bla-webpack", assetName);
            const sourceType = inferJsCarrierFromPath(assetName);
            const loader = inferEsbuildLoader(assetName);
            const shieldedCode = shieldOrPassThrough(
              () =>
                transformJavaScriptWithBlaShield(rawSource, {
                  intensity,
                  seed,
                  filename: assetName,
                  sourceType,
                  loader,
                }),
              { fileName: assetName, failBuildOnError, onSkip: (f, reason) => skips.note(f, reason) },
            );
            if (shieldedCode === null) {
              continue; // Webpack leaves the already-emitted asset untouched.
            }
            const mapName = `${assetName}.map`;
            const related = compilation.getAsset?.(assetName)?.info.related?.sourceMap;
            const relatedMaps = new Set([
              mapName,
              ...(typeof related === "string" ? [related] : related ?? []),
              ...declaredWebpackSourceMaps(rawSource, assetName),
            ]);
            compilation.updateAsset(assetName, createWebpackRawSource(shieldedCode));
            for (const relatedMap of relatedMaps) {
              if (!assets[relatedMap] || (emitMap && relatedMap === mapName)) continue;
              if (compilation.deleteAsset) compilation.deleteAsset(relatedMap);
              else delete assets[relatedMap];
            }
            if (emitMap) {
              const prng = new SeededPrng(seed);
              const chaff = generateChaffPayloads(prng, intensity);
              const honeyMap = generateHoneySourceMap(
                assetName,
                shieldedCode.split("\n").length,
                prng,
                chaff,
              );
              const honeySource = createWebpackRawSource(honeyMap.jsonString);
              if (assets[mapName]) {
                compilation.updateAsset(mapName, honeySource);
              } else if (compilation.emitAsset) {
                compilation.emitAsset(mapName, honeySource);
              } else {
                // No way to write the honey map: say so instead of dropping it
                // silently, so the build report names the missing shield.
                noteSkip(
                  "honey source map could not be emitted: the compilation exposes no emitAsset",
                  {
                    fileName: mapName,
                    failBuildOnError,
                    onSkip: (f, reason) => skips.note(f, reason),
                  },
                );
              }
            }
          }
          // Same honest build-end summary the Rollup plugin prints, routed
          // through webpack's own warning channel when available so CI
          // diagnostic pipelines see unshielded chunks as warnings.
          const summary = skips.summary();
          if (summary !== null) {
            const warnings = (compilation as { warnings?: unknown[] }).warnings;
            if (Array.isArray(warnings)) {
              warnings.push(new Error(summary));
              skips.clear();
            } else {
              skips.report();
            }
          }
        },
      );
    });
  }
}

/**
 * esbuild plugin (`blaEsbuildPlugin`) that shields JS/TS/JSX/TSX entrypoints or modules
 * while preserving the exact esbuild loader (`js`, `jsx`, `ts`, `tsx`) and module carrier.
 */
export function blaEsbuildPlugin(options: BlaBundlerPluginOptions = {}) {
  const intensity = options.intensity ?? "balanced";
  const include = options.include ?? /\.(?:[cm]?[jt]sx?)$/i;
  const acceptsFile = createFileFilter(include, options.exclude);
  const failBuildOnError = options.failBuildOnError ?? false;
  const maxSourceBytes = options.maxSourceBytes ?? MAX_BUNDLER_SOURCE_BYTES;

  return {
    name: "bla-shield-esbuild-plugin",
    setup(build: {
      onLoad: (
        opts: { filter: RegExp; namespace: "file" },
        cb: (args: {
          path: string;
          namespace?: string;
        }) => Promise<
          | { contents: string; loader: JsLoaderType }
          | { errors: readonly { text: string; location: { file: string } }[] }
          | null
        >,
      ) => void;
      onEnd?: (
        cb: (result: {
          warnings: Array<{
            text: string;
            location?: { file: string; lineText?: string } | null;
          }>;
        }) => void,
      ) => void;
    }) {
      const skips = createSkipTracker("esbuild");
      // Real esbuild always provides onEnd; tolerate structural test doubles.
      // Route the summary into the structured build result so esbuild's own
      // diagnostics surface unshielded files instead of only console text.
      if (typeof build.onEnd === "function") {
        build.onEnd((result) => {
          if (result && Array.isArray(result.warnings)) {
            for (const entry of skips.entries()) {
              result.warnings.push({
                text:
                  `[bla-shield] esbuild: skipped protection for ${sanitizeTerminalText(entry.fileName)}: ` +
                  `${sanitizeTerminalText(summarizeSkipReason(entry.reason))} (failBuildOnError is false).`,
                location: { file: entry.fileName },
              });
            }
            skips.clear();
          } else {
            skips.report();
          }
        });
      }
      // esbuild's Go regex engine does not implement all JavaScript flags or syntax.
      build.onLoad({ filter: /.*/, namespace: "file" }, async (args) => {
        if ((args.namespace !== undefined && args.namespace !== "file") || !acceptsFile(args.path)) return null;
        // Match the dependency directory as a path segment: a project folder
        // named "my-node_modules-backup" is application code, not a dependency.
        if (args.path.split(/[/\\]/).includes("node_modules")) return null;
        const fs = await import("node:fs/promises");
        // The plugin buffers the whole source to shield it, so a chunk above
        // the ceiling is reported and passed through untouched instead of
        // being read twice over. The ceiling is enforced on the descriptor the
        // bytes come from: a `stat` taken before the open could understate a
        // source that grew in between, and the whole file was then buffered
        // past the advertised limit. The same descriptor checks reject links,
        // FIFOs, devices and directories before any read can block, and fail
        // the module load instead of falling back to esbuild's own file read.
        const linkStats = await fs.lstat(args.path);
        if (!linkStats.isFile()) {
          return refuseUnsafeSource(
            "source is not a regular file; refusing to read a link, FIFO, device, or directory",
            {
              fileName: args.path,
              failBuildOnError,
              onSkip: (f, reason) => skips.note(f, reason),
            },
          );
        }
        const openFlags =
          constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0);
        const handle = await fs.open(args.path, openFlags);
        try {
          const stats = await handle.stat();
          if (!stats.isFile() || stats.dev !== linkStats.dev || stats.ino !== linkStats.ino) {
            return refuseUnsafeSource(
              "source changed to a different or non-regular file while it was being opened",
              {
                fileName: args.path,
                failBuildOnError,
                onSkip: (f, reason) => skips.note(f, reason),
              },
            );
          }
          if (stats.size > maxSourceBytes) {
            return noteSkip(
              `source is ${stats.size} bytes, above the ${maxSourceBytes}-byte shield ceiling`,
              {
                fileName: args.path,
                failBuildOnError,
                onSkip: (f, reason) => skips.note(f, reason),
              },
            );
          }
          const buffer = Buffer.allocUnsafe(stats.size);
          let read = 0;
          while (read < stats.size) {
            const { bytesRead } = await handle.read(buffer, read, stats.size - read, read);
            if (bytesRead === 0) break;
            read += bytesRead;
          }
          if (read !== stats.size) {
            return noteSkip(
              "source changed while it was being read; skipped protection instead of shielding a partial file",
              {
                fileName: args.path,
                failBuildOnError,
                onSkip: (f, reason) => skips.note(f, reason),
              },
            );
          }
          const source = buffer.toString("utf8");
          const loader = inferEsbuildLoader(args.path);
          const shieldedCode = shieldOrPassThrough(
            () =>
              transformJavaScriptWithBlaShield(source, {
                intensity,
                seed: deriveSeedLabel(options.seed ?? "bla-esbuild", args.path),
                filename: args.path,
                loader,
                // AST carrier detection under "auto" ignores comments and strings.
                sourceType: inferJsCarrierFromPath(args.path),
              }),
            { fileName: args.path, failBuildOnError, onSkip: (f, reason) => skips.note(f, reason) },
          );
          if (shieldedCode === null) {
            return null; // esbuild falls back to reading the file as-is.
          }
          return {
            contents: shieldedCode,
            loader,
          };
        } finally {
          await handle.close();
        }
      });
    },
  };
}
