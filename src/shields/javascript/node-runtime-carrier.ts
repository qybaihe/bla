import { parse } from "@babel/parser";
import { existsSync, readFileSync, statSync } from "node:fs";
import { dirname, extname, join, resolve } from "node:path";

export function parseNodeRuntimeJavaScript(
  source: string,
  carrier?: "module" | "commonjs",
  filename?: string,
) {
  return parse(source, {
    sourceType: carrier ?? "unambiguous",
    ...(carrier === undefined ? {
      allowReturnOutsideFunction: true,
      allowNewTargetOutsideFunction: true,
    } : {}),
    plugins: [
      ...(/\.[cm]?tsx?$/i.test(filename ?? "") ? ["typescript" as const] : []),
      ...(/\.[jt]sx$/i.test(filename ?? "") ? ["jsx" as const] : []),
      "decorators-legacy",
    ],
  }).program;
}

/** Read an explicit Node package type from a disk or archive manifest. */
export function readNodePackageType(manifest: string): "module" | "commonjs" | undefined {
  const parsed: unknown = JSON.parse(manifest);
  const type = parsed !== null && typeof parsed === "object" ? (parsed as { type?: unknown }).type : undefined;
  return type === "module" || type === "commonjs" ? type : undefined;
}

/**
 * Node resolves the module system of a `.js` (and, with type stripping, `.ts`)
 * file from the nearest `package.json` "type" field. Explicit extensions
 * (`.mjs` / `.cjs` / `.mts` / `.cts`) are already decided by the path alone.
 */
const PACKAGE_TYPE_SENSITIVE_EXTENSIONS: ReadonlySet<string> = new Set([".js", ".ts"]);

/**
 * A real `package.json` is small. The lookup walks up to the filesystem root, so
 * a manifest above the project (or a hostile one inside it) is read through a
 * size check rather than slurped whole; an oversize manifest counts as unreadable.
 */
const MAX_MANIFEST_BYTES = 1024 * 1024;

/**
 * Return the "type" of the nearest enclosing `package.json` for `filePath`,
 * following Node's lookup: the first `package.json` found walking up wins
 * (missing "type" means CommonJS). Returns `undefined` when no package.json
 * exists or the nearest one is unreadable / not JSON.
 *
 * The walk is depth-bounded: Node realistically never nests packages more than
 * a few levels deep, so walking to the filesystem root for every lookup is both
 * wasteful and a denial-of-service surface on deep trees. Beyond
 * MAX_PACKAGE_JSON_DEPTH directories we stop and report unreadable rather than
 * traversing the whole volume.
 */
const MAX_PACKAGE_JSON_DEPTH = 64;

export function resolveNodePackageModuleType(
  filePath: string,
): "module" | "commonjs" | undefined {
  let dir = dirname(resolve(filePath));
  let depth = 0;
  for (;;) {
    const candidate = join(dir, "package.json");
    if (existsSync(candidate)) {
      try {
        if (statSync(candidate).size > MAX_MANIFEST_BYTES) return undefined;
        return readNodePackageType(readFileSync(candidate, "utf8")) ?? "commonjs";
      } catch {
        return undefined;
      }
    }
    const parent = dirname(dir);
    if (parent === dir || ++depth > MAX_PACKAGE_JSON_DEPTH) return undefined;
    dir = parent;
  }
}

/**
 * Refine a syntax-derived JS carrier with the runtime location(s) the entry
 * will be evaluated from. A `.js` / `.ts` entry under a `"type": "module"`
 * package runs as an ES module even without import/export syntax, so callers
 * that emit CommonJS-only code (the sidecar strip⇒fail preamble) must treat it
 * as `"module"`. Any listed location saying module wins (fail-safe refusal).
 */
export function refineJsCarrierForRuntimePaths(
  carrier: "module" | "script" | "commonjs",
  runtimePaths: readonly string[],
): "module" | "script" | "commonjs" {
  if (carrier === "module") return carrier;
  for (const p of runtimePaths) {
    if (!PACKAGE_TYPE_SENSITIVE_EXTENSIONS.has(extname(p).toLowerCase())) continue;
    if (resolveNodePackageModuleType(p) === "module") return "module";
  }
  return carrier;
}
