/**
 * Browser-safe WASM sidecar loader hook.
 *
 * The Node WASM sidecar hook (`generateSidecarWasmLoaderSnippet` in
 * `./sidecar-entangle.ts`) verifies the `bla.sidecar.v1` custom-section note
 * with `node:crypto` (sync SHA-256) and `node:fs` (sync sidecar reads), and so
 * can only run in a Node loader. In a browser there is no `node:fs`, and
 * `crypto.subtle.digest` is **async** — so the Node snippet cannot be reused.
 *
 * This module emits the browser equivalent: a self-contained snippet that
 * verifies the same note using `crypto.subtle` (WebCrypto SHA-256) and `fetch`
 * (sidecar reads), wrapping the **asynchronous** WASM entry points
 * (`WebAssembly.instantiate` / `compile` / `instantiateStreaming` /
 * `compileStreaming`) so a protected module whose custom section was stripped,
 * or whose sibling sidecars were altered, fails closed at load time.
 *
 * Limitation (honest): the **synchronous** `new WebAssembly.Module(bytes)` path
 * is NOT covered in the browser, because WebCrypto is async and a `construct`
 * trap cannot block on a Promise. Browsers load WASM through the async APIs
 * above (`instantiateStreaming` is the recommended path), so this covers the
 * real-world surface; code that must verify via the sync `Module` constructor
 * should keep using the Node hook on the server side.
 *
 * Opt-in through `sidecarEntangle`, like the Node hook. `protectTarget` /
 * `hardenProject` auto-wire it into a same-directory browser loader candidate
 * (`selectBrowserWasmJsLoader` / `discoverBrowserWasmJsLoader` in
 * `./sidecar-entangle.ts`): a `.js` / `.mjs` file that fetches the named
 * `.wasm` and calls an async WebAssembly API, with no Node-only APIs and no
 * static imports. Only then is the hook written and the
 * `wasm-sidecar-host-verify-only` defenseScore gap cleared.
 *
 * Limitations (honest): `.js` loaders without static ESM syntax are treated as
 * classic scripts (sidecars resolve from `document.currentScript` /
 * `document.baseURI` / `location.href`); a module loaded by `type="module"`
 * without imports in a subdirectory should use `.mjs` or a `baseUrl` host
 * option. The hook fails closed without WebCrypto (secure context). Sync
 * `new WebAssembly.Module(bytes)` and static `import ... from "./x.wasm"`
 * remain uncovered. Export surface and function bodies of the protected module
 * are never rewritten.
 *
 * DEFENSIVE ONLY. Opt-in. No crack / RE advice.
 */
import {
  MAX_SIDECAR_RUNTIME_READ_BYTES,
  SIDECAR_ENTANGLE_SCHEMA,
  WASM_SIDECAR_LOADER_MARKER,
  WASM_SIDECAR_SECTION_NAME,
  computeWasmSidecarCodeIdentity,
  prependWasmSidecarLoaderHook,
} from "./sidecar-entangle.js";

/** Browser carrier: `module` resolves sidecars via `import.meta.url`; `script` via `document.currentScript` / `document.baseURI`. */
export type BrowserWasmLoaderCarrier = "module" | "script";

export interface SidecarWasmBrowserLoaderInjectOptions {
  /**
   * SHA-256 hex (or list) of the protected module with `bla.sidecar.v1`
   * stripped (from {@link computeWasmSidecarCodeIdentity}). Instantiated
   * modules whose identity matches MUST present a valid custom-section note;
   * other modules pass through unchanged.
   */
  readonly codeIdentityHex: string | readonly string[];
  /**
   * Enforcement mode baked into this hook. The runtime must not read it back
   * out of the artifact: `softFold` is outside the binding digest, so a note
   * edited to claim soft-fold would otherwise disable the strip⇒fail check.
   * Defaults to hard (throw on mismatch).
   */
  readonly softFold?: boolean;
  readonly carrier?: BrowserWasmLoaderCarrier;
  readonly bindingName?: string;
  /**
   * Optional base URL used to resolve relative sidecar paths from the note.
   * When omitted, the hook uses `import.meta.url` (module) or
   * `document.currentScript` / `document.baseURI` / `location.href` (script).
   */
  readonly baseUrl?: string;
  /**
   * Ceiling on a single runtime sidecar/wasm read. Defaults to
   * `MAX_SIDECAR_RUNTIME_READ_BYTES`; tests lower it to exercise the
   * bounded-read refusal without a 256 MiB fixture.
   */
  readonly maxReadBytes?: number;
}

export interface SidecarWasmBrowserLoaderInjectResult {
  readonly schema: typeof SIDECAR_ENTANGLE_SCHEMA;
  readonly preamble: string;
  readonly bindingName: string;
  readonly codeIdentityHexes: readonly string[];
  readonly sidecarCount: 0;
}

function normalizeWasmCodeIdentity(hex: string): string {
  const value = hex.toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(value)) {
    throw new Error("codeIdentityHex must be a 64-char lowercase hex SHA-256 digest");
  }
  return value;
}

function assertJsBindingName(bindingName: string): void {
  if (!/^[$A-Za-z_][$A-Za-z0-9_]*$/.test(bindingName)) {
    throw new Error("sidecar bindingName must be a valid JavaScript identifier");
  }
}

/**
 * Emit a browser-safe host JS snippet that wraps the async WASM entry points so
 * a protected module whose `bla.sidecar.v1` custom section is missing or whose
 * sibling sidecars were stripped/altered fails closed at load time. Unrelated
 * WASM modules (identity mismatch, no note) pass through unchanged.
 *
 * DEFENSIVE ONLY. Opt-in. No crack / RE advice.
 */
export function generateSidecarWasmBrowserLoaderSnippet(
  options: SidecarWasmBrowserLoaderInjectOptions,
): SidecarWasmBrowserLoaderInjectResult {
  const raw = options.codeIdentityHex;
  const list = (Array.isArray(raw) ? raw : [raw]).map((hex) =>
    normalizeWasmCodeIdentity(hex),
  );
  if (list.length === 0) {
    throw new Error("codeIdentityHex must contain at least one digest");
  }
  const tag = list[0]!.slice(0, 8);
  const bindingName =
    options.bindingName ?? `${WASM_SIDECAR_LOADER_MARKER}_browser_${tag}`;
  assertJsBindingName(bindingName);
  const isModule = (options.carrier ?? "module") === "module";
  const softFold = options.softFold === true;
  const maxReadBytes = options.maxReadBytes ?? MAX_SIDECAR_RUNTIME_READ_BYTES;
  if (!Number.isFinite(maxReadBytes) || maxReadBytes <= 0) {
    throw new Error("maxReadBytes must be a positive number");
  }
  const readCeiling = Math.floor(maxReadBytes);
  const idsLiteral = JSON.stringify(list);
  const sectionLiteral = JSON.stringify(WASM_SIDECAR_SECTION_NAME);
  const schemaLiteral = JSON.stringify(SIDECAR_ENTANGLE_SCHEMA);
  const markerLiteral = JSON.stringify(WASM_SIDECAR_LOADER_MARKER);
  const baseUrlLiteral =
    typeof options.baseUrl === "string" && options.baseUrl.length > 0
      ? JSON.stringify(options.baseUrl)
      : "null";

  const lines: string[] = [];
  lines.push(`(function(){`);
  lines.push(`  var ${WASM_SIDECAR_LOADER_MARKER} = true;`);
  lines.push(`  var ${bindingName} = { ok: false };`);
  lines.push(`  var __ids = ${idsLiteral};`);
  lines.push(`  var __idSet = Object.create(null);`);
  lines.push(`  for (var __i = 0; __i < __ids.length; __i++) __idSet[__ids[__i]] = true;`);
  lines.push(`  var __section = ${sectionLiteral};`);
  lines.push(`  var __schema = ${schemaLiteral};`);
  lines.push(`  var __marker = ${markerLiteral};`);
  lines.push(`  var __bakedBase = ${baseUrlLiteral};`);
  lines.push(`  if (typeof WebAssembly === "undefined" || typeof crypto === "undefined" || !crypto.subtle) {`);
  // Fail closed: a `return` here leaves WebAssembly.instantiate/compile
  // unpatched, so a stripped module would load unverified with no error. The
  // Node sibling throws at load for the same condition.
  lines.push(`    throw new Error("integrity binding mismatch: WebCrypto / WebAssembly unavailable");`);
  lines.push(`  }`);
  lines.push(`  var __te = new TextEncoder();`);
  lines.push(`  var __td = new TextDecoder("utf-8");`);
  lines.push(`  function __base() {`);
  lines.push(`    if (typeof __bakedBase === "string" && __bakedBase.length > 0) return __bakedBase;`);
  if (isModule) {
    lines.push(`    try { return import.meta.url; } catch (_eMeta) {}`);
  } else {
    lines.push(`    try { if (typeof document !== "undefined" && document.currentScript && document.currentScript.src) return document.currentScript.src; } catch (_eDoc) {}`);
    lines.push(`    try { if (typeof document !== "undefined" && document.baseURI) return document.baseURI; } catch (_eBase) {}`);
  }
  lines.push(`    try { if (typeof self !== "undefined" && self.location) return self.location.href; } catch (_eLoc) {}`);
  lines.push(`    return "";`);
  lines.push(`  }`);
  lines.push(`  function __uleb(bytes, offset) {`);
  lines.push(`    var value = 0, shift = 0, i = offset;`);
  lines.push(`    while (i < bytes.length) {`);
  lines.push(`      var b = bytes[i++];`);
  lines.push(`      value = (value | ((b & 0x7f) << shift)) >>> 0;`);
  lines.push(`      if ((b & 0x80) === 0) return { value: value, next: i };`);
  lines.push(`      shift += 7;`);
  lines.push(`      if (shift > 35) break;`);
  lines.push(`    }`);
  lines.push(`    return null;`);
  lines.push(`  }`);
  lines.push(`  function __asU8(src) {`);
  lines.push(`    if (src instanceof ArrayBuffer) return new Uint8Array(src);`);
  lines.push(`    if (ArrayBuffer.isView(src)) return new Uint8Array(src.buffer, src.byteOffset, src.byteLength);`);
  lines.push(`    return null;`);
  lines.push(`  }`);
  lines.push(`  function __concat(chunks) {`);
  lines.push(`    var total = 0, i;`);
  lines.push(`    for (i = 0; i < chunks.length; i++) total += chunks[i].length;`);
  lines.push(`    var out = new Uint8Array(total), o = 0;`);
  lines.push(`    for (i = 0; i < chunks.length; i++) { out.set(chunks[i], o); o += chunks[i].length; }`);
  lines.push(`    return out;`);
  lines.push(`  }`);
  lines.push(`  function __strip(bytes) {`);
  lines.push(`    if (bytes.length < 8 || bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d) return bytes;`);
  lines.push(`    var chunks = [bytes.subarray(0, 8)];`);
  lines.push(`    var offset = 8;`);
  lines.push(`    while (offset < bytes.length) {`);
  lines.push(`      var start = offset;`);
  lines.push(`      var sectionId = bytes[offset++];`);
  lines.push(`      var header = __uleb(bytes, offset);`);
  lines.push(`      if (!header) { chunks.push(bytes.subarray(start)); break; }`);
  lines.push(`      var sectionEnd = header.next + header.value;`);
  lines.push(`      if (sectionEnd > bytes.length) { chunks.push(bytes.subarray(start)); break; }`);
  lines.push(`      var drop = false;`);
  lines.push(`      if (sectionId === 0) {`);
  lines.push(`        var payload = bytes.subarray(header.next, sectionEnd);`);
  lines.push(`        var nameHdr = __uleb(payload, 0);`);
  lines.push(`        if (nameHdr && nameHdr.next + nameHdr.value <= payload.length) {`);
  lines.push(`          var name = __td.decode(payload.subarray(nameHdr.next, nameHdr.next + nameHdr.value));`);
  lines.push(`          if (name === __section) drop = true;`);
  lines.push(`        }`);
  lines.push(`      }`);
  lines.push(`      if (!drop) chunks.push(bytes.subarray(start, sectionEnd));`);
  lines.push(`      offset = sectionEnd;`);
  lines.push(`    }`);
  lines.push(`    return __concat(chunks);`);
  lines.push(`  }`);
  lines.push(`  function __readNote(bytes) {`);
  lines.push(`    if (bytes.length < 8 || bytes[0] !== 0x00 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d) return null;`);
  lines.push(`    var offset = 8;`);
  lines.push(`    while (offset < bytes.length) {`);
  lines.push(`      var sectionId = bytes[offset++];`);
  lines.push(`      var header = __uleb(bytes, offset);`);
  lines.push(`      if (!header) break;`);
  lines.push(`      var sectionEnd = header.next + header.value;`);
  lines.push(`      if (sectionEnd > bytes.length) break;`);
  lines.push(`      if (sectionId === 0) {`);
  lines.push(`        var payload = bytes.subarray(header.next, sectionEnd);`);
  lines.push(`        var nameHdr = __uleb(payload, 0);`);
  lines.push(`        if (nameHdr && nameHdr.next + nameHdr.value <= payload.length) {`);
  lines.push(`          var name = __td.decode(payload.subarray(nameHdr.next, nameHdr.next + nameHdr.value));`);
  lines.push(`          if (name === __section) return __td.decode(payload.subarray(nameHdr.next + nameHdr.value));`);
  lines.push(`        }`);
  lines.push(`      }`);
  lines.push(`      offset = sectionEnd;`);
  lines.push(`    }`);
  lines.push(`    return null;`);
  lines.push(`  }`);
  lines.push(`  function __hex(buf) {`);
  lines.push(`    var b = new Uint8Array(buf), s = "";`);
  lines.push(`    for (var i = 0; i < b.length; i++) { var h = b[i].toString(16); if (h.length < 2) h = "0" + h; s += h; }`);
  lines.push(`    return s;`);
  lines.push(`  }`);
  lines.push(`  function __sha256(u8) { return crypto.subtle.digest("SHA-256", u8).then(function(d){ return __hex(d); }); }`);
  lines.push(`  function __identity(bytes) { return __sha256(__strip(bytes)); }`);
  lines.push(`  var __maxRead = ${readCeiling};`);
  lines.push(`  function __overCeiling(r, len) {`);
  lines.push(`    if (len > __maxRead) return true;`);
  lines.push(`    try { var cl = r && r.headers && typeof r.headers.get === "function" ? r.headers.get("content-length") : null; if (cl !== null && cl !== undefined && Number(cl) > __maxRead) return true; } catch (_eCl) {}`);
  lines.push(`    return false;`);
  lines.push(`  }`);
  lines.push(`  function __readSidecar(label, base) {`);
  lines.push(`    var url;`);
  lines.push(`    try { url = new URL(label, base); } catch (_eUrl) { return Promise.resolve(__te.encode("missing:" + String(label))); }`);
  lines.push(`    return fetch(url.href).then(function(r){`);
  lines.push(`      if (!r || !r.ok) return __te.encode("missing:" + String(label));`);
  lines.push(`      if (__overCeiling(r, 0)) return __te.encode("missing:" + String(label));`);
  lines.push(`      return r.arrayBuffer().then(function(ab){ if (__overCeiling(r, ab.byteLength)) return __te.encode("missing:" + String(label)); return new Uint8Array(ab); });`);
  lines.push(`    }).catch(function(){ return __te.encode("missing:" + String(label)); });`);
  lines.push(`  }`);
  lines.push(`  function __verify(bytes) {`);
  lines.push(`    var raw = __readNote(bytes);`);
  lines.push(`    if (typeof raw !== "string") return Promise.resolve({ ok: false, reason: "bla.sidecar.v1 custom section missing or unreadable" });`);
  lines.push(`    var note;`);
  lines.push(`    try { note = JSON.parse(raw); } catch (_eJson) { return Promise.resolve({ ok: false, reason: "bla.sidecar.v1 note is not valid JSON" }); }`);
  lines.push(`    if (!note || note.schema !== __schema || note.section !== __section || typeof note.digest !== "string" || !/^[0-9a-f]{64}$/i.test(note.digest)) {`);
  lines.push(`      return Promise.resolve({ ok: false, reason: "bla.sidecar.v1 note malformed" });`);
  lines.push(`    }`);
  lines.push(`    var digest = String(note.digest).toLowerCase();`);
  lines.push(`    var seedTag = typeof note.seedTag === "string" ? note.seedTag : "bla-sidecar-v1";`);
  lines.push(`    var entryPath = typeof note.entryPath === "string" ? note.entryPath : "";`);
  lines.push(`    var sidecarPaths = Array.isArray(note.sidecarPaths) ? note.sidecarPaths.filter(function(p){ return typeof p === "string" && p.length > 0; }) : [];`);
  lines.push(`    var softFold = ${softFold ? "true" : "false"};`);
  lines.push(`    var base = __base();`);
  lines.push(`    return Promise.all(sidecarPaths.map(function(sp){ return __readSidecar(sp, base); })).then(function(contents){`);
  lines.push(`      var parts = [__te.encode(entryPath), new Uint8Array([0])];`);
  lines.push(`      for (var i = 0; i < sidecarPaths.length; i++) {`);
  lines.push(`        parts.push(__te.encode(sidecarPaths[i]));`);
  lines.push(`        parts.push(new Uint8Array([0]));`);
  lines.push(`        parts.push(contents[i]);`);
  lines.push(`        parts.push(new Uint8Array([0]));`);
  lines.push(`      }`);
  lines.push(`      parts.push(__te.encode(seedTag));`);
  lines.push(`      return __sha256(__concat(parts)).then(function(hex){`);
  lines.push(`        if (hex === digest) return { ok: true, softFold: softFold };`);
  lines.push(`        return { ok: false, reason: softFold ? "integrity binding mismatch (soft-fold)" : "integrity binding mismatch", softFold: softFold };`);
  lines.push(`      });`);
  lines.push(`    });`);
  lines.push(`  }`);
  lines.push(`  function __enforce(src) {`);
  lines.push(`    var bytes = __asU8(src);`);
  lines.push(`    if (!bytes) return Promise.resolve();`);
  lines.push(`    if (bytes.length > __maxRead) { ${bindingName} = { ok: false, reason: "integrity binding mismatch" }; return Promise.reject(new Error("integrity binding mismatch")); }`);
  lines.push(`    return __identity(bytes).then(function(id){`);
  lines.push(`      if (!__idSet[id]) {`);
  lines.push(`        if (__readNote(bytes) !== null) {`);
  lines.push(`          ${bindingName} = { ok: false, reason: "integrity binding mismatch" };`);
  lines.push(`          throw new Error("integrity binding mismatch");`);
  lines.push(`        }`);
  lines.push(`        return;`);
  lines.push(`      }`);
  lines.push(`      return __verify(bytes).then(function(result){`);
  lines.push(`        ${bindingName} = result;`);
  lines.push(`        if (result.ok) return;`);
  lines.push(`        if (result.softFold) return;`);
  lines.push(`        throw new Error(result.reason || "integrity binding mismatch");`);
  lines.push(`      });`);
  lines.push(`    });`);
  lines.push(`  }`);
  lines.push(`  var _instantiate = WebAssembly.instantiate;`);
  lines.push(`  WebAssembly.instantiate = function(first, imports) {`);
  lines.push(`    var args = arguments;`);
  lines.push(`    if (first instanceof WebAssembly.Module) return Reflect.apply(_instantiate, WebAssembly, args);`);
  lines.push(`    return __enforce(first).then(function(){ return Reflect.apply(_instantiate, WebAssembly, args); });`);
  lines.push(`  };`);
  lines.push(`  var _compile = WebAssembly.compile;`);
  lines.push(`  WebAssembly.compile = function(source) {`);
  lines.push(`    var args = arguments;`);
  lines.push(`    return __enforce(source).then(function(){ return Reflect.apply(_compile, WebAssembly, args); });`);
  lines.push(`  };`);
  // Read a clone before instantiation can run any WASM start function. The
  // ORIGINAL Response (status, headers, body state) still reaches the native
  // API, which owns validation and its error types.
  lines.push(`  function __checkedResponse(source) {`);
  lines.push(`    return Promise.resolve(source).then(function(response) {`);
  lines.push(`      if (typeof Response !== "function" || !(response instanceof Response) || !response.ok || response.bodyUsed) return response;`);
  lines.push(`      if (__overCeiling(response, 0)) throw new Error("integrity binding mismatch");`);
  lines.push(`      return response.clone().arrayBuffer().then(function(buf){ if (buf.byteLength > __maxRead) throw new Error("integrity binding mismatch"); return __enforce(buf).then(function(){ return response; }); });`);
  lines.push(`    });`);
  lines.push(`  }`);
  lines.push(`  if (typeof WebAssembly.instantiateStreaming === "function") {`);
  lines.push(`    var _is = WebAssembly.instantiateStreaming;`);
  lines.push(`    WebAssembly.instantiateStreaming = function(source, imports) {`);
  lines.push(`      var args = Array.from(arguments);`);
  lines.push(`      args[0] = __checkedResponse(source);`);
  lines.push(`      return Reflect.apply(_is, WebAssembly, args);`);
  lines.push(`    };`);
  lines.push(`  }`);
  lines.push(`  if (typeof WebAssembly.compileStreaming === "function") {`);
  lines.push(`    var _cs = WebAssembly.compileStreaming;`);
  lines.push(`    WebAssembly.compileStreaming = function(source) {`);
  lines.push(`      var args = Array.from(arguments);`);
  lines.push(`      args[0] = __checkedResponse(source);`);
  lines.push(`      return Reflect.apply(_cs, WebAssembly, args);`);
  lines.push(`    };`);
  lines.push(`  }`);
  lines.push(`  ${bindingName} = { ok: true, installed: true, marker: __marker };`);
  lines.push(`})();`);

  return {
    schema: SIDECAR_ENTANGLE_SCHEMA,
    preamble: lines.join("\n"),
    bindingName,
    codeIdentityHexes: list,
    sidecarCount: 0,
  };
}

/**
 * Convenience: build a browser WASM loader hook from a (possibly already
 * bound) WASM binary and prepend it onto an existing browser loader source.
 * Returns the original source unchanged when the marker is already present
 * (shared with the Node hook via {@link prependWasmSidecarLoaderHook}).
 */
export function entangleWasmBrowserLoaderWithSidecars(options: {
  readonly loaderSource: string;
  readonly wasmBytes: Uint8Array;
  readonly carrier?: BrowserWasmLoaderCarrier;
  readonly baseUrl?: string;
  readonly softFold?: boolean;
}): {
  readonly code: string;
  readonly inject: SidecarWasmBrowserLoaderInjectResult;
  readonly codeIdentityHex: string;
} {
  const codeIdentityHex = computeWasmSidecarCodeIdentity(options.wasmBytes);
  const inject = generateSidecarWasmBrowserLoaderSnippet({
    codeIdentityHex,
    carrier: options.carrier,
    baseUrl: options.baseUrl,
    softFold: options.softFold === true,
  });
  return {
    code: prependWasmSidecarLoaderHook(options.loaderSource, inject.preamble),
    inject,
    codeIdentityHex,
  };
}
