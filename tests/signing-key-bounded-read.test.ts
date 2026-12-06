import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { generateManifestSigningKeyPair, readManifestSigningKeyOrThrow } from "../src/core/manifest-signing.js";
const roots: string[]=[];
afterEach(()=>roots.splice(0).forEach(root=>rmSync(root,{recursive:true,force:true})));
it("rejects an oversized key file before loading it for signing",()=>{
  const root=mkdtempSync(join(tmpdir(),"bla-key-bound-"));roots.push(root);
  const key=join(root,"large.pem");writeFileSync(key,"x".repeat(64*1024+1));
  expect(()=>readManifestSigningKeyOrThrow(key)).toThrow(/64 KiB|size limit|too large/);
});
it("reads an ordinary generated Ed25519 private key unchanged",()=>{
  const root=mkdtempSync(join(tmpdir(),"bla-key-valid-"));roots.push(root);
  const key=join(root,"key.pem");const {privateKeyPem}=generateManifestSigningKeyPair();writeFileSync(key,privateKeyPem);
  expect(readManifestSigningKeyOrThrow(key)).toBe(privateKeyPem);
});
